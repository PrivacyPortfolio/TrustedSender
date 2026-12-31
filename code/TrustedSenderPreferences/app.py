"""app.py -- builds the router and is the Lambda entry for every API operation except /oauth/token (its own Lambda).

Two ways to wire it:
  build_deps(...)   from explicit clients: what the tests use (with moto) and what an IaC test can use
  from_env()        from environment variables, once per Lambda container:
      EVENTS_TABLE      the event table (dynamodb_store.create_table)
      STATE_TABLE       the shared state table (oauth_clients.create_table): policy heads, representations, clients
      POLICY_BUCKET     the bucket for policy specs; POLICY_KMS_KEY_ARN optional
      DICTIONARY_PATH   the packaged dictionary.source.json (default: next to this file)
      API_BASE_PATH     the stage prefix if the API uses a named stage, e.g. /prod (default none)
      REQUESTS_TABLE, OWNER_ENTITY_ID, SYSTEM_ENTITY_ID  optional, all three: where requests are kept, whose installation this
                        is, and the actor that logs them; without them the request routes answer 503
      REGISTRY_TABLE, HASH_KEY_SECRET   optional, both: the registry and the key that addresses are hashed with. Without them the
                        address lists cannot be changed: 503
      ADDRESS_COPY_KEY  optional: the KMS key that opens the registered addresses; without it GET /trusted-sender/addresses answers 503
      INTERMEDIARIES    optional: who handles the owner's messages, as name=vendor; name=vendor (limits.py)
      CLASSIFY_QUEUE_URL  optional: the queue the classify step reads; without it POST /trusted-sender/classify answers 503

The service is built with no publisher: the event table's stream and forwarder.py publish, so an API request never
waits on Kafka. Not run against AWS yet."""
from __future__ import annotations

import json
import logging
import os
import time

import activity
import activity_routes
import address_routes
import agent_routes
import agents
import carry_out
import classify_routes
import complaints
import event_actions
import held_mail
import limit_routes
import limits
import message_routes
import message_state
import messages
import policy_routes
import preference_routes
import preferences
import registered_addresses
import request_desk
import request_routes
import trusted_sender_service as tss
from api_router import Deps, Operation, Router
from dynamodb_store import DynamoDBStore
from oauth_clients import DynamoClientStore
from policy_stores import DynamoPolicyHeads, S3SpecStore
from registry import Directory, DynamoItems, Registry, hash_key
from representation_store import DynamoRepresentations

OPERATIONS: list[Operation] = [*policy_routes.OPERATIONS, *classify_routes.OPERATIONS, *request_routes.OPERATIONS, *preference_routes.OPERATIONS,
                               *activity_routes.OPERATIONS, *limit_routes.OPERATIONS, *address_routes.OPERATIONS, *agent_routes.OPERATIONS, *message_routes.OPERATIONS]    # one list per module that owns operations
_log = logging.getLogger("api")
_router: Router | None = None


def _emit(line: dict) -> None:
    _log.info(json.dumps(line, separators=(",", ":"), sort_keys=True))


def build_deps(*, ddb, s3, events_table: str, state_table: str, bucket: str, dictionary: dict,
               kms_key_id: str | None = None, clock=None, log=_emit, sqs=None, classify_queue_url: str | None = None,
               requests_table: str | None = None, owner: str | None = None, system: str | None = None, decider=None, registry=None,
               registry_table: str | None = None, intermediaries: dict | None = None) -> Deps:
    """registry_table: enough to address a request to a TrustedSender. registry: the whole registry, which also needs the hash key."""
    events = DynamoDBStore(ddb, events_table)
    reps = DynamoRepresentations(ddb, state_table)
    service = tss.TrustedSenderService(dictionary, events, None, reps, clock=clock)
    desk, kept, seen, limited, shown, theirs, mail, specs, heads = None, None, None, None, None, None, None, S3SpecStore(s3, bucket, kms_key_id), DynamoPolicyHeads(ddb, state_table)
    if requests_table and owner and system:
        items = DynamoItems(ddb, requests_table)                       # the classify step has to note its decisions in the same table
        lists = carry_out.AddressLists(service, heads, specs, owner, registry)
        states = message_state.MessageStates(items)
        held = held_mail.HeldMail(items, s3, bucket, kms_key_id, clock or (lambda: time.time_ns() // 1_000_000))
        releases = carry_out.Releases(service, events, states, owner, system, held)
        directory = registry or (Directory(DynamoItems(ddb, registry_table)) if registry_table else None)
        kept = preferences.Preferences(service, items, dictionary, owner, directory, **({"clock_ms": clock} if clock else {}))
        limited = limits.Limits(service, items, owner, system, intermediaries, directory)
        clients, now = DynamoClientStore(ddb, state_table), clock or (lambda: time.time_ns() // 1_000_000)
        mail = messages.Messages(service, events, states, owner, Directory(registry.items) if registry else directory, s3=s3, clients=clients, system=system, clock_ms=now, held=held)
        desk = request_desk.RequestDesk(service, items, owner, system, dictionary["requests"]["statuses"],
                                        decider=decider,
                                        registry=directory, carriers={a: c for c in (lists, releases) for a in c.ACTIONS}, limits=limited,
                                        offers=event_actions.EventActions(dictionary, events, owner, system),
                                        complaints=complaints.Complaints(events, states, directory), mail=mail,
                                        clock_ms=clock or (lambda: time.time_ns() // 1_000_000))
        seen = activity.Activity(service, events, dictionary, owner, system, clock or (lambda: time.time_ns() // 1_000_000), directory, desk)
        theirs = agents.Agents(service, items, clients, reps, owner, system, clock or (lambda: time.time_ns() // 1_000_000), directory)
        if registry and registry.seal:
            shown = registered_addresses.RegisteredAddresses(service, registry, owner, system, clock or (lambda: time.time_ns() // 1_000_000))
    return Deps(service=service, desk=desk, preferences=kept, activity=seen, limits=limited, registry=registry, addresses=shown, agents=theirs, messages=mail, owner=owner, specs=specs, heads=heads, log=log,
                reclassify=classify_routes.sqs_requester(sqs, classify_queue_url) if sqs and classify_queue_url else None)


def build_router(deps: Deps, base_path: str = "") -> Router:
    return Router(OPERATIONS, deps, base_path=base_path)


def from_env() -> Router:  # pragma: no cover - needs AWS
    import boto3
    path = os.environ.get("DICTIONARY_PATH") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "dictionary.source.json")
    with open(path, encoding="utf-8") as f:
        dictionary = json.load(f)
    deps = build_deps(ddb=boto3.client("dynamodb"), s3=boto3.client("s3"), events_table=os.environ["EVENTS_TABLE"],
                      state_table=os.environ["STATE_TABLE"], bucket=os.environ["POLICY_BUCKET"], dictionary=dictionary,
                      kms_key_id=os.environ.get("POLICY_KMS_KEY_ARN"), sqs=boto3.client("sqs"),
                      classify_queue_url=os.environ.get("CLASSIFY_QUEUE_URL"),
                      requests_table=os.environ.get("REQUESTS_TABLE"), owner=os.environ.get("OWNER_ENTITY_ID"),
                      system=os.environ.get("SYSTEM_ENTITY_ID"), registry_table=os.environ.get("REGISTRY_TABLE"),
                      registry=Registry(DynamoItems(boto3.client("dynamodb"), os.environ["REGISTRY_TABLE"]), hash_key(os.environ),
                                        seal=registered_addresses.KmsSeal(boto3.client("kms"), os.environ["ADDRESS_COPY_KEY"]) if os.environ.get("ADDRESS_COPY_KEY") else None)
                      if os.environ.get("REGISTRY_TABLE") and os.environ.get("HASH_KEY_SECRET") else None,
                      intermediaries=limits.parse_intermediaries(os.environ.get("INTERMEDIARIES", "")))
    return build_router(deps, os.environ.get("API_BASE_PATH", ""))


def handler(event, context=None, *, router: Router | None = None):
    global _router
    if router is None:
        if _router is None:
            _router = from_env()
        router = _router
    return router.handle(event, context)
