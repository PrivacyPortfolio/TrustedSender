"""classify_routes.py -- ask for a received message to be classified again.

    POST /trusted-sender/classify/{event_id}        scope classify:run        body {"acted_for": "<entity id>"}

{event_id} is the EmailReceived event of the message. The caller must hold the decision 'change-mail-policy' for the
Entity (the owner role by default): re-running a decision applies the owner's current lists to their mail, which is
what that decision covers. A dedicated decision would be a dictionary change.

This asks; it does not run the step. The request is put on the queue the classify step already reads, so the work
happens where access to the mail already is, and this API never gets it. 202 means queued, never decided. The outcome
is a MessageClassified event, logged by the step: with unchanged lists it is the event already logged (status
duplicate); with changed lists it is a new one. A request for an unknown event, or for another owner's Entity, fails in
the step and ends in its dead-letter queue.
"""
from __future__ import annotations

import json
import re

import trusted_sender_service as tss
from api_router import ApiError, Deps, Operation, Request, Response, only_the_owners

DECISION = "change-mail-policy"
_BODY_KEYS = {"acted_for"}
MESSAGE_TYPE = "reclassify"


def request_message(event_id: str, entity: str) -> str:
    """The queue message. classify_chain reads exactly these fields."""
    return json.dumps({"type": MESSAGE_TYPE, "emailReceivedEventId": event_id, "actedFor": entity},
                      separators=(",", ":"), sort_keys=True)


def sqs_requester(sqs, queue_url: str):
    """The callable Deps.reclassify holds, for an SQS client."""
    def send(event_id: str, entity: str) -> None:
        sqs.send_message(QueueUrl=queue_url, MessageBody=request_message(event_id, entity))
    return send


def post_classify(req: Request, deps: Deps) -> Response:
    body = req.body
    if body is None or set(body) != _BODY_KEYS:
        raise ApiError(400, "invalid_request", "the body must be an object with exactly: acted_for")
    entity = body["acted_for"]
    if not isinstance(entity, str) or not re.fullmatch(tss.FORMATS["entity-id"], entity):
        raise ApiError(400, "invalid_request", "'acted_for' must be an Entity ID")
    if DECISION not in deps.service.held_decisions(req.principal, entity):          # before anything else is revealed
        raise ApiError(403, "forbidden", "no role held for this Entity may ask for a message to be classified again")
    only_the_owners(deps, entity)
    event_id = req.params.get("event_id", "")
    if not re.fullmatch(tss.FORMATS["event-id"], event_id):
        raise ApiError(400, "invalid_request", "the path must end with the EmailReceived event's id")
    if deps.reclassify is None:
        raise ApiError(503, "classification_unavailable", "this deployment does not take requests to classify again")
    try:
        deps.reclassify(event_id, entity)
    except Exception as exc:
        deps.log({"level": "error", "msg": "reclassify_not_queued", "error": type(exc).__name__})
        raise ApiError(503, "classification_unavailable", "the request could not be queued; try again") from None
    return Response(202, {"status": "queued", "event_id": event_id, "acted_for": entity})


OPERATIONS = [
    Operation("reclassifyMessage", "POST", "/trusted-sender/classify/{event_id}", "classify:run", post_classify),
]
