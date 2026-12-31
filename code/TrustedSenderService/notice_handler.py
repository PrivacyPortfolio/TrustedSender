"""notice_handler: runs notices.py and then host_notice.py once an hour (EventBridge). It is part of the registration stack, which is the one that can send.

Environment: DICTIONARY_PATH, MANIFESTS_PATH, REGISTRY_TABLE, REQUESTS_TABLE, EVENTS_TABLE, SEND_STORE_TABLE, SYSTEM_ENTITY_ID, HASH_KEY_SECRET,
HOST_VALUES, SENDER, CAPTURE_BCC and CONFIG_SET, as for registration_handler. OWNER_ENTITY_ID: without it the Host is told nothing. A notice that failed fails the run, so that the alarm is heard."""
import json
import os
import time

from registry import hash_key

_notices, _host = None, None


def _build():
    import boto3

    import dynamodb_send_store as dss
    import held_mail
    import host_notice
    import idmint
    import limits
    import message_state
    import notices
    import preferences
    import registry
    import stops
    import transport_adapter as ta
    import trusted_sender_service as tss
    from dynamodb_store import DynamoDBStore
    from registration_handler import ses_send

    env = os.environ
    with open(env.get("DICTIONARY_PATH", "dictionary.source.json"), encoding="utf-8") as f:
        dictionary = json.load(f)
    client, region, system = boto3.client("dynamodb"), boto3.session.Session().region_name, env["SYSTEM_ENTITY_ID"]
    service = tss.TrustedSenderService(dictionary, DynamoDBStore(client, env["EVENTS_TABLE"]), None)
    people, items = registry.Registry(registry.DynamoItems(client, env["REGISTRY_TABLE"]), hash_key(env)), registry.DynamoItems(client, env["REQUESTS_TABLE"])
    adapter = ta.SesAdapter(region, env["CONFIG_SET"], dss.DynamoMappingStore(client, env["SEND_STORE_TABLE"]), capture_bcc=env["CAPTURE_BCC"])
    check = stops.Stops(people, service, system, states=message_state.MessageStates(items))
    # it reads what they chose and limited, and changes neither, so it needs no owner. Without the Host's list, a limit on any intermediary counts
    def clock():
        return time.time_ns() // 1_000_000
    told = notices.Notices(people, items, preferences.Preferences(service, items, dictionary, system), limits.Limits(service, items, system, system),
                           ses_send(adapter, service, env["SENDER"], system, region, check, program=True), clock,
                           host=json.loads(env["HOST_VALUES"]), manifests=env["MANIFESTS_PATH"])
    # it goes to the Host itself, whose address is no TrustedSender's: as something that was asked for, which only a closed address stops
    host = host_notice.HostNotice(items, held_mail.HeldMail(items, None, "", clock_ms=clock), env["OWNER_ENTITY_ID"], json.loads(env["HOST_VALUES"])["CP_contact_email"],
                                  ses_send(adapter, service, env["SENDER"], system, region, check), clock, lambda: idmint.mint_event_id()[0]) if env.get("OWNER_ENTITY_ID") else None
    return told, host


def lambda_handler(event, context=None):
    global _notices, _host
    if _notices is None:
        _notices, _host = _build()
    done = _notices.run()
    if _host:
        try:
            done = {**done, "host": _host.run()}
        except Exception as exc:                                       # one does not stop the other
            done = {**done, "host": type(exc).__name__, "failed": done["failed"] + 1}
    print(json.dumps({"level": "info", "msg": "notices", **done}))
    if done["failed"]:
        raise RuntimeError("a notice was not sent")
    return done
