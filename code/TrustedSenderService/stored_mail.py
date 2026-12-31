"""stored_mail: a received message exactly as it arrived, from the pointer on its EmailReceived, checked against the hash of that moment."""
import hashlib

MAX_BYTES = 40 * 1024 * 1024   # the traffic policy admits 30 MB; anything larger was not accepted by the gate


class Unavailable(Exception):
    """The event has no usable pointer, or the object could not be read."""


class Changed(Exception):
    """The bytes read do not match the hash recorded when the message arrived, or no hash was recorded."""


class TooLarge(Unavailable):
    pass


def fetch(s3, evidence: dict, most: int = MAX_BYTES) -> bytes:
    if evidence.get("pointerStatus") != "ok" or not evidence.get("s3Bucket") or not evidence.get("s3Key"):
        raise Unavailable("the event has no readable pointer to the message")
    args = {"Bucket": evidence["s3Bucket"], "Key": evidence["s3Key"]}
    if evidence.get("s3VersionId"):
        args["VersionId"] = evidence["s3VersionId"]  # the version that arrived, not whatever the key holds now
    try:
        resp = s3.get_object(**args)
        if resp.get("ContentLength", 0) > most:
            resp["Body"].close()
            raise TooLarge("the object is larger than is read here")
        raw = resp["Body"].read(most + 1)
    except Unavailable:
        raise
    except Exception as exc:
        raise Unavailable(f"the object could not be read ({type(exc).__name__})") from None
    if len(raw) > most:
        raise TooLarge("the object is larger than is read here")
    expected = evidence.get("sha256")
    if not expected:
        raise Changed("no hash was recorded for this message, so it cannot be checked")
    if hashlib.sha256(raw).hexdigest() != expected:
        raise Changed("the stored message does not match the hash recorded when it arrived")
    return raw
