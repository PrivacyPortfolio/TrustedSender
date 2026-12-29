#!/usr/bin/env python3
"""
gate_mailmanager.py -- the inbound GATE for host.example on SES Mail Manager.

    python gate_mailmanager.py plan      # print the traffic policy and rule set as JSON; no AWS calls
    python gate_mailmanager.py storage   # create the KMS key, mail bucket and action role only
    python gate_mailmanager.py up        # storage (if missing), then traffic policy, rule set, ingress endpoint
    python gate_mailmanager.py apply     # push edited config to the existing resources
    python gate_mailmanager.py status    # endpoint status and A-record hostname
    python gate_mailmanager.py down       # delete the gate's Mail Manager resources (bucket, KMS, role kept)

Set BUCKET to choose the bucket name (default trustedsender-mail-<account>-<region>). `down` keeps storage.
The gate only stores mail: nothing is notified yet, so sns_intake.py does not hear about it (BACKLOG.md).

WHAT THE GATE DOES
  REJECT at SMTP (the sender gets a bounce; nothing is stored):
      * any connection below the minimum TLS version, or not encrypted
      * any recipient not in GATE["recipients"]
      * (optional) sender IPv4 ranges in GATE["blocked_cidrs"]
      * (optional) messages over GATE["max_message_bytes"]
  ACCEPT and STORE everything else, unclassified, under raw/inbound/. Allow/hold/block is decided later
  by trust_classifier.py; a classification never deletes the object.

THIS SCRIPT NEVER TOUCHES DNS. Do not point the MX for host.example at the gate until the cutover checklist
printed by `up` is complete. In particular: nothing in this repo yet DELIVERS allowed mail from S3 to your
Google mailbox, so a cutover today would capture mail but not deliver it.

UNVERIFIED (test before relying on them)
  * How statements combine. This config assumes: default DENY, DENY statements first, then one ALLOW
    statement per recipient. Confirm that a blocked CIDR really beats a matching ALLOW (put your own
    IP in blocked_cidrs temporarily and run tls_audit.py, then send a test message).
  * Whether a plaintext connection counts as "below the minimum TLS version" (tls_audit.py checks).
  * The IP attribute name SENDER_IP (the operators and value pattern are from the API reference).
  * A message with several allowed envelope recipients may be written once PER recipient (rules run per
    envelope recipient), so expect duplicate objects; dedupe on Message-ID plus content hash.
"""
import json
import os
import sys
import time

REGION = os.environ.get("REGION", "us-east-1")
STATE_FILE = os.environ.get("STATE_FILE", ".gate_state.json")

# ---------------------------------------------------------------- the config (edit me, commit to git)
GATE = {
    "domain": os.environ.get("DOMAIN", "host.example"),             # yours, from the environment: keep addresses out of git
    "recipients": os.environ.get("RECIPIENTS", "person@host.example").split(","),
    "min_tls": "TLS1_2",                      # TLS1_2 or TLS1_3 (the only values the API accepts)
    "max_message_bytes": 30 * 1024 * 1024,    # your call; confirm the allowed range for Mail Manager
    "blocked_cidrs": [],                      # IPv4 CIDRs, e.g. ["203.0.113.0/24"]
    "inbound_prefix": "raw/inbound/",
    # Capture of mail your Google users SEND (and internal mail). Off until the Google side exists.
    # When on, the capture address is also an allowed recipient: restrict who can reach it (see runbook).
    "capture": {"enabled": False, "address": "journal@host.example", "prefix": "raw/journal/"},
}

NAME_TP, NAME_RS, NAME_IP = "trustedsender-gate-tp", "trustedsender-gate-rules", "trustedsender-gate-ingress"
NAME_KEY, NAME_ROLE = "alias/trustedsender-gate", "trustedsender-gate-actions"


def _recipient_is(address):
    return {"StringExpression": {"Evaluate": {"Attribute": "RECIPIENT"}, "Operator": "EQUALS", "Values": [address]}}


def build_policy_statements(g=GATE):
    statements = []
    if g["blocked_cidrs"]:
        statements.append({
            "Action": "DENY",
            "Conditions": [{"IpExpression": {
                "Evaluate": {"Attribute": "SENDER_IP"},
                "Operator": "CIDR_MATCHES",
                "Values": list(g["blocked_cidrs"]),
            }}],
        })
    allowed = list(g["recipients"])
    if g["capture"]["enabled"]:
        allowed.append(g["capture"]["address"])
    for address in allowed:
        statements.append({
            "Action": "ALLOW",
            "Conditions": [
                _recipient_is(address),
                {"TlsExpression": {"Evaluate": {"Attribute": "TLS_PROTOCOL"},
                                   "Operator": "MINIMUM_TLS_VERSION", "Value": g["min_tls"]}},
            ],
        })
    return statements


def build_rules(role_arn, kms_arn, bucket, g=GATE):
    def write(prefix):
        return [{"WriteToS3": {"RoleArn": role_arn, "S3Bucket": bucket,
                               "S3Prefix": prefix, "S3SseKmsKeyId": kms_arn}}]
    rules = []
    cap = g["capture"]
    if cap["enabled"]:
        rules.append({"Name": "journal-copy",
                      "Conditions": [_recipient_is(cap["address"])],
                      "Actions": write(cap["prefix"])})
        rules.append({"Name": "inbound-store",
                      "Unless": [_recipient_is(cap["address"])],
                      "Actions": write(g["inbound_prefix"])})
    else:
        rules.append({"Name": "inbound-store", "Actions": write(g["inbound_prefix"])})
    return rules


# ---------------------------------------------------------------- storage: what the rules write to
def role_trust_policy(account):
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ses.amazonaws.com"}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": account}}}]}


def role_permissions(bucket, kms_arn):
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": f"arn:aws:s3:::{bucket}/raw/*"},
        {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["kms:GenerateDataKey*", "kms:Encrypt", "kms:Decrypt"], "Resource": kms_arn}]}


def bucket_policy(bucket):
    return {"Version": "2012-10-17", "Statement": [{
        "Sid": "TlsOnly", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}


def storage():
    """Create whatever is missing: KMS key, private versioned bucket, and the role Mail Manager writes with."""
    import boto3
    st = load_state() if os.path.exists(STATE_FILE) else {}
    kms, s3, iam = (boto3.client(n, region_name=REGION) for n in ("kms", "s3", "iam"))
    account = boto3.client("sts", region_name=REGION).get_caller_identity()["Account"]

    if "kms_arn" not in st:
        try:  # reuse the key if an earlier run got this far
            st["kms_arn"] = kms.describe_key(KeyId=NAME_KEY)["KeyMetadata"]["Arn"]
        except kms.exceptions.NotFoundException:
            print("==> KMS key")
            key = kms.create_key(Description="Inbound mail at rest")["KeyMetadata"]
            kms.create_alias(AliasName=NAME_KEY, TargetKeyId=key["KeyId"])
            st["kms_arn"] = key["Arn"]
        save_state(st)

    bucket = st.get("bucket") or os.environ.get("BUCKET") or f"trustedsender-mail-{account}-{REGION}"
    print(f"==> Bucket {bucket}")  # the settings below are safe to apply again
    where = {} if REGION == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": REGION}}
    try:
        s3.create_bucket(Bucket=bucket, **where)
    except s3.exceptions.BucketAlreadyOwnedByYou:
        pass
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration={
        k: True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={"Rules": [{
        "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": st["kms_arn"]},
        "BucketKeyEnabled": True}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(bucket_policy(bucket)))
    st["bucket"] = bucket
    save_state(st)

    if "role_arn" not in st:
        print("==> IAM role for the rule actions")
        try:
            st["role_arn"] = iam.create_role(RoleName=NAME_ROLE,
                                             AssumeRolePolicyDocument=json.dumps(role_trust_policy(account)))["Role"]["Arn"]
        except iam.exceptions.EntityAlreadyExistsException:
            st["role_arn"] = iam.get_role(RoleName=NAME_ROLE)["Role"]["Arn"]
        save_state(st)
        new_role = True
    else:
        new_role = False
    iam.put_role_policy(RoleName=NAME_ROLE, PolicyName="gate-actions",
                        PolicyDocument=json.dumps(role_permissions(bucket, st["kms_arn"])))
    if new_role:
        print("    waiting for IAM propagation...")
        time.sleep(15)


# ---------------------------------------------------------------- state and AWS
def load_state():
    with open(STATE_FILE) as f:
        return json.load(f)


def save_state(state):
    with open(STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)


def _mm():
    import boto3
    return boto3.client("mailmanager", region_name=REGION)


def plan():
    st = {}
    if os.path.exists(STATE_FILE):
        st = load_state()
    print("== Traffic policy (default DENY) ==")
    print(json.dumps({"DefaultAction": "DENY", "MaxMessageSizeBytes": GATE["max_message_bytes"],
                      "PolicyStatements": build_policy_statements()}, indent=2))
    print("\n== Rule set ==")
    print(json.dumps(build_rules(st.get("role_arn", "<role-arn>"), st.get("kms_arn", "<kms-arn>"),
                                 st.get("bucket", "<bucket>")), indent=2))


def up():
    storage()
    st = load_state()
    mm = _mm()
    if "gate_tp_id" not in st:
        print("==> Traffic policy")
        st["gate_tp_id"] = mm.create_traffic_policy(
            TrafficPolicyName=NAME_TP, DefaultAction="DENY",
            PolicyStatements=build_policy_statements(),
            MaxMessageSizeBytes=GATE["max_message_bytes"])["TrafficPolicyId"]
        save_state(st)
    if "gate_rs_id" not in st:
        print("==> Rule set")
        st["gate_rs_id"] = mm.create_rule_set(
            RuleSetName=NAME_RS,
            Rules=build_rules(st["role_arn"], st["kms_arn"], st["bucket"]))["RuleSetId"]
        save_state(st)
    if "gate_ip_id" not in st:
        print("==> Ingress endpoint (OPEN)")
        st["gate_ip_id"] = mm.create_ingress_point(
            IngressPointName=NAME_IP, Type="OPEN",
            TrafficPolicyId=st["gate_tp_id"], RuleSetId=st["gate_rs_id"])["IngressPointId"]
        save_state(st)
    status()
    print("""
CUTOVER CHECKLIST (do not change the MX for host.example until every line is true)
  [ ] A delivery path exists from S3 to your Google mailbox for ALLOWed mail, and has been tested.
  [ ] python tls_audit.py --host <A-record hostname above> passes (TLS 1.2+ only, plaintext refused).
  [ ] A canary message sent to the endpoint over TLS lands in raw/inbound/ and in the Event Log.
  [ ] The MX TTL has been lowered (300) at least one old-TTL period before the change.
  [ ] You know the rollback: set the MX back to its previous value.""")


def apply():
    st = load_state()
    mm = _mm()
    mm.update_traffic_policy(TrafficPolicyId=st["gate_tp_id"], DefaultAction="DENY",
                             PolicyStatements=build_policy_statements(),
                             MaxMessageSizeBytes=GATE["max_message_bytes"])
    mm.update_rule_set(RuleSetId=st["gate_rs_id"],
                       Rules=build_rules(st["role_arn"], st["kms_arn"], st["bucket"]))
    print("Applied (the rule list is replaced as a whole).")


def status():
    st = load_state()
    if "gate_ip_id" not in st:
        print("Gate endpoint not created.")
        return
    ip = _mm().get_ingress_point(IngressPointId=st["gate_ip_id"])
    print(f"Name {ip.get('IngressPointName')}  Status {ip.get('Status')}  Type {ip.get('Type')}")
    print(f"A-record hostname (what an MX would point to): {ip.get('ARecord')}")


def down():
    st = load_state()
    mm = _mm()
    if "gate_ip_id" in st:
        mm.delete_ingress_point(IngressPointId=st.pop("gate_ip_id"))
        print("    waiting for the endpoint to delete...")
        time.sleep(20)
    if "gate_rs_id" in st:
        mm.delete_rule_set(RuleSetId=st.pop("gate_rs_id"))
    if "gate_tp_id" in st:
        mm.delete_traffic_policy(TrafficPolicyId=st.pop("gate_tp_id"))
    save_state(st)
    print("Gate resources deleted. Bucket, KMS key and role kept.")


if __name__ == "__main__":
    cmds = {"storage": storage, "plan": plan, "up": up, "apply": apply, "status": status, "down": down}
    if len(sys.argv) != 2 or sys.argv[1] not in cmds:
        sys.exit(f"Usage: {sys.argv[0]} {'|'.join(cmds)}")
    cmds[sys.argv[1]]()
