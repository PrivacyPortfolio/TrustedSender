#!/usr/bin/env python3
"""
fork_test_mailmanager.py -- TEST environment for the inbound three-way fork on SES Mail Manager.

    python fork_test_mailmanager.py plan      # print everything it would create; no AWS calls
    python fork_test_mailmanager.py up        # create role, topic, queues, (relay), traffic policy, rule set, endpoint
    python fork_test_mailmanager.py status    # endpoint hostname, queue depths
    python fork_test_mailmanager.py down      # delete everything this script created (bucket and KMS key are kept)

Prerequisite: the bucket and KMS key in the state file (written by `gate_mailmanager.py storage). This script never touches DNS.

THE FORK. One rule, no conditions, these actions in this order:
  1. WriteToS3      the raw message as received, under raw/inbound-test/            (CONTINUE on failure)
  2. PublishToSns   HEADERS payload -> SQS queue -> sns_intake.py -> TrustedSenderService   (CONTINUE)
  3. ReplaceRecipient + Relay     deliver to DESTINATION, a real mailbox you choose        (only if RELAY_HOST is set)
Nothing here adds a header or changes the message, so the S3 copy and the relayed copy are the same message.
ReplaceRecipient changes only the SMTP envelope recipient, so the visible To header is untouched.
Why replace the recipient: an unauthenticated relay can only deliver to a recipient domain verified in SES, and
the test address (a subdomain) is not a mailbox anywhere. Replacing it with a real mailbox at host.example makes the
mail land in your Workspace inbox, where you can compare the raw message with the S3 copy.

Settings (environment):
  TEST_DOMAIN       default inbound-test.host.example
  TEST_RECIPIENTS   comma-separated, default test@<TEST_DOMAIN>
  MIN_TLS           TLS1_2 (default) or TLS1_3
  RELAY_HOST        e.g. smtp.google.com. Leave unset for stage 1 (S3 + SNS only)
  RELAY_PORT        default 25
  RELAY_RECIPIENT   the real mailbox, required when RELAY_HOST is set, e.g. person@host.example
  RELAY_MAIL_FROM   PRESERVE (default; keeps the original envelope sender) or REPLACE

UNVERIFIED (test before relying on them)
  * The IAM role's exact permissions (S3, KMS, SNS). A missing one shows up as a failed action in the logs.
  * Whether Google accepts the relayed mail and how it evaluates SPF/DMARC from Mail Manager's IPs. Use a sender
    whose DMARC policy is p=none, or DKIM-signed mail, for the first canary.
  * Whether the TLS version appears in the Received header Mail Manager adds (sns_intake parses it if so).
  * The SNS topic is NOT encrypted here. It carries headers (addresses, subject): encrypt it before production.
"""
import json
import os
import sys
import time

REGION = os.environ.get("REGION", "us-east-1")
STATE_FILE = os.environ.get("STATE_FILE", ".gate_state.json")

NAME_TP, NAME_RS, NAME_IP = "trustedsender-fork-test-tp", "trustedsender-fork-test-rules", "trustedsender-fork-test-ingress"
NAME_RELAY, NAME_TOPIC = "trustedsender-fork-test-relay", "trustedsender-fork-test-notify"
NAME_QUEUE, NAME_DLQ = "trustedsender-fork-test-events", "trustedsender-fork-test-events-dlq"
NAME_ROLE = "trustedsender-mm-fork-test-actions"
MAX_RECEIVE = 5


def config_from_env(env=os.environ):
    domain = env.get("TEST_DOMAIN", "inbound-test.host.example")
    recipients = [r.strip() for r in env.get("TEST_RECIPIENTS", f"test@{domain}").split(",") if r.strip()]
    relay_host = env.get("RELAY_HOST")
    cfg = {
        "domain": domain,
        "recipients": recipients,
        "min_tls": env.get("MIN_TLS", "TLS1_2"),
        "max_message_bytes": 30 * 1024 * 1024,
        "prefix": "raw/inbound-test/",
        "relay": {"enabled": bool(relay_host), "host": relay_host, "port": int(env.get("RELAY_PORT", "25")),
                  "recipient": env.get("RELAY_RECIPIENT"), "mail_from": env.get("RELAY_MAIL_FROM", "PRESERVE")},
    }
    validate(cfg)
    return cfg


def validate(cfg):
    if cfg["min_tls"] not in ("TLS1_2", "TLS1_3"):
        raise ValueError("MIN_TLS must be TLS1_2 or TLS1_3")
    if not cfg["recipients"]:
        raise ValueError("at least one test recipient is required")
    r = cfg["relay"]
    if r["enabled"] and not r["recipient"]:
        raise ValueError("RELAY_RECIPIENT is required when RELAY_HOST is set (the real mailbox to deliver to)")
    if r["enabled"] and r["mail_from"] not in ("PRESERVE", "REPLACE"):
        raise ValueError("RELAY_MAIL_FROM must be PRESERVE or REPLACE")
    if not (1 <= len(cfg["prefix"]) <= 62):
        raise ValueError("the S3 prefix must be 1 to 62 characters")


# ---------------------------------------------------------------- builders (pure; tested without AWS)
def _recipient_is(address):
    return {"StringExpression": {"Evaluate": {"Attribute": "RECIPIENT"}, "Operator": "EQUALS", "Values": [address]}}


def build_policy_statements(cfg):
    """Default DENY; one ALLOW per test recipient that also needs the minimum TLS version."""
    return [{"Action": "ALLOW", "Conditions": [
        _recipient_is(address),
        {"TlsExpression": {"Evaluate": {"Attribute": "TLS_PROTOCOL"}, "Operator": "MINIMUM_TLS_VERSION",
                           "Value": cfg["min_tls"]}}]} for address in cfg["recipients"]]


def build_rules(role_arn, kms_arn, bucket, topic_arn, relay_id, cfg):
    actions = [
        {"WriteToS3": {"RoleArn": role_arn, "S3Bucket": bucket, "S3Prefix": cfg["prefix"],
                       "S3SseKmsKeyId": kms_arn, "ActionFailurePolicy": "CONTINUE"}},
        {"PublishToSns": {"TopicArn": topic_arn, "RoleArn": role_arn, "PayloadType": "HEADERS",
                          "ActionFailurePolicy": "CONTINUE"}},
    ]
    if cfg["relay"]["enabled"]:
        actions += [
            {"ReplaceRecipient": {"ReplaceWith": [cfg["relay"]["recipient"]]}},
            {"Relay": {"Relay": relay_id, "MailFrom": cfg["relay"]["mail_from"], "ActionFailurePolicy": "CONTINUE"}},
        ]
    return [{"Name": "fork", "Actions": actions}]


def role_trust_policy(account_id):
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ses.amazonaws.com"}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": account_id}}}]}


def role_permissions(bucket, prefix, kms_arn, topic_arn):
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": f"arn:aws:s3:::{bucket}/{prefix}*"},
        {"Effect": "Allow", "Action": ["s3:ListBucket"], "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Encrypt", "kms:Decrypt"], "Resource": kms_arn},
        {"Effect": "Allow", "Action": ["sns:Publish"], "Resource": topic_arn}]}


def queue_policy(queue_arn, topic_arn):
    return {"Version": "2012-10-17", "Statement": [{
        "Sid": "AllowTheTopic", "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}


# ---------------------------------------------------------------- state and AWS
def load_state():
    with open(STATE_FILE) as f:
        return json.load(f)


def save_state(state):
    with open(STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)


def _clients():
    import boto3
    return (boto3.client("mailmanager", region_name=REGION), boto3.client("sqs", region_name=REGION),
            boto3.client("sns", region_name=REGION), boto3.client("iam"), boto3.client("sts"))


def plan():
    cfg = config_from_env()
    st = load_state() if os.path.exists(STATE_FILE) else {}
    role = f"arn:aws:iam::<account>:role/{NAME_ROLE}"
    topic = f"arn:aws:sns:{REGION}:<account>:{NAME_TOPIC}"
    bucket, kms = st.get("bucket", "<bucket>"), st.get("kms_arn", "<kms-arn>")
    print(f"== Test domain {cfg['domain']}; recipients {cfg['recipients']}; relay {'ON' if cfg['relay']['enabled'] else 'off (stage 1)'}\n")
    print("== Traffic policy (default DENY)")
    print(json.dumps({"DefaultAction": "DENY", "MaxMessageSizeBytes": cfg["max_message_bytes"],
                      "PolicyStatements": build_policy_statements(cfg)}, indent=2))
    print("\n== Rule set")
    print(json.dumps(build_rules(role, kms, bucket, topic, "<relay-id>", cfg), indent=2))
    print("\n== Action role: trust, then permissions")
    print(json.dumps(role_trust_policy("<account>"), indent=2))
    print(json.dumps(role_permissions(bucket, cfg["prefix"], kms, topic), indent=2))
    print("\n== Queue policy")
    print(json.dumps(queue_policy(f"arn:aws:sqs:{REGION}:<account>:{NAME_QUEUE}", topic), indent=2))
    if cfg["relay"]["enabled"]:
        print(f"\n== Relay {cfg['relay']['host']}:{cfg['relay']['port']} (no authentication), delivering to {cfg['relay']['recipient']}")


def up():
    cfg = config_from_env()
    st = load_state()
    for k in ("bucket", "kms_arn"):
        if k not in st:
            sys.exit(f"State is missing {k}. Run: python gate_mailmanager.py storage")
    mm, sqs, sns, iam, sts = _clients()
    account = sts.get_caller_identity()["Account"]

    if "fork_role_arn" not in st:
        print("==> IAM role for the rule actions")
        try:
            st["fork_role_arn"] = iam.create_role(RoleName=NAME_ROLE,
                                                  AssumeRolePolicyDocument=json.dumps(role_trust_policy(account)))["Role"]["Arn"]
        except iam.exceptions.EntityAlreadyExistsException:
            st["fork_role_arn"] = iam.get_role(RoleName=NAME_ROLE)["Role"]["Arn"]
        save_state(st)
        print("    waiting for IAM propagation...")
        time.sleep(15)
    if "fork_topic_arn" not in st:
        print("==> SNS topic")
        st["fork_topic_arn"] = sns.create_topic(Name=NAME_TOPIC)["TopicArn"]
        save_state(st)
    iam.put_role_policy(RoleName=NAME_ROLE, PolicyName="fork-test-actions",
                        PolicyDocument=json.dumps(role_permissions(st["bucket"], cfg["prefix"], st["kms_arn"], st["fork_topic_arn"])))

    if "fork_queue_url" not in st:
        print("==> Queues and subscription")
        dlq_url = sqs.create_queue(QueueName=NAME_DLQ, Attributes={"SqsManagedSseEnabled": "true", "MessageRetentionPeriod": "1209600"})["QueueUrl"]
        dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        q_url = sqs.create_queue(QueueName=NAME_QUEUE, Attributes={
            "SqsManagedSseEnabled": "true", "VisibilityTimeout": "120", "MessageRetentionPeriod": "1209600",
            "ReceiveMessageWaitTimeSeconds": "20",
            "RedrivePolicy": json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": MAX_RECEIVE})})["QueueUrl"]
        q_arn = sqs.get_queue_attributes(QueueUrl=q_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
        sqs.set_queue_attributes(QueueUrl=q_url, Attributes={"Policy": json.dumps(queue_policy(q_arn, st["fork_topic_arn"]))})
        st["fork_sub_arn"] = sns.subscribe(TopicArn=st["fork_topic_arn"], Protocol="sqs", Endpoint=q_arn)["SubscriptionArn"]
        st.update(fork_queue_url=q_url, fork_queue_arn=q_arn, fork_dlq_url=dlq_url)
        save_state(st)

    if cfg["relay"]["enabled"] and "fork_relay_id" not in st:
        print(f"==> Relay {cfg['relay']['host']}:{cfg['relay']['port']}")
        st["fork_relay_id"] = mm.create_relay(RelayName=NAME_RELAY, ServerName=cfg["relay"]["host"],
                                              ServerPort=cfg["relay"]["port"], Authentication={"NoAuthentication": {}})["RelayId"]
        save_state(st)
    if "fork_tp_id" not in st:
        print("==> Traffic policy")
        st["fork_tp_id"] = mm.create_traffic_policy(TrafficPolicyName=NAME_TP, DefaultAction="DENY",
                                                    PolicyStatements=build_policy_statements(cfg),
                                                    MaxMessageSizeBytes=cfg["max_message_bytes"])["TrafficPolicyId"]
        save_state(st)
    rules = build_rules(st["fork_role_arn"], st["kms_arn"], st["bucket"], st["fork_topic_arn"], st.get("fork_relay_id"), cfg)
    if "fork_rs_id" not in st:
        print("==> Rule set")
        st["fork_rs_id"] = mm.create_rule_set(RuleSetName=NAME_RS, Rules=rules)["RuleSetId"]
        save_state(st)
    else:
        mm.update_rule_set(RuleSetId=st["fork_rs_id"], Rules=rules)   # re-running `up` applies a changed relay setting
    if "fork_ip_id" not in st:
        print("==> Ingress endpoint (OPEN)")
        st["fork_ip_id"] = mm.create_ingress_point(IngressPointName=NAME_IP, Type="OPEN", TrafficPolicyId=st["fork_tp_id"],
                                                   RuleSetId=st["fork_rs_id"])["IngressPointId"]
        save_state(st)
    status()
    print(f"""
NEXT
  1. Delegate {cfg['domain']} to a Route 53 hosted zone (add its NS records at the registrar), then add:
       MX  {cfg['domain']}   10 <A-record hostname above>.
     You can also send straight to the A-record hostname on port 25 with no DNS at all.
  2. Run:  python ../../../../code/EmailAnalysis/intake/sns_intake.py --once --dry-run
  3. Canary tests are in README.md. Stage 2: set RELAY_HOST and RELAY_RECIPIENT, then run `up` again.""")


def status():
    st = load_state()
    mm, sqs, *_ = _clients()
    if "fork_ip_id" not in st:
        print("Fork test endpoint not created.")
        return
    ip = mm.get_ingress_point(IngressPointId=st["fork_ip_id"])
    print(f"Endpoint {ip.get('IngressPointName')}  status={ip.get('Status')}  A-record hostname={ip.get('ARecord')}")
    for label, key in (("queue", "fork_queue_url"), ("dlq", "fork_dlq_url")):
        if st.get(key):
            a = sqs.get_queue_attributes(QueueUrl=st[key], AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
            print(f"{label}: visible={a['ApproximateNumberOfMessages']} in-flight={a['ApproximateNumberOfMessagesNotVisible']}")
    print("Relay:", st.get("fork_relay_id", "not created (stage 1)"))


def down():
    st = load_state()
    mm, sqs, sns, iam, _ = _clients()
    print("==> Deleting everything this script created (bucket and KMS key are kept)")
    if "fork_ip_id" in st:
        mm.delete_ingress_point(IngressPointId=st.pop("fork_ip_id"))
        print("    waiting for the endpoint to delete...")
        time.sleep(20)
    for key, fn, arg in (("fork_rs_id", mm.delete_rule_set, "RuleSetId"), ("fork_tp_id", mm.delete_traffic_policy, "TrafficPolicyId"),
                         ("fork_relay_id", mm.delete_relay, "RelayId")):
        if key in st:
            fn(**{arg: st.pop(key)})
    if "fork_sub_arn" in st:
        sns.unsubscribe(SubscriptionArn=st.pop("fork_sub_arn"))
    if "fork_topic_arn" in st:
        sns.delete_topic(TopicArn=st.pop("fork_topic_arn"))
    for key in ("fork_queue_url", "fork_dlq_url"):
        if key in st:
            sqs.delete_queue(QueueUrl=st.pop(key))
    st.pop("fork_queue_arn", None)
    if "fork_role_arn" in st:
        iam.delete_role_policy(RoleName=NAME_ROLE, PolicyName="fork-test-actions")
        iam.delete_role(RoleName=NAME_ROLE)
        st.pop("fork_role_arn")
    save_state(st)
    print("Done.")


if __name__ == "__main__":
    cmds = {"plan": plan, "up": up, "status": status, "down": down}
    if len(sys.argv) != 2 or sys.argv[1] not in cmds:
        sys.exit(f"Usage: {sys.argv[0]} {'|'.join(cmds)}")
    cmds[sys.argv[1]]()
