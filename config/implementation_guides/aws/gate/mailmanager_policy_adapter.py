"""mailmanager_policy_adapter.py -- applies a vendor-neutral mail policy (code/TrustedSenderService/policy_adapter.py)
to the SES Mail Manager gateway that gate_mailmanager.py creates.

SKELETON. The request builders are checked against the Mail Manager API model that ships with boto3
(tests/test_mailmanager_policy_adapter.py). Nothing here has run against AWS.

Division of labour: gate_mailmanager.py CREATES the traffic policy, rule set and ingress point once. This adapter
only UPDATES them (and the sender address list) from a policy, so a policy change is one logged decision, not a
script run. It needs the ids and ARNs that `gate_mailmanager.py up` saved (AwsConfig.from_gate_state).

How the three policy kinds map:

  connection -> UpdateTrafficPolicy        DefaultAction DENY; an ALLOW statement per recipient that also requires the
                                           minimum TLS; DENY statements for refused IP ranges; the size limit
  handling   -> UpdateRuleSet              rule 1 copies EVERY message (WriteToS3, then PublishToSns, both CONTINUE);
                                           the rules after it act on blocked senders (Drop, or Bounce then Drop)
  addresses  -> Register/DeregisterMember  the block list is an address list the rules refer to; only the difference
                                           from what is there is sent

What the gateway does NOT do, on purpose: classify, hold, or deliver. It stores and announces every message; this
service judges it; delivery from S3 is a separate path (see the gate README's cutover checklist). So the 'allow' and
'hold' lists have no edge effect here and the adapter says so in the notes.

Unverified (see the README 'Not checked' table): whether an address list accepts '@domain' entries; the member
limits; whether Drop ends evaluation of the remaining rules for a recipient exactly as documented; whether the traffic
policy refusing a connection leaves any record.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "..", "code", "TrustedSenderService"))
import policy_adapter as pa  # noqa: E402

try:
    from botocore.exceptions import ClientError, ConnectionError as BotoConnectionError, ReadTimeoutError
except ImportError:  # pragma: no cover - the adapter needs boto3 to run; the neutral module does not
    ClientError = BotoConnectionError = ReadTimeoutError = ()

IMPLEMENTATION = "aws-ses-mailmanager"
TRANSIENT_CODES = {"ThrottlingException", "InternalServerException", "ServiceUnavailableException", "RequestTimeout",
                   "RequestTimeoutException", "ProvisionedThroughputExceededException"}
TLS = {"1.2": "TLS1_2", "1.3": "TLS1_3"}
MAX_MEMBER_CHANGES = 500          # per apply. Beyond this use an address-list import job (not built).
DOMAIN_ENTRY = "@"                # a neutral '@example.org' entry; UNVERIFIED how the address list wants a domain


@dataclass(frozen=True)
class AwsConfig:
    traffic_policy_id: str
    rule_set_id: str
    role_arn: str            # role Mail Manager assumes for S3 and SNS (gate_mailmanager.role_permissions)
    kms_arn: str
    bucket: str
    topic_arn: str           # the SNS topic sns_intake.py reads, via its queue
    inbound_prefix: str = "raw/inbound/"
    block_list_name: str = "ts-block"
    bounce_sender: str | None = None   # required only when handling.on_block == 'reject'

    @classmethod
    def from_gate_state(cls, state: dict, *, topic_arn: str, **extra) -> "AwsConfig":
        """state: what gate_mailmanager.save_state wrote (gate_tp_id, gate_rs_id, role_arn, kms_arn, bucket)."""
        return cls(traffic_policy_id=state["gate_tp_id"], rule_set_id=state["gate_rs_id"], role_arn=state["role_arn"],
                   kms_arn=state["kms_arn"], bucket=state["bucket"], topic_arn=topic_arn, **extra)


# ------------------------------------------------------------------ pure request builders
def _recipient_is(pattern: str) -> dict:
    if pattern.startswith("@"):
        return {"StringExpression": {"Evaluate": {"Attribute": "RECIPIENT"}, "Operator": "ENDS_WITH", "Values": [pattern]}}
    return {"StringExpression": {"Evaluate": {"Attribute": "RECIPIENT"}, "Operator": "EQUALS", "Values": [pattern]}}


def build_traffic_policy(policy: pa.ConnectionPolicy) -> dict:
    """Keyword arguments for update_traffic_policy (without the id)."""
    statements = []
    v4 = [c for c in policy.deny_ips if ":" not in c]
    v6 = [c for c in policy.deny_ips if ":" in c]
    if v4:
        statements.append({"Action": "DENY", "Conditions": [{"IpExpression": {
            "Evaluate": {"Attribute": "SENDER_IP"}, "Operator": "CIDR_MATCHES", "Values": v4}}]})
    if v6:
        statements.append({"Action": "DENY", "Conditions": [{"Ipv6Expression": {
            "Evaluate": {"Attribute": "SENDER_IPV6"}, "Operator": "CIDR_MATCHES", "Values": v6}}]})
    for recipient in policy.recipients:
        statements.append({"Action": "ALLOW", "Conditions": [
            _recipient_is(recipient),
            {"TlsExpression": {"Evaluate": {"Attribute": "TLS_PROTOCOL"}, "Operator": "MINIMUM_TLS_VERSION",
                               "Value": TLS[policy.min_tls]}}]})
    return {"PolicyStatements": statements, "DefaultAction": "DENY", "MaxMessageSizeBytes": policy.max_message_bytes}


def build_rules(policy: pa.HandlingPolicy, block_list_arn: str, cfg: AwsConfig) -> list:
    """The whole rule list (update_rule_set replaces it). Order matters: copy first."""
    if policy.on_block == "reject" and not cfg.bounce_sender:
        raise pa.PermanentError("bounce_sender_not_configured")
    copy = {"Name": "ts-copy", "Actions": [
        {"WriteToS3": {"RoleArn": cfg.role_arn, "S3Bucket": cfg.bucket, "S3Prefix": cfg.inbound_prefix,
                       "S3SseKmsKeyId": cfg.kms_arn, "ActionFailurePolicy": "CONTINUE"}},
        {"PublishToSns": {"TopicArn": cfg.topic_arn, "RoleArn": cfg.role_arn, "PayloadType": "HEADERS",
                          "ActionFailurePolicy": "CONTINUE"}}]}
    if policy.on_block == "discard":
        disposition = [{"Drop": {}}]
    else:  # bounce, then end evaluation. DROP if the bounce itself fails: the message is already copied and logged.
        disposition = [{"Bounce": {"RoleArn": cfg.role_arn, "Sender": cfg.bounce_sender, "StatusCode": "5.7.1",
                                   "SmtpReplyCode": "550", "DiagnosticMessage": "Rejected by recipient policy",
                                   "ActionFailurePolicy": "DROP"}},
                       {"Drop": {}}]
    blocked = [{"BooleanExpression": {"Evaluate": {"IsInAddressList": {"Attribute": attribute, "AddressLists": [block_list_arn]}},
                                      "Operator": "IS_TRUE"}} for attribute in ("MAIL_FROM", "FROM")]
    # One rule per attribute: all Conditions of a rule must match, so envelope sender and From header need two rules.
    return [copy,
            {"Name": "ts-block-envelope", "Conditions": [blocked[0]], "Actions": disposition},
            {"Name": "ts-block-header", "Conditions": [blocked[1]], "Actions": disposition}]


# ------------------------------------------------------------------ the adapter
class AwsMailManagerAdapter(pa.PolicyAdapter):
    implementation = IMPLEMENTATION

    def __init__(self, mm, cfg: AwsConfig):
        self._mm, self._cfg = mm, cfg
        self._list: tuple[str, str] | None = None   # (id, arn) of the block list, once found or created

    def apply(self, policy) -> pa.ApplyResult:
        try:
            if isinstance(policy, pa.ConnectionPolicy):
                return self._connection(policy)
            if isinstance(policy, pa.HandlingPolicy):
                return self._handling(policy)
            if isinstance(policy, pa.AddressPolicy):
                return self._addresses(policy)
            raise pa.PermanentError("unsupported_policy_kind")
        except (ClientError, BotoConnectionError, ReadTimeoutError) as exc:
            raise self._classify(exc) from exc

    # -------------------------------------------------------------- kinds
    def _connection(self, policy):
        want = build_traffic_policy(policy)
        have = self._mm.get_traffic_policy(TrafficPolicyId=self._cfg.traffic_policy_id)
        if all(have.get(k) == v for k, v in want.items()):
            return pa.ApplyResult("unchanged")
        self._mm.update_traffic_policy(TrafficPolicyId=self._cfg.traffic_policy_id, **want)
        return pa.ApplyResult("applied")

    def _handling(self, policy):
        _, arn = self._block_list()
        want = build_rules(policy, arn, self._cfg)
        have = self._mm.get_rule_set(RuleSetId=self._cfg.rule_set_id)
        if have.get("Rules") == want:
            return pa.ApplyResult("unchanged")
        self._mm.update_rule_set(RuleSetId=self._cfg.rule_set_id, Rules=want)
        return pa.ApplyResult("applied")

    def _addresses(self, policy):
        list_id, _ = self._block_list()
        have, want = set(self._members(list_id)), set(policy.block)
        add, remove = sorted(want - have), sorted(have - want)
        notes = []
        if policy.allow or policy.hold:
            notes.append("allow and hold lists have no edge effect on this gateway: it stores every message and delivery is withheld elsewhere")
        if len(add) + len(remove) > MAX_MEMBER_CHANGES:
            raise pa.PermanentError("too_many_changes")      # an import job is the right tool; not built
        for address in add:
            self._mm.register_member_to_address_list(AddressListId=list_id, Address=address)
        for address in remove:
            self._mm.deregister_member_from_address_list(AddressListId=list_id, Address=address)
        return pa.ApplyResult("applied" if add or remove else "unchanged", tuple(notes))

    # -------------------------------------------------------------- helpers
    def _block_list(self) -> tuple[str, str]:
        if self._list:
            return self._list
        name, token = self._cfg.block_list_name, None
        while True:
            page = self._mm.list_address_lists(**({"NextToken": token} if token else {}))
            for item in page.get("AddressLists", []):
                if item["AddressListName"] == name:
                    self._list = (item["AddressListId"], item["AddressListArn"])
                    return self._list
            token = page.get("NextToken")
            if not token:
                break
        list_id = self._mm.create_address_list(AddressListName=name)["AddressListId"]
        self._list = (list_id, self._mm.get_address_list(AddressListId=list_id)["AddressListArn"])
        return self._list

    def _members(self, list_id: str):
        token = None
        while True:
            page = self._mm.list_members_of_address_list(AddressListId=list_id, **({"NextToken": token} if token else {}))
            for item in page.get("Addresses", []):
                yield item["Address"].lower()
            token = page.get("NextToken")
            if not token:
                return

    @staticmethod
    def _classify(exc) -> Exception:
        if isinstance(exc, ClientError):
            code = exc.response.get("Error", {}).get("Code", "")
            return pa.TransientError(code) if code in TRANSIENT_CODES else pa.PermanentError(code.lower() or "aws_error")
        return pa.TransientError(type(exc).__name__)
