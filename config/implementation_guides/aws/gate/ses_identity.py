#!/usr/bin/env python3
"""
ses_identity.py -- SES sending identity for host.example (gateway and agent mail).

    python ses_identity.py create      # config set (TLS REQUIRE) + domain identity + MAIL FROM + default config set
    python ses_identity.py records     # print the DNS records to publish (any DNS provider)
    python ses_identity.py apply-dns   # upsert them into Route 53 (HOSTED_ZONE_ID); --force to overwrite
    python ses_identity.py status      # verification, DKIM, MAIL FROM, sandbox/production
    python ses_identity.py test-send   # one plain message from the gateway address to RELEASE_TO

What it never touches: your existing SPF, MX or DMARC records on the apex. DMARC is not published
by this script; check what you already have first.

Records published (apex = DOMAIN):
  3 x CNAME  <token>._domainkey.DOMAIN  ->  <token>.<signing zone>      (Easy DKIM; proves ownership and signs mail)
  MX         bounce.DOMAIN              ->  10 feedback-smtp.REGION.amazonses.com   (custom MAIL FROM; exactly one MX)
  TXT        bounce.DOMAIN              ->  "v=spf1 include:amazonses.com ~all"     (SPF for the MAIL FROM subdomain only)

The MAIL FROM subdomain must not be one you use to receive mail. 'bounce' is safe; do not use 'journal'.
"""
import os
import sys

import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("REGION", "us-east-1")
DOMAIN = os.environ.get("DOMAIN", "host.example")          # a made-up name: nothing is created for it
MAIL_FROM_SUB = os.environ.get("MAIL_FROM_SUB", "bounce")
CONFIG_SET = os.environ.get("CONFIG_SET", "trustedsender-tls-required")
GATEWAY_FROM = os.environ.get("GATEWAY_FROM", f"quarantine@{DOMAIN}")
RELEASE_TO = os.environ.get("RELEASE_TO", f"person@{DOMAIN}")
ZONE_ID = os.environ.get("HOSTED_ZONE_ID")
TTL = int(os.environ.get("DNS_TTL", "300"))
MAIL_FROM = f"{MAIL_FROM_SUB}.{DOMAIN}"

ses = boto3.client("sesv2", region_name=REGION)


def create():
    if DOMAIN.endswith(".example"):
        sys.exit("Set DOMAIN to your own domain first, for example: set DOMAIN=mail.your-domain")
    print(f"==> Configuration set {CONFIG_SET} (TLS required for delivery)")
    try:
        ses.create_configuration_set(
            ConfigurationSetName=CONFIG_SET,
            DeliveryOptions={"TlsPolicy": "REQUIRE"},
            SendingOptions={"SendingEnabled": True},
        )
    except ClientError as e:
        if e.response["Error"]["Code"] != "AlreadyExistsException":
            raise
        print("    already exists")

    print(f"==> Domain identity {DOMAIN} (Easy DKIM, default 2048-bit)")
    try:
        ses.create_email_identity(EmailIdentity=DOMAIN)
    except ClientError as e:
        if e.response["Error"]["Code"] != "AlreadyExistsException":
            raise
        print("    already exists")

    print(f"==> Custom MAIL FROM {MAIL_FROM} (falls back to the SES default if its MX goes missing)")
    ses.put_email_identity_mail_from_attributes(
        EmailIdentity=DOMAIN, MailFromDomain=MAIL_FROM, BehaviorOnMxFailure="USE_DEFAULT_VALUE"
    )

    print("==> Default configuration set on the identity (so TLS REQUIRE applies even if a sender forgets it)")
    ses.put_email_identity_configuration_set_attributes(
        EmailIdentity=DOMAIN, ConfigurationSetName=CONFIG_SET
    )
    print("\nNext: `records`, publish them, wait, then `status`.")


def records():
    ident = ses.get_email_identity(EmailIdentity=DOMAIN)
    dkim = ident["DkimAttributes"]
    tokens = dkim.get("Tokens", [])
    zone = dkim.get("SigningHostedZone")
    if not zone:
        zone = "dkim.amazonses.com"
        print("(SigningHostedZone not returned; assuming dkim.amazonses.com. Compare with the SES console.)\n")
    out = [("CNAME", f"{t}._domainkey.{DOMAIN}", f"{t}.{zone}") for t in tokens]
    out.append(("MX", MAIL_FROM, f"10 feedback-smtp.{REGION}.amazonses.com"))
    out.append(("TXT", MAIL_FROM, '"v=spf1 include:amazonses.com ~all"'))
    return out


def show_records():
    print("Publish these (TTL %d):" % TTL)
    for t, n, v in records():
        print(f"  {t:<5} {n}\n        -> {v}")
    print("\nNot included: DMARC. Check `_dmarc.%s` first; do not overwrite an existing policy." % DOMAIN)


def apply_dns(force):
    if not ZONE_ID:
        sys.exit("Set HOSTED_ZONE_ID, or use `records` and enter them by hand.")
    r53 = boto3.client("route53")
    zone = r53.get_hosted_zone(Id=ZONE_ID)["HostedZone"]["Name"].rstrip(".")
    if not DOMAIN.endswith(zone):
        sys.exit(f"{DOMAIN} is not inside hosted zone {zone}.")
    recs = records()
    for t, n, _ in recs:
        found = r53.list_resource_record_sets(HostedZoneId=ZONE_ID, StartRecordName=n, StartRecordType=t, MaxItems="1")
        for e in found["ResourceRecordSets"]:
            if e["Name"].rstrip(".") == n and e["Type"] == t and not force:
                sys.exit(f"{t} {n} already exists: {[v['Value'] for v in e['ResourceRecords']]}. Use --force to overwrite.")
    changes = [{"Action": "UPSERT", "ResourceRecordSet": {
        "Name": n, "Type": t, "TTL": TTL, "ResourceRecords": [{"Value": v}]}} for t, n, v in recs]
    resp = r53.change_resource_record_sets(
        HostedZoneId=ZONE_ID, ChangeBatch={"Comment": "SES identity records", "Changes": changes})
    print("Submitted:", resp["ChangeInfo"]["Id"], resp["ChangeInfo"]["Status"])


def status():
    i = ses.get_email_identity(EmailIdentity=DOMAIN)
    mf = i.get("MailFromAttributes", {})
    print(f"Verified for sending : {i.get('VerifiedForSendingStatus')}")
    print(f"DKIM status          : {i['DkimAttributes'].get('Status')}  (SUCCESS when the CNAMEs are found)")
    print(f"MAIL FROM            : {mf.get('MailFromDomain')}  status={mf.get('MailFromDomainStatus')}")
    print(f"Default config set   : {i.get('ConfigurationSetName')}")
    cs = ses.get_configuration_set(ConfigurationSetName=CONFIG_SET)
    print(f"TLS policy           : {cs.get('DeliveryOptions', {}).get('TlsPolicy')}  (must be REQUIRE)")
    acct = ses.get_account()
    print(f"Production access    : {acct.get('ProductionAccessEnabled')}  "
          f"(False = sandbox: recipients must be verified)")


def test_send():
    r = ses.send_email(
        FromEmailAddress=GATEWAY_FROM,
        Destination={"ToAddresses": [RELEASE_TO]},
        Content={"Simple": {
            "Subject": {"Data": "SES identity test", "Charset": "UTF-8"},
            "Body": {"Text": {"Data": "Test from the gateway identity. Open 'Show original' and check "
                                      "SPF, DKIM and DMARC.", "Charset": "UTF-8"}},
        }},
        ConfigurationSetName=CONFIG_SET,
    )
    print("Sent. MessageId:", r["MessageId"])
    print("In Gmail: Show original -> expect SPF: PASS, DKIM: PASS (d=%s), DMARC: PASS." % DOMAIN)


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "create":
        create()
    elif cmd == "records":
        show_records()
    elif cmd == "apply-dns":
        apply_dns("--force" in sys.argv)
    elif cmd == "status":
        status()
    elif cmd == "test-send":
        test_send()
    else:
        sys.exit("Usage: ses_identity.py create|records|apply-dns [--force]|status|test-send")
