# gate

`gate_mailmanager.py` creates the SES Mail Manager traffic policy, rule set and ingress endpoint that would receive yo-ai.ai's inbound mail. It was received as-is. Use `python gate_mailmanager.py plan` to print what it would create (no AWS calls), then `up`, `apply`, `status` and `down`.

**What it does.** At SMTP it rejects any connection below TLS 1.2, any recipient not in its list, optionally listed sender IP ranges, and oversized messages. Everything else is stored unclassified under `raw/inbound/`. It never touches DNS.

**Run order.** `SKIP_JOURNAL_ENDPOINT=1 python ../phase1/phase1_mailmanager.py up` (missing from the repo), then `python ../phase1/phase1_eventing.py up`, then this script.

**Why it matters to the rest of the repo.** With Google as the MX you cannot set a TLS floor. With Mail Manager as the MX you can: this is the dictionary's `inbound-tls-minimum` control, enforced by your own server. A rejected message is never stored, so nothing in the event log shows it.

## Test environment: the three-way fork

`fork_test_mailmanager.py` (plan, up, status, down) builds a separate test endpoint for `inbound-test.yo-ai.ai`, so the apex MX is untouched. One rule forks each message three ways: raw copy to S3, a headers-only notification to SNS and then SQS and `../../../../code/EmailAnalysis/intake/sns_intake.py`, and (stage 2) a relay to a real mailbox. Nothing alters the message, and a failure in the S3 or SNS action never blocks delivery.

| Stage | Set | What you learn |
|---|---|---|
| 1 | nothing extra | Mail reaches S3 and the intake logs an `EmailReceived` event. `plan` shows exactly what will be created. |
| 2 | `RELAY_HOST=smtp.google.com`, `RELAY_RECIPIENT=<your real mailbox>`, then `up` again | The message reaches your inbox. Compare it with the S3 copy using `compare_eml.py`. |

Canaries, in order: a signed message over TLS 1.2 or higher; a message from a sender whose DMARC policy is `none`; TLS 1.1 and plaintext (use `tls_audit.py` against the endpoint hostname); a wrong recipient; a message to two test addresses (expect one S3 object and one event per recipient group); a large message. For each: is there one S3 object, one `EmailReceived` event with the right verdicts, and does `compare_eml.py` say UNALTERED? Also look at whether `tlsVersion` was captured.

Why the relay replaces the recipient: an unauthenticated relay can only deliver to a domain verified in SES, and the test address is not a mailbox anywhere. The visible `To` header is not changed.

## Checked

`python -m unittest test_gate_mailmanager test_fork_test_mailmanager` (also run by `check.py`): every request the scripts build is valid against the Mail Manager API model that ships with boto3, and the names it relies on exist there (`SENDER_IP`, `TLS_PROTOCOL`, `RECIPIENT`, `CIDR_MATCHES`, `MINIMUM_TLS_VERSION`, `TLS1_2`, `TLS1_3`). The model gives the maximum message size no upper limit, so confirm Mail Manager's real limit.

## Not checked (the script's own list, still open)

| Question | How to test it |
|---|---|
| Does a blocked CIDR beat a matching ALLOW? | Put your own IP in `blocked_cidrs`, `apply`, then try to send |
| Does a plaintext connection count as below the minimum TLS version? | `python ../../../../code/EmailAnalysis/tls_audit.py --host <A-record hostname> --rcpt <address>` |
| Does a message with several allowed recipients produce one object per recipient? | Send a canary to two allowed addresses. If so, dedupe on Message-ID plus content hash: the service's retry key alone will not do it, because each object has a different key |

## Missing, or not yet connected

- `phase1_mailmanager.py` (creates the KMS key, bucket and role) and `trust_classifier.py` (named in the script) are not in the repo.
- **Nothing delivers allowed mail from S3 to your Google mailbox.** The script says a cutover today would capture mail but not deliver it. Do not change the MX until that path exists.
- `../phase1/phase1_dns.py` reads the state file's `ip_id` (the journal endpoint), not this script's `gate_ip_id`, so it cannot probe the gate endpoint. Use `tls_audit.py` against the A-record hostname.
