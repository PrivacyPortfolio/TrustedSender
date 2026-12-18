# gate

`gate_mailmanager.py` creates the SES Mail Manager traffic policy, rule set and ingress endpoint that would receive yo-ai.ai's inbound mail. It was received as-is. Use `python gate_mailmanager.py plan` to print what it would create (no AWS calls), then `up`, `apply`, `status` and `down`.

**What it does.** At SMTP it rejects any connection below TLS 1.2, any recipient not in its list, optionally listed sender IP ranges, and oversized messages. Everything else is stored unclassified under `raw/inbound/`. It never touches DNS.

## Setup scripts

| Script | What it does |
|---|---|
| `gate/gate_mailmanager.py` | `storage` creates the KMS key, mail bucket and role; `up` creates the gate |
| `gate/ses_identity.py` | SES sending identity, DKIM, custom MAIL FROM, required TLS |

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
| Does an address list accept `@example.org` domain entries, and what are its member limits? | `mailmanager_policy_adapter.py` sends entries as written; register one domain entry in dev and read it back with `ListMembersOfAddressList` |
| Does `Drop` end evaluation of the remaining rules for that recipient, as documented? | Put your own address on the block list, send a canary, and check the S3 copy exists but nothing was delivered or announced twice |
| Does the traffic policy refusing a connection leave any record? | Send from a denied range in dev, then look in CloudWatch and the ingress point's metrics. If there is none, refusals cannot appear in the event log |
| Does a failed `PublishToSns` (policy `CONTINUE`) leave the `EmailReceived` event to the sweeper? | Break the topic policy in dev, send a canary, confirm the S3 object exists and the sweeper logs the event |
| Does `Bounce` then `Drop` send one bounce, and what does it do to the sender's reputation score? | Set `on_block` to `reject` in dev with a throwaway sender |

## Policy adapter

`gate/mailmanager_policy_adapter.py` applies a vendor-neutral policy (`code/TrustedSenderService/policy_adapter.py`) to this
gate: it updates the traffic policy, the rule set and the sender block list, and leaves their creation to
`gate_mailmanager.py up`. It is a skeleton: requests are validated against the boto3 model in
`gate/tests/test_mailmanager_policy_adapter.py`, and nothing has run against AWS. It logs what it does with the events added in dictionary 3.1.0.

`gate/applier_app.py` is the Lambda entry that the events table's stream calls for each `MailPolicyChanged`: it builds the applier from the DynamoDB and S3 stores and this adapter, with the settings the template passes as environment variables. `gate/tests/test_applier_app.py` runs a policy change through the real API router, the stream-shaped event, the applier and a fake Mail Manager on moto. The resources that run it are `EnableApplier` in `../sam/template.yaml`; its README lists what it needs first.

`gate/replay_policy.py` applies the decided changes that have no `MailPolicyApplied`, which is what to run when the dead-letter alarm goes off. It is a dry run unless given `--apply`, applies oldest first as the stream would have, stops at a transient error, and prints only event ids, kinds and outcomes. Its tests are `gate/tests/test_replay_policy.py`.

## Missing, or not yet connected

- **Nothing delivers allowed mail from S3 to your Google mailbox.** The script says a cutover today would capture mail but not deliver it. Do not change the MX until that path exists.
