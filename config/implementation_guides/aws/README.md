# AWS

## The `phase1/` scripts (received as-is; not run here)

They all read `.phase1_state.json`, which `phase1_mailmanager.py` writes. **That script is not in the repo**; add it before running these.

| Order | Script | What it does |
|---|---|---|
| 1 | `phase1_mailmanager.py` (missing) | Creates the Mail Manager ingress endpoint and the raw-mail bucket |
| 2 | `phase1_eventing.py up` | S3 ObjectCreated to SQS with a dead-letter queue and two alarms (dead letters; oldest message over 15 minutes) |
| 3 | `phase1_dns.py plan / apply / verify / probe` | Points `journal.yo-ai.ai` at the endpoint; `probe` checks STARTTLS and recipient policy and sends no mail |
| 4 | `phase1_ses_identity.py create / records / apply-dns / status / test-send` | SES identity, DKIM, custom MAIL FROM and a TLS-required configuration set |

The Route 53 upsert code is duplicated in `phase1_dns.py` and `phase1_ses_identity.py`; it should become one shared function.

## The inbound gate (`gate/`)

`gate_mailmanager.py` creates the traffic policy, rule set and ingress endpoint that would receive yo-ai.ai's inbound mail: it refuses connections below TLS 1.2 and unknown recipients at SMTP and stores the rest. Run it after `phase1_mailmanager.py up` (with `SKIP_JOURNAL_ENDPOINT=1`) and `phase1_eventing.py up`. It never touches DNS. `gate/README.md` says what is checked, what is not, and what is missing.

`gate/fork_test_mailmanager.py` builds the test environment for the inbound three-way fork (S3, SNS to SQS to `sns_intake.py`, and an optional relay). Hostnames, certificates and DNS migration are in `hosting-and-dns.md`.

## TrustedSenderService on AWS

1. **Table:** `dynamodb_store.create_table(boto3.client("dynamodb"), "yo-ai-events")`, or the same settings in your infrastructure code: key `pk`, a sparse index on `unpublished`, a stream of new images, TTL on `expires_at`.
2. **Forwarder:** a Lambda running `forwarder.handler`, with `TABLE_NAME`, `KAFKA_TOPIC`, `KAFKA_CONFIG` (JSON, no secrets) and `DICTIONARY_PATH`. Fill the placeholders in `forwarder-event-source-mapping.json`, then `aws lambda create-event-source-mapping --cli-input-json file://forwarder-event-source-mapping.json`.
3. **Sweeper:** a Lambda running `forwarder.sweeper_handler` on a schedule (for example every 5 minutes), with `SWEEP_GRACE_SECONDS` and `SWEEP_LIMIT`.
4. **Alarms:** the stream's `IteratorAge`, the failure queue's depth, and the sweep log line's `oldest_age_ms`, `failed` and `poison`.
5. **Prove it:** run `race_check.py` against a dev table.

## Four clocks, kept separate

| Clock | Value | Controls |
|---|---|---|
| Stream retention | 24 hours, fixed | How long the stream keeps a change |
| Mapping retry limits | 5 tries or 1 hour | When Lambda stops retrying a record (must stay under 24 hours) |
| Sweeper grace | 5 minutes | When the table-based safety net re-sends an unpublished event |
| Idempotency TTL | 7 days, `idempotency_ttl_seconds` | How long a retry key is remembered; independent of the stream |

DynamoDB deletes expired items lazily, often within days, so an expired but undeleted retry key still counts as bound.
