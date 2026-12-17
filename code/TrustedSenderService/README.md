# TrustedSenderService

Logs TrustedSender events once, safely, and passes only their public form downstream.

| File | What it does |
|---|---|
| `trusted_sender_service.py` | `process_event(event, principal=...)`: validate, authorize, mint the event ID, one atomic write. Also `public_projection` (the one definition of what may leave) and `public_schema` (generates the contract). |
| `dynamodb_store.py` | The event log on DynamoDB, with `create_table`. `record_event` is one transaction. |
| `forwarder.py` | Lambda entry points: `handler` (triggered by the table's stream) and `sweeper_handler` (scheduled). |
| `kafka_publisher.py` | Sends a projection to Kafka and waits for the acknowledgement. |
| `idmint.py` | ID minting primitives (random, no personal data). |
| `race_check.py` | Run against **real** DynamoDB to prove racing retries create one event. |
| `contract/trusted-sender-event.schema.json` | The public event contract, generated: `python trusted_sender_service.py ../data-dictionary/dictionary.source.json > contract/trusted-sender-event.schema.json` |
| `registry.py` | Address lookup and sender class, in memory or on its own DynamoDB table |
| `registration_intake.py` | Registration page payload to a pending TrustedSender; accept after verification |
| `verification.py` | Single-use link that proves the contact address; sending is stubbed |
| `confirm_handler.py` | Endpoint behind the confirm page; not deployed |
| `oauth_clients.py` | A client is an Entity with a public key, an MFA state and least-privilege defaults (read scope, `viewer` role). Memory and DynamoDB stores, `create_table`. |
| `onboarding.py` | Two factors, then a key: TOTP enrolment, then a public key registered with a fresh code. Five wrong codes lock for 15 minutes. |
| `totp.py` | RFC 6238, standard library only. A code works once. |
| `oauth_tokens.py` | `POST /oauth/token`: client credentials with `private_key_jwt` (ES256 or EdDSA only), single-use `jti`, short-lived access tokens signed by `LocalSigner` or `KmsSigner`. |
| `authorizer.py` | Lambda authorizer: verifies the token, re-reads the client on every request (revocation is immediate), returns the context the API handler turns into a `Principal`. |
| `policy_adapter.py` | SKELETON. Vendor-neutral mail policy (connection, handling, addresses), its canonical SHA-256, the adapter contract, and `PolicyApplier`, which turns a logged `MailPolicyChanged` into a gateway change and a `MailPolicyApplied` event. Needs `data-dictionary/patches/mail-policy.patch.json`. The AWS implementation is `config/implementation_guides/aws/gate/mailmanager_policy_adapter.py`, and its Lambda entry is `applier_app.py` in the same folder. |
| `tests/` | 76+ tests (`pip install -r requirements-dev.txt` first). |

## How an event travels

1. The caller's authentication layer builds a verified `Principal`; the processor never trusts an actor written in the event body.
2. `process_event` validates against the dictionary, checks the event's rule in `eventAuthorization` (system, or a role that grants a decision), mints the event ID, then writes the retry binding and the internal record in one transaction. A retry gets the first event back.
3. In production the processor has no publisher. The table's stream triggers the forwarder, which publishes the public projection to Kafka, marks the event published and writes one log line (`event_id`, `type`, `program`).
4. The sweeper republishes anything still unpublished after a grace period. The table is the truth; the stream is only a fast trigger.

Stream and retry settings: `config/implementation_guides/aws/forwarder-event-source-mapping.json`; setup notes: `config/implementation_guides/aws/README.md`.

## Not built yet

The role lookup store (`RepresentationStore`; only an in-memory test version exists), the SQS intake handler, the API handler behind the authorizer, MSK authentication. `KmsSigner` and `KmsSealer` have not been run against AWS.
