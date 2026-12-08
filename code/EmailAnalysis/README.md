# EmailAnalysis

`tls_audit.py` and `intake/phase1_consumer.py` were received as-is and have not been run or changed. `intake/sns_intake.py` and `compare_eml.py` are new and tested.

| File | What it does |
|---|---|
| `tls_audit.py` | Probes a mail server (or every MX of a domain) for STARTTLS, each TLS version and the certificate, and saves hashed JSON evidence. Exit code 0 = policy met, 1 = violation, 2 = could not audit. Needs the `openssl` command. The dictionary's `TlsAuditCompleted` event is its summary. |
| `intake/phase1_consumer.py` | Reads S3 `ObjectCreated` events from SQS, hashes each `.eml` in one streamed read, parses the correlation headers and writes a pointer record to an event log. |

| `intake/sns_intake.py` | Reads Mail Manager "Publish to SNS" notifications (through SQS), finds the raw message in S3, hashes it, parses the headers and verdicts, and logs an `EmailReceived` event through `TrustedSenderService` as the system. Records no address or subject. Run `python sns_intake.py --once --dry-run`, or deploy `handler` behind an SQS event source. |
| `compare_eml.py` | `python compare_eml.py stored.eml delivered.eml` says whether a message was delivered unaltered, and names any header that changed or went missing. |

`sns_intake.py` replaces the S3-event consumer for the fork's inbound mail. The old consumer is still the model for sent-mail capture.

## Wiring the older consumer to the service (not done)

- Replace its sink with `TrustedSenderService.process_event` as the system principal. Its deterministic `eventId` (a hash of bucket, key and version) is the retry key. The bucket must be versioned.
- Map `email.sent.captured` and `email.received.archived` to `EmailSent` and `EmailReceived`, and put the S3 pointer, hash and integrity result in internal evidence.
- `X-Task-Id` and `X-Context-Id` are the `a2a-task-id` and `a2a-context-id` aliases; its Message-ID lookup is the `provider-message-id` join.
- It records no addresses by default. Resolving From and To to `identifier-id`s belongs here, and is not built.
- It never reads the `Received` headers, so no TLS version is captured.
