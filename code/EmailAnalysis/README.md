# EmailAnalysis

`tls_audit.py` was received as-is and has not been run or changed. `intake/sns_intake.py` and `compare_eml.py` are new and tested.

| File | What it does |
|---|---|
| `tls_audit.py` | Probes a mail server (or every MX of a domain) for STARTTLS, each TLS version and the certificate, and saves hashed JSON evidence. Exit code 0 = policy met, 1 = violation, 2 = could not audit. Needs the `openssl` command. The dictionary's `TlsAuditCompleted` event is its summary. |
| `intake/sns_intake.py` | Reads Mail Manager "Publish to SNS" notifications (through SQS), finds the raw message in S3, hashes it, parses the headers and verdicts, and logs an `EmailReceived` event through `TrustedSenderService` as the system. Records no address or subject. Run `python sns_intake.py --once --dry-run`, or deploy `handler` behind an SQS event source. |
| `trust_classifier.py` | `classify(raw_message, lists, own_domains=...)` judges one message: allow, hold or block. The most specific list entry decides (address over domain, block over allow); a block needs no authentication; an allow counts only with a DKIM signature that verifies and aligns with the From domain; everything else is held. Pure: reads no S3, logs nothing. Tests: `tests/test_trust_classifier.py` (15) and `tests/test_trust_classifier_extra.py` (14, spoofing and failure cases). Nothing calls it yet (BACKLOG 19, 33). |
| `compare_eml.py` | `python compare_eml.py stored.eml delivered.eml` says whether a message was delivered unaltered, and names any header that changed or went missing. |
