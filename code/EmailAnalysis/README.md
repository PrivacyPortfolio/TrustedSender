# EmailAnalysis

`tls_audit.py` was received as-is and has not been run or changed. `intake/sns_intake.py` and `compare_eml.py` are new and tested.

| File | What it does |
|---|---|
| `tls_audit.py` | Probes a mail server (or every MX of a domain) for STARTTLS, each TLS version and the certificate, and saves hashed JSON evidence. Exit code 0 = policy met, 1 = violation, 2 = could not audit. Needs the `openssl` command. The dictionary's `TlsAuditCompleted` event is its summary. |
| `intake/sns_intake.py` | Reads Mail Manager "Publish to SNS" notifications (through SQS), finds the raw message in S3, hashes it, parses the headers and verdicts, and logs an `EmailReceived` event through `TrustedSenderService` as the system. Records no address or subject. Run `python sns_intake.py --once --dry-run`, or deploy `handler` behind an SQS event source. |
| `compare_eml.py` | `python compare_eml.py stored.eml delivered.eml` says whether a message was delivered unaltered, and names any header that changed or went missing. |
