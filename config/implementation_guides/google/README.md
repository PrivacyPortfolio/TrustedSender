# Google Workspace

Notes from Google's documentation reviewed in November 2026. Check the current pages before relying on them.

- **Secure transport (TLS) compliance** is a Gmail setting with an address list of addresses or domains. It applies to inbound mail, outbound mail or both. For inbound, Gmail matches the From sender exactly against the list; for outbound it matches recipients.
- Mail that is not over TLS is rejected (inbound; the sender gets a bounce and the admin is not notified) or bounces (outbound). Options include requiring a CA-signed certificate and hostname verification.
- The setting requires TLS. The documentation found describes no way to set a minimum version, so "TLS 1.2 or higher" is not something it can enforce. Workspace supports TLS 1.0 to 1.3.
- As observed on 28 Nov 2026, yo-ai.ai's MX is `smtp.google.com`, and neither `_mta-sts` nor `_smtp._tls` is published. With Google as the MX you cannot set a TLS floor there; MTA-STS in enforce mode is the way to ask supporting senders for validated TLS 1.2 or higher.
- Relevant dictionary controls: `tls-required-listed-senders`, `outbound-tls-required`, `mta-sts-policy`, `tls-rpt-record`.
