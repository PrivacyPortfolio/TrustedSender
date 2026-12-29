# Google Workspace → journal endpoint (Mail Manager): routing runbook for SENT mail

Google Admin console routing is configured by hand; I found no public API for these settings.
Menu labels change over time, so match by meaning. Needs the Gmail Settings administrator privilege.

## 0. Preconditions

- [ ] Choose a SECRET capture address and keep it out of DNS, docs and email:
      `python -c "import secrets; print('cap-' + secrets.token_hex(8))"` then
      `<that>@journal.host.example`. Export it as `JOURNAL_ADDR` before running `phase1_mailmanager.py up`
      and `phase1_dns.py probe`, and run `up` with `PREFIX=raw/journal/` so sent copies land under that prefix.
      (An unguessable recipient is the main control against strangers injecting fake "sent" records.)
- [ ] `phase1_mailmanager.py up` and `phase1_eventing.py up` are done.
- [ ] `phase1_dns.py apply` (or manual entry) is done and `phase1_dns.py verify` says OK.
- [ ] `phase1_dns.py probe` passed from a network that allows outbound port 25:
      TLS verified, journal recipient accepted over TLS, wrong recipient and no-TLS rejected.
- [ ] `journal.host.example` is **not** added to Workspace as a domain or domain alias. Google treats a
      subdomain of a verified domain as internal, so an explicit route (step 1) is required.

## 1. Add the mail route (Hosts)

Admin console → Apps → Google Workspace → Gmail → **Hosts** → **Add route**

| Field | Value |
|---|---|
| Name | `trustedsender-journal-mailmanager` |
| Specify email server | Single host |
| Hostname | `journal.host.example` |
| Port | `25` |
| Perform MX lookup on host | **checked** (Google follows the MX record you published) |
| Require mail to be transmitted over a secure transport (TLS) | **checked** |
| Require CA signed certificate | **checked** |
| Validate certificate hostname | **checked** |

Click **Test TLS connection** BEFORE saving. If it reports a certificate validation error, stop:
a saved route with a failing certificate check makes mail to it bounce. Run `phase1_dns.py probe`
and see "If the certificate check fails" below.

(Alternative with no MX dependency: enter the endpoint's A-record hostname directly and leave
"Perform MX lookup" unchecked. I prefer the MX version because recovery from a recreated endpoint
is then a DNS change only.)

## 2. Add the routing rule (journal copy)

Admin console → Apps → Google Workspace → Gmail → **Routing** → **Add another rule**

| Setting | Value |
|---|---|
| Name | `trustedsender journal copy` |
| Messages to affect | **Outbound** and **Internal – sending** only, once the inbound gate is live (the gate already stores inbound mail, so ticking Inbound would duplicate it). Before the MX cutover you may also tick **Inbound**, then untick it at cutover. Never tick Internal – receiving: an internal message matches both internal types and would be captured twice. |
| Account types to affect | Users (add Groups only if you want group mail captured) |
| Action | Modify message |
| Also deliver to | **Add more recipients** → **Add** |
| Recipient address | `<secret-capture-address>@journal.host.example` |
| Advanced → Change route | **checked**, select `trustedsender-journal-mailmanager` |
| Advanced → Change envelope recipient | checked, as in vendor journaling guides, so the envelope recipient is the journal address (the traffic policy matches on it) |
| Do not deliver spam to this recipient | **unchecked** (capture everything; your decision) |
| Suppress bounces from this recipient | **checked** (journal failures must not bounce to senders) |

Save the rule, then Save the page. Changes can take up to 24 hours to apply.

## 3. Canary tests (after the rule is live)

Each should produce exactly ONE new object under `raw/journal/` and ONE Event Log record (`email.sent.captured`) within minutes:

1. Workspace user → external address you control (outbound). Compare the stored `Message-ID` with the one in the recipient's copy.
2. Workspace user → another Workspace user (internal). Check for duplicates here.
3. (Before cutover only, if Inbound is ticked) external address → Workspace user.
4. Agent send through SES with `CAPTURE_BCC` set: one object, and the record's `taskId` comes from `X-Task-Id`.

Then confirm in the Event Log record: bucket, key, versionId, SHA-256, and that `Message-ID`
matches the header of the message you sent.

## 4. Monitoring (bounces are suppressed, so failures are silent)

- Admin console → Reporting → Email Log Search: look up a canary and confirm delivery to the journal route.
- Send yourself a scheduled daily canary and alert if no matching Event Log record appears.
- Alarms from `phase1_eventing.py`: DLQ not empty; oldest queued event over 15 minutes.
- Admin console audit log: records changes to routes and rules. Keep an export as evidence.

## 5. Rollback

Disable or delete the `trustedsender journal copy` rule. Normal mail delivery is not affected: the journal
copy is an extra recipient. The mail route can stay.

## If the certificate check fails

`phase1_dns.py probe` step 1 shows whether the endpoint's certificate validates for the hostname.
- If it fails for the MX hostname, try the endpoint A-record hostname directly in the route.
- If it fails for both, uncheck only "Validate certificate hostname" as a documented, temporary
  exception, keeping "Require TLS" and "Require CA signed certificate". Record the exception and
  the reason in your audit file, and ask AWS support why the certificate does not match.

## Evidence to keep for the audit file

Screenshots of the route and the rule, the audit-log entries, `probe` output, canary message IDs with
their Event Log records, and the date each check passed.

## Alternative considered: Gmail's "Third-party email archiving" setting

Routing → Third-party email archiving sends *journal messages* to an address you specify, and Google
recommends pairing it with TLS compliance. It also captures recipient information more completely,
but I have not verified the journal message format. If it wraps the original message, the stored
`.eml` would hold a wrapper, and `phase1_consumer.py` (which reads the correlation headers of the
stored object) would need an unwrap step. The routing copy above stores the original message as-is.

## Sources (Google Admin Help)

- Add Gmail routing settings
- Add mail servers for Gmail email routing
- Integrate Gmail with a 3rd-party archiving solution
