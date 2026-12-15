# Event log: notes

Version 1.0.0, 2026-12-14. Notes for later work, not a design.

**Condition (maintainer, 2026-12-14):** nothing goes live until all activity is logged correctly.

## What exists (read in the code; no AWS table was checked)

- `TrustedSenderService.process_event` validates, authorizes and writes each event once.
- `dynamodb_store.py` is the store, tested against mocks. `race_check.py` is for a real table.
- `forwarder.py` publishes only the public projection, with a sweeper for anything missed.
- Writers: `sns_intake.py` (mail) and `registration_intake.py` with `verification.py` (registration).

## Gaps seen

1. The three forms save to Drive through `Code.gs` and write no event.
2. A refused or invalid event raises an error and is not recorded in the log.
3. `create_table` turns on neither deletion protection nor point-in-time recovery.
4. Nothing seen in the repo stops a role from changing or deleting a logged event.
5. Retry bindings expire after 7 days by default. Replaying the same input later logs a second event.

## Proposed test for "working"

- Every action that changes state or sends something has an event type and a writer.
- One end-to-end run per action shows the event in a real table and its projection downstream.
- If the log cannot be written, the action stops or is kept for replay. Decide which, per action.
- Refusals and failures are visible somewhere, with an alarm.
- Only the writer can add events, nobody can quietly edit or delete them, and a restore has been tried.
- No secret or token appears in an event or a log line.

## Questions

- What counts as activity? For example page views, refused requests, reading the log, admin changes.
- How long are events kept, and how is an erasure request met in an append-only log?
  Evidence such as `reasonText` and `representativeSignature` is personal data.
- Who may read the internal record?
- Is tamper evidence needed, for example a copy in S3 with Object Lock?
