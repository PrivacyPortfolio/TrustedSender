# What is TrustedSender?
TrustedSender replaces traditional subscription management practices with a governance program that is better integrated with automated business processes.

Start here. `python check.py` runs every automated check and tells you whether the pieces still fit together. AI agents: read `AGENTS.md` first.

## What is where

| Folder | Holds |
|---|---|
| `artifacts/` | What people and agents see: `forms/`, `landing_pages/`, `templates/` |
| `code/` | What runs: `data-dictionary/`, `TrustedSenderService/`, `TrustedSenderPreferences/`, `EmailAnalysis/`, and `TransFormeR/` |
| `config/` | Vendor-specific material: `implementation_guides/` (set a product up) and `conversion_guides/` (move to or from a product) |

`TransFormeR/` generates the forms in `artifacts/forms/` into HTML, PDF and other outputs, and it reads the data dictionary. It also analyzes existing forms, templates, and webpages for transformation into TrustedSender artifacts.

## How the pieces fit

```
code/data-dictionary   the single source of truth: events, ID kinds, placeholders, x- tags, controls, roles
   |  dictlint.py checks everything below against it
   +-- manifests -----> artifacts/templates, artifacts/forms, artifacts/landing_pages
   +-- ----------------> code/TrustedSenderService   (validates events; generates the public event contract)
   +-- ----------------> code/TransFormeR           (renders forms; finds them through the manifests)

Mail and events at run time
   S3 (Mail Manager) --> SQS --> code/EmailAnalysis/intake  - - - (not wired yet) - - -+
   code/EmailAnalysis/tls_audit  - - - - - - - - - - - - - - - - - - - - - - - - - - -+
                                                                                       v
                          code/TrustedSenderService  process_event: validate, authorize, mint ID, one atomic write
                                  --> DynamoDB --> stream --> forwarder --> Kafka
                                      (a scheduled sweeper re-sends anything still unpublished)

code/TrustedSenderPreferences   the API contract forms and pages post to (spec only; no implementation here)
config/                            how AWS, Google Workspace and Kafka are set up for all of the above

```

## Rules that hold it together

1. **The dictionary defines; everything else consumes.** Any placeholder in a template, form or page, and any `x-` meta tag, must exist in it. `dictlint.py` fails otherwise.
2. **Every artifact has a manifest** in `code/data-dictionary/manifests/`. A manifest names its files by relative path, so moving an artifact means editing its manifest.
3. **IDs are random and carry no personal data.** Each has a visibility: `public` (may appear in URLs, templates and messages), `private` (internal only, never a placeholder), `secret` (a credential for one recipient). The linter enforces the private rule.
4. **Only the public projection of an event leaves the system.** The forwarder's log line holds `event_id`, `type` and `program` and nothing else.
5. **The RFC Message-ID header belongs to the sending system.** It is recorded as an alias and never duplicated as a meta tag.
6. **`TrustedSenderService` is vendor-neutral at its core.** AWS and Kafka live in two adapter files (`dynamodb_store.py`, `kafka_publisher.py`); how to set the vendors up lives in `config/`.

## Status

`python check.py` passed on Linux after PR #1 was merged (2026-12-13).

| Area | Checked | Not checked |
|---|---|---|
| `code/data-dictionary` | `dictlint.py`: 0 errors, 14 warnings (unmapped actions and domain events). `setcheck.py`: 1 set, still a draft, 0 problems | |
| `code/TrustedSenderService` | 100 tests; DynamoDB tested against a mock | `race_check.py` on real DynamoDB; Lambda glue (`build_from_env`); Kafka against a real broker; the stream mapping applied in AWS |
| `code/TransFormeR` | 23 Python tests on Linux; a browser test (needs `npm install` in that folder) | Printing the HTML receipt from a browser |
| `code/EmailAnalysis` | `sns_intake.py` (17 tests, against mocked S3 and the real service) and `compare_eml.py` (7 tests) | `tls_audit.py`, received as-is and not run; `sns_intake.py` against a real Mail Manager notification |
| `config/implementation_guides/aws/gate` | 20 tests: every request from both scripts is valid against AWS's Mail Manager API model, and the fork's order, failure policies and IAM scope are asserted | How AWS evaluates the policy (statement order, plaintext, per-recipient duplicates), the IAM permissions, whether Google accepts the relay, and anything that calls AWS. `trust_classifier.py` is not in the repo |
| `code/FormIntake` | Deployed; three forms saved to Drive from local pages (2026-12-14) | From the live website (`BACKLOG.md` item 50) |
| `artifacts/templates` | Placeholders and `x-` tags pass the linter | Rendering in real mail clients |
| `artifacts/landing_pages` | | Drafts with TODOs (see the folder's README) |
