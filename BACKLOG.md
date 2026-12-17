# Backlog

1. Bind `x-sender-system` to `IP_org_name` and add `x-sender-domain` bound to `IP_domain` (direction agreed).
2. **Done** (2026-12-14). The `interaction-page` profile is retired (dictionary 3.0.0). Was: Redefine `interaction-page` around request and response.
3. Split template ID from form ID (proposed: manifest `template` and `x-template-id`).
4. Report outcomes per channel for partial results.
5. Define `x-artifact`: unique, on every public asset, pointing to a public manifest on the site. Require it, `x-tag-profile` and `x-dictionary-version` on every web page.
6. Website integrity: file hashes and a signature in public manifests; fail the build if Terms or Privacy text changes without a new Effective Date.
7. **Done** (2026-12-14). `x-tag-profile`, `x-trusted-sender-tag` and `x-legacy-endpoint` are removed (dictionary 3.0.0). Was: Review all tags: `metaTags.tags` below, plus the references elsewhere.

## Tag references outside `metaTags.tags`

- `x-dictionary-version`: metaTags.profiles.page.required[1]
- `x-message-uuid`: aliasProvenance.methods.body-tag.meaning
- `x-operator`: metaTags.profiles.page.required[3]
- `x-origin-domain`: metaTags.profiles.page.required[2]
- `x-tag-profile`: metaTags.profiles.page.required[0]

## `metaTags.tags` as of dictionary 2.0.0-draft (needs review)

```json
{
  "tags": {
    "x-tag-profile": {
      "profiles": [
        "message",
        "interaction-page",
        "page"
      ],
      "format": "profile-name",
      "description": "Which profile this carrier follows. Must equal the manifest's tagProfile."
    },
    "x-dictionary-version": {
      "profiles": [
        "message",
        "interaction-page",
        "page"
      ],
      "format": "semver",
      "description": "Dictionary version the tags were written against. Same MAJOR as dictionaryVersion."
    },
    "x-origin-domain": {
      "binds": "CP_domain",
      "profiles": [
        "message",
        "interaction-page",
        "page"
      ],
      "description": "Domain the message or page originates from."
    },
    "x-operator": {
      "binds": "CP_org_name",
      "profiles": [
        "page"
      ],
      "description": "Organization accountable for the site."
    },
    "x-sender-system": {
      "binds": "CP_org_name",
      "profiles": [
        "message",
        "interaction-page"
      ],
      "description": "Organization sending the message. Pages use x-operator."
    },
    "x-contact": {
      "binds": "CP_contact_email",
      "profiles": [
        "page"
      ],
      "description": "Where to reach the accountable party."
    },
    "x-resource-type": {
      "binds": "R_resource_type",
      "profiles": [
        "page"
      ],
      "description": "What the site is: Data|Tool|Service|Product."
    },
    "x-message-uuid": {
      "binds": "M_message_uuid",
      "profiles": [
        "message",
        "interaction-page"
      ],
      "description": "Our message-id for the message this carrier belongs to. Not the RFC Message-ID header."
    },
    "x-template-id": {
      "binds": "M_message_type",
      "profiles": [
        "message",
        "interaction-page"
      ],
      "description": "Template or form identifier."
    },
    "x-trusted-sender-tag": {
      "binds": "CP_trusted_sender_tag",
      "profiles": [
        "message",
        "interaction-page"
      ],
      "description": "Trust tag of the Identifier used in this message (IDENTIFIER principle)."
    },
    "x-endpoint": {
      "profiles": [
        "message",
        "interaction-page",
        "page"
      ],
      "format": "absolute-https-url",
      "description": "Full-schema action endpoint."
    },
    "x-legacy-endpoint": {
      "profiles": [
        "message",
        "interaction-page"
      ],
      "format": "absolute-https-url",
      "description": "Paubox-compatible alias; not advertised on general pages."
    },
    "x-schema-ref": {
      "profiles": [
        "message",
        "interaction-page",
        "page"
      ],
      "format": "absolute-https-url",
      "description": "API schema an agent should read."
    },
    "x-agent-card": {
      "profiles": [
        "page"
      ],
      "format": "absolute-https-url",
      "description": "Agent card for the platform's own agents."
    }
  }
}
```

## Added later in the session

8. A submitter response for each action.
9. A system event for "unsubscribe applied".
10. Form importer (HTML, Google and Microsoft Forms, question lists) producing pages, forms and email templates.
11. Trust analysis of forms and web pages.
12. Expand the DNS README.
13. Add `SentEmailArchived` and `ReceivedEmailArchived`, kept alongside `EmailSent` and `EmailReceived`.
14. Wire `unsubscribe_token.py` into sending and intake, with a real table.

## README decisions, as answered

| # | Answer |
|---|---|
| 1 | Still sorting out; revisit at DNS setup |
| 2 | Deferred until DNS records and SES Mail Manager deployment |
| 3 | A web page is a page; `Service` is for an API endpoint or listener. Needs `Page` added to `R_resource_type` |
| 4 | Use `x-sender-system`. Open: where pages name the accountable organization, and the `page` profile's required `x-operator` |
| 5 | All identifiers are UUIDv7; kinds are guidance. A token is not an identifier but has one |
| 6 | Urgent. Proposed: `unsubscribe_token.py`; reconcile `identifier.scopes` |
| 7 | Fine as is |
| 8 | No control proof at registration; handled at evaluation |
| 9 | Tabled |
| 10 | Four events (see item 14) |
| 11 | Open; proposed to keep 7 days for retries only |
| 12 | Obsolete: footer rewritten |
| 13 | Decided: relay action in the fork; set up and test |
| 14 | Wanted; journaling is out; design TBD |

## Findings from the repository review, 2026-12-12

Proposed by Claude. Priority and approach are the maintainer's call.

### Fix or decide first

15. **Done** (2026-12-13, PR #1). The lint reports 0 errors and 14 warnings (rechecked 2026-12-14). As found
    on 2026-12-12, it reported 12 errors:
    - 9 are manifests naming files that are not there (renamed or moved, or never added).
    - 3 are in the registration form: `preference_notes` is not a parameter of `RegisterParty` (reported twice),
      and `agent_endpoint` is not a known identifier kind.
16. **Discuss the dictionary, linter and manifests.** The maintainer finds them hard to work with. The goal:
    version whole sets of artifacts together, with manifests for change management. Observed:
    - A manifest covers one artifact, not a set.
    - The registration and universal-unsubscribe forms each have two manifests.
    - The linter only checks files a manifest names, so `ChangeOfAddress`, `Clinical_Lab_Results` and
      `Vulnerability_Disclosure` templates are not checked. `README.md` says every artifact has a manifest.
    - Proposal to discuss: one manifest per set, with a set version, listing each member (schema, UI, page,
      email template) with a file hash. Ties in with item 6.
17. **API authentication.** The preferences OpenAPI file declares no security scheme. Decide how a human
    submitter, and an agent acting for a Sender, prove they may act for an address or domain.
    Relates to items 14 and README decision 6.
    Progress 2026-12-15 (maintainer: OAuth with a public/private key, 2FA at onboarding, least privilege by default). Built:
    `oauth_clients.py`, `onboarding.py`, `totp.py`, `oauth_tokens.py`, `authorizer.py`, and the security scheme and `/oauth/token` in the
    OpenAPI file. A client signs an assertion (`private_key_jwt`, ES256 or EdDSA); a new client holds the read scope and the `viewer` role.
    TOTP gates onboarding and every key change; each API call is signed by the key alone, since a program cannot answer a prompt. Open:
    - Lost phone, lost key, lost mailbox (see `docs/unsubscribe-token-options.md`, 'To decide'). WebAuthn would resist phishing better than TOTP.
    - How an operator widens a client's scopes (no self-service path exists on purpose), and a `RepresentationStore` on DynamoDB.
    - Onboarding and authorization outcomes (client onboarded, key added or revoked, token issued or refused) are not dictionary events yet.
    `Onboarding` takes an `on_event` hook and emits plain names; mapping them to events needs a dictionary change (ask first, item 51).
    - `KmsSigner` and `KmsSealer` are untested against real KMS. Package `cryptography` for the Lambda architecture.
    Progress 2026-12-16: the router (`api_router.py`) takes the caller only from the authorizer, checks the scope each operation declares,
    then the role (`held_decisions`, or the processor). New scopes `policy:read` and `policy:write` are operator-granted, like `preferences:write`.
18. **Preferences handler does not run.** `trusted_sender_action.py` imports `services.trusted_sender_service`
    (no such package) and calls `process_action` (not defined). Rewrite against `process_event`, or remove it.
    Progress 2026-12-16: `api_router.py` is the working replacement for this handler, and the policy route runs on it. The `/trusted-sender/action`,
    status and unsubscribe operations are not moved yet; `trusted_sender_action.py` is still the broken stub, and `app.OPERATIONS` is where they go
    (`test_router_contract.py` lists them as served elsewhere until then).
19. **`trust_classifier.py` is missing.** Its test is in `code/EmailAnalysis/tests/` and `check.py` skips it.
    Decided 2026-12-12:
    - Each file keeps its own version; a set records which versions belong together.
    - We must be able to reproduce exactly what someone was sent or shown months ago.
    - The placeholder budget is only a guard against sprawl; it may be raised.

    Agreed and built as a pilot: set manifests named `<set>@<version>.manifest.json` in
    `code/data-dictionary/sets/`, checked by `setcheck.py`; only active keys count against the budget.

    Proposed, not yet agreed:
    - Within a dictionary major version, only add keys or deprecate them; the linter enforces it.
    - Move the other artifacts into sets, and retire the per-artifact manifests once the linter reads sets.
    - Archive the exact bytes sent or served, outside the repo, with the hash in the event record
      (they can hold personal data). Relates to items 6 and 13.
    - Manifest filenames currently follow three patterns; the linter reads any `*.manifest.json`.
29. **The universal-unsubscribe set cannot be released yet: its members disagree.**
    - The page asks for a registration ID (UUIDv7) and creates the unsubscribe ID in the browser.
    - The UI file has one field, a secret unsubscribe token.
    - The schema has a token, email or phone, a choice of actions and added addresses.
    Decide which is right. If the page is, note that anyone who learns a registration ID can unsubscribe it.
    No email template is in the set: the Decision-Factors template links to
    `trustedsender-unsubscribe-form.html`, which is not in the repo.
    Progress 2026-12-15: schema, UI and pages rewritten to match option A (request page plus confirm page). The set is still
    `draft`: release it only when the maintainer agrees, and only after the request and confirm handlers (item 38) exist.
30. **A form endpoint is hardcoded in a public repo.** `generic_form_submission_handler.js` posts to a Google
    Apps Script URL. If it is deployed, anyone can send it requests. Check what it accepts, or replace it.
    The pages also load the script from their own folder, but it is kept in `code/TransFormeR/`.
    Progress 2026-12-15: the handler now reads `data-endpoint` from the form (empty means not deployed, nothing is sent). A form
    with no `data-endpoint` still posts to the Apps Script URL, so nothing deployed changed. Remove the fallback when item 30 is decided.
31. **Done** (2026-12-13, PR #1). Both merged patches, `v2-dictionary` and `message-classified`, are in
    `code/data-dictionary/patches/applied/`; the dictionary is 2.1.0. As found before the merge: tried on a copy on 2026-12-12: `v2-dictionary.patch.json`
    contains what v1 changes and more, and merging it takes the lint from 12 errors to 9 (the rest of item 15
    is missing files). Merging v1 afterwards would remove `preference_notes`. Proposed: apply v2 with
    `dictpatch.py`, then delete v1.
32. **No `-draft` dictionary versions** (maintainer, 2026-12-13). `dictpatch.py` now numbers each merge:
    the first turns 2.0.0-draft into 2.0.0.

33. **Inbound decision step** (agreed 2026-12-12). It runs inside our system and reads the internal
    `EmailReceived` record by `event_id`. Only the decision is an event, `MessageClassified`; the public schema
    may show that it happened, but not the result. Drafted: `code/data-dictionary/message-classified.patch.json`
    (patch merged 2026-12-13, see item 31). Still to do: the sender lookup, the classifier
    (item 19), and who may release a held message.
34. **Registry model** (maintainer, 2026-12-12). The dictionary is the authority where it and the registry
    schema disagree.
    - A TrustedSender is primarily the contact person. Those they authorize (colleagues, ESPs) send as them.
    - Addresses are registered under a TrustedSender, often by the maintainer on their behalf.
    - Messages are judged, not entities. A registered address does not make every message trusted.
    - A TrustedSender may see how their messages meet their preferences and the maintainer's.
    - A second contact at the same organization is a separate TrustedSender.

    Proposed, not yet agreed: record who added each address and why; show verdicts only for addresses that
    contact has confirmed (a shared domain does not say which contact); do not count mail that fails authentication against the sender; a separate
    DynamoDB table from the event log.

35. **Agents handling mail** (maintainer, 2026-12-12). This is what TrustedSender is for: authenticity and data
    governance. Agents prove who they are without impersonating anyone or accessing the maintainer's inbox.
    They read from the S3 bucket and reply out-of-band with send templates, which refer to earlier messages
    without quoting them. Templates and pages carry no attachments or downloads, only tokens to files on
    cloud drives.
    Proposed: give an agent access to one message at a time, not the bucket; refer to earlier messages with a
    purpose-made token, never a private ID; treat message content as data, not instructions.
    - S3 access is limited and logged; agents subscribe to Kafka topics, with permissions by agent role;
      correlation and task IDs route messages through workflows.
    - Never alter the stored original: removing an attachment breaks DKIM verification (tried 2026-12-12).
      Intake already records its SHA-256 and S3 version.
    Proposed: agents get a derived copy without attachments, labeled with the original's hash; only named
    roles may open the original; topic permissions and S3 object permissions are enforced separately.
    Open: whether the virus verdict is still needed.
36. **Outbound mail must pass DKIM at the recipient.** Send from a verified domain whose DKIM signature matches
    the From address, and change nothing after signing. Before relying on a template, send it to an outside
    mailbox and check for `dkim=pass` with our domain; then watch DMARC reports. `gate/ses_identity.py` (added 2026-12-12, to be
    refactored) sets up Easy DKIM, MAIL FROM and required TLS. Its `test-send` defaults to an address on our own
    domain; set `RELEASE_TO` to an outside mailbox. It has not been run by Claude.
37. **Rewards-Seeker example**: `code/examples/rewards_seeker/`. In memory, sends nothing. Stand-ins to replace:
    registry, S3, access broker, classifier, reply template. Not modeled: Kafka, preferences.
38. **Universal unsubscribe page is out of date** (answers item 29). The handoff notes of 2026-12-11 and
    `artifacts/forms/form-payload-mapping.md` say the form takes only a secret `token`. The page in the repo
    still asks for `registrationId`. Bring in the newer page. The same notes say
    `trustedsender-registry.schema.json` is superseded and should be deleted.
    Checked 2026-12-14: `claude-v2-trustedsender-unregister.html` does not settle this. It also asks only for
    `registrationId`, while the UI file asks only for a secret `token`. The dictionary marks `registration-id`
    as public, and `FormIntake/Code.gs` hashes token fields but would store a `registrationId` as sent.
    Decided (maintainer, 2026-12-14): a single-use link the contact requests by email, option A in
    `docs/unsubscribe-token-options.md`. The page, UI file and schema still need to match it.
39. **`phase1_` files: done** (2026-12-13). `gate_mailmanager.py storage` now creates the KMS key, bucket and role
    (tested against moto only). SES setup is `gate/ses_identity.py`. Dropped: the consumer (`sns_intake.py`
    replaces it), S3 eventing (nothing reads S3 events now) and the DNS script (`tls_audit.py` probes TLS).
40. **Registry: built** in `code/TrustedSenderService/registry.py`, tested in memory and against moto. No table has
    been created in AWS. It follows the v2 patch (root registration with its own ID). Still to do: record changes
    as events, guard updates against two writers at once (inserts are guarded, updates are not), nested
    registrations, preferences, tokens, key rotation, erasure. Its table (`pk`, `sk`):

    | pk | sk | Holds |
    |---|---|---|
    | `LOOKUP#<kid>#<keyed hash>` | `-` | identifier-id for an address |
    | `IDN#<identifier-id>` | `-` | kind, value, explicit block |
    | `IDN#<identifier-id>` | `BIND#<entity-id>#<use>#<from>` | valid from/to, added by, confirmed |
    | `ENT#<entity-id>` and `TS#<trusted-sender-id>` | `-` | link between contact, TrustedSender and root registration |
    | `TS#<trusted-sender-id>` | `REG#<registration-id>` | status |

41. **A sending identity per agent** (maintainer, 2026-12-12; the goal of the SES script refactor). Proposed: one
    From address per agent on the verified domain, each agent role limited to its own address by an IAM
    `ses:FromAddress` condition. Use a subdomain per agent only if agents need separate DKIM keys or reputation.
42. **Registration intake: built** in `code/TrustedSenderService/registration_intake.py`, in memory only.
    - Differs from `form-payload-mapping.md`: acceptance waits until the contact address is verified. Accepting
      at once would let anyone register another person's address as trusted. Confirm, then update the mapping.
    - `verification.py` (built, sending stubbed) issues the link. To build: deployment of the confirm page and
      `confirm_handler.py` (set the page's `data-endpoint` and the link URL; API throttling; `HASH_KEY` from a
      secret store), real sending, the root token and receipt email, and reading submissions from where
      the Apps Script saves them.
    - The page does not collect `jurisdiction` or `channelPreferences`, which
      `trustedsender-registration.schema.json` requires. Decide which is right.
    Progress 2026-12-15: the registration schema now matches the page, UI file and intake (decided: the page was right). The
    questions it used to require (jurisdiction, channels, intermediaries, campaigns, DPA) moved to the unreleased draft
    `artifacts/forms/trustedsender-onboarding.src.schema.json`, for the post-confirmation onboarding step.

### For agents and integrators

20. **Closed, by design** (2026-12-13). `x-endpoint`, `x-schema-ref` and `x-agent-card` are set by the agent that
    generates an artifact. What remains is item 43.
21. **Closed** (2026-12-13). The agent card belongs to the Yo-AI Assurance Platform and is not kept here. It is
    moving to yo-ai.ai, with a copy on privacyportfolio.com that points there.
22. Add one end-to-end example: request, resulting event, response.

### Repository upkeep

23. **CI**: `.github/workflows/check.yml` runs `check.py` on Linux and Windows at each push. It stays red until
    the lint is clean. Close once a run appears on GitHub.

24. Add `SECURITY.md` and `CONTRIBUTING.md`.
25. License: `LICENSE` is MIT; fill in the copyright holder. Decide whether forms, templates and docs are
    CC BY 4.0 instead, and state that names and logos are not licensed.
26. Pin dependency versions, including `jsdom` in `code/TransFormeR/package.json`.
27. **Duplicate files.** Proposed: keep `bundle_schema.py` and `common.defs.schema.json` in `artifacts/forms/`,
    keep the sample receipt in `code/TransFormeR/samples/`, delete both copies of the superseded registry schema.
    Still to compare: the two sets of email templates (manifests use the lowercase names), the `claude-v2` pages,
    the `my-` and `v1-my_` files, and `dynamodb_store.py` and `test_sns_intake.py` under
    `config/implementation_guides/aws/`.
    Progress 2026-12-15 (branch `simplify-forms`, for the maintainer to review): both `claude-v2` pages, both copies of the
    registry schema and the retired `general-unsubscribe.receipt.pdf` are deleted; the stale `artifacts/forms/general-unsubscribe.html` is
    regenerated. Still to compare: email templates, the `my-` and `v1-my_` files, `dynamodb_store.py`, `test_sns_intake.py`.
28. `config/README.md` lists a `kafka/` guide that is not there; several guide folders hold only placeholders.

43. `TransFormeR` does not write `x-endpoint`, `x-schema-ref` or `x-agent-card`. Let the caller pass them, and leave
    them out when not given.
44. **Hard-coded domains.** Pages, schemas and scripts name `yo-ai.ai` and `privacyportfolio.com`. To run
    standalone (or as an Intermediary Party), move them into configuration.

45. **The gate notifies nothing.** Its rules only write to S3, so `sns_intake.py` never hears of new mail. Prove
    "Publish to SNS" with the fork test, then add it to the gate, with a dead-letter queue and alarms.
46. Dropped with the old scripts, to rebuild if wanted: capturing sent mail (`raw/journal/`), matching a reply to
    a task from its headers, comparing S3's checksum, probing that an unknown recipient is refused.
47. Decide whether the mail bucket needs S3 Object Lock. It is versioned, which alone does not stop deletion.

## Findings after PR #1, 2026-12-14

48. **Done** (2026-12-14). PDF receipt tests returned no text on the Windows CI runner. The maintainer chose
    not to debug it: the receipt is now an HTML page (`receipt_html`), printed or saved as PDF from a browser.
    The UI files still call its settings `receiptPdf`.
49. **An empty file named `git` is in the repo root**, added in ffec836. Nothing seen that uses it.
    Proposed: `git rm git`.
50. **`code/FormIntake/Code.gs` deployed** (2026-12-14, maintainer, project UnsubscribeStub). All three forms
    saved to their Drive folders from pages opened locally. Still to do: test from the live website, with
    `generic_form_submission_handler.js` uploaded beside the two pages that load it. Relates to item 30.
51. **Event log: a go-live condition** (maintainer, 2026-12-14). Nothing goes live until all activity is
    logged correctly. Gaps and questions: `docs/event-log-notes.md`.
52. **The general unsubscribe page can report success when nothing was saved.** It shows "Submitted." on any
    HTTP 200, and `Code.gs` answers `ok: false` with that status. Check the reply body.
53. **Record what a submission was filled in on.** Add `code/FormIntake/Code.gs` to the set, and have each
    submission carry the artifact ID or set version.
54. **Manifests are public in this repo.** The maintainer does not want them on a public website. Decide
    whether the public repo is also a problem.

## Maintainer comments on items 1, 3-6 and 8-11 (2026-12-14)

- 1: drop `x-sender-domain`. Who fills `x-sender-system` depends on context. Proposed, not agreed: the
  intermediary (`IP_org_name`).
- 3, 5, 6: a changed hidden field, claim or handler must be detectable, with forensic integrity. Manifests
  are not published on a website, and each records the dictionary version. Proposed: private signed
  manifests, and an opaque `x-artifact` on the page.
- 4: a TrustedSender should reach their submissions and related events by API, forms or email. Outcomes
  per channel still need recording.
- 8: proposed: return the text in the response, with the wording versioned with the form.
- 9: add "unsubscribe applied" to the events and API if missing.
- 10: the maintainer is exploring this separately with Gemini.
- 11: `trust_classifier.py` is missing and covered email only. One script or one per artifact type is open.
55. **Mail-handling policy as vendor-neutral events** (maintainer idea 2026-12-15). Dictionary patch APPLIED 2026-12-16 with the
    maintainer's approval (3.1.0): `MailPolicyChanged` (decision `change-mail-policy`, owner only) and `MailPolicyApplied` (system).
    Built: `policy_adapter.py` (neutral model, canonical SHA-256, applier), the AWS Mail Manager adapter, the API router
    (`code/TrustedSenderPreferences/api_router.py`) and `GET`/`PUT /trusted-sender/policy/{kind}`, and DynamoDB/S3 stores. Nothing has run
    against real AWS. To decide:
    - `domainEvents.trusted_sender.policy_changed` is still unmapped. If it means a change to a gateway policy, map it to
      `event:MailPolicyChanged`; its source file (`config/conversion_guides/paubox/map-TS-to-Paubox.txt`) is not in the repo.
    - Whether `toSha256` and `appliedSha256` should be public evidence, so a counterparty can check which rules were in force.
    - A separate read decision for policy (today reading needs `change-mail-policy`, because `readDecisions` holds only `view-activity`).
    - Whether to add a `ChangeMailPolicy` action (it is a lint warning until mapped to an operationId; the route now exists).
    Not built: deployment wiring for the applier (system entity, stream mapping), the policy applied-status read route, address-list import
    jobs, drift detection (someone edits the gateway by hand), other vendors' adapters. Open vendor questions: the AWS gate README, 'Not checked'.