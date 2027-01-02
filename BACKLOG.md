# Backlog

Open work only. Each item says what is wanted. A decision or a question is an item too. Closed items are deleted:
numbers are ids, not a count, and are not reused, because other files refer to them. Items marked *maintainer* are
yours to do or decide. What future work should know, but nobody has to fix, is under **Notes for future work** at the end.

## Dictionary, tags, forms and artifacts

3. **Identify every artifact by an opaque `artifact_id`.** Each manifest, and each member of a set manifest, carries an
   `artifact_id`: a UUIDv7, kept apart from the `message_type` name so a lookup never has to parse a name.
   `message_type` stays the readable name and version (`form:trustedsender-registration@1.0.0`). Whenever an artifact changes it
   gets a new `artifact_id`. The Maintainer's private manifest maps each id to the files and their hashes, the dictionary
   version and the date, so the id leads to the dictionary version without containing it. This replaces the proposed
   split of template ID from form ID. Done: the `x-artifact` tag is registered (5); `code/TransFormeR/artifact_store.py` issues an id
   for each page, form, script, handler and template it captures, keeps every version, and rebuilds a set as it was at a time.
   Its store is private and outside the repo. In the repo, `setcheck.py hash` gives each member of a set an id, writes it into the x-artifact tag of
   a page or template, and reports a tag that differs. Not done: the linter does not require the tag.
4. **Submissions carry the `artifact_id`; the outcome per channel is recorded.** The `artifact_id` of the page, form or
   template that produced a submission replaces `formVersion`. Done for registration: the page sends the id in its tag as `artifactId`,
   an id this Host did not publish is taken and logged, not refused, and `FormSubmitted` records it. The rest of this item is about the other forms.
   Today a stored submission has the form fields, `formType` and `formVersion` from the page, and `receivedAt` and
   `status` from `Code.gs`: no artifact id, set version, dictionary version or channel. `registration_intake.py` rejects
   a submission whose `formVersion` is not `1.0`; pages carry it as a hidden field; the form renderer, its JavaScript
   tests, the fixtures and `Code.gs` use it too, so the change is one patch across all of them. How the registration
   check should treat an `artifact_id` it does not recognise is open. A TrustedSender should reach their submissions and
   related events by API, forms or email; the outcome per channel still needs recording. See 53.
5. **Define `x-artifact`.** Registered in dictionary 3.6.0 as an optional tag on pages and messages (format `uuid`). Its
   value is the `artifact_id` of the asset it is on: opaque and unique. It belongs on every public asset, with
   `x-dictionary-version`. A TrustedSender Recipient could use the `artifact_id` to look the artifact up in the manifest
   and find out when, where and in which versions artifacts were used to collect or disclose information. The manifest
   is private and the website does not publish it, so how that lookup is offered is open. Advisory only: a page without
   the tag should draw a warning, never a failure. Nothing warns yet; that is a linter change, to ask about first.
6. **Website integrity.** A changed hidden field, claim or handler must be detectable, with forensic integrity.
   Proposed: file hashes and a signature in the private manifests, each recording the dictionary version. Every finding
   is advisory: nothing fails a build and the Maintainer decides. A change to the Terms or Privacy text without a new
   Effective Date is reported, not failed. Today `setcheck.py` reports a set member whose file no longer matches its
   recorded hash as a problem, which fails `check.py`; whether that should become a warning is open.
8. **Tell the submitter what happened, in wording kept with the form.** After someone submits (to unsubscribe, to
   register) they see a message, for example "You are unsubscribed". Today that wording is fixed in the page script and
   the server answers only `ok: true` or `false`, so nothing records what the person was told. Proposed: the response
   carries the text, and the wording is versioned with the form, so it can be tied to an `artifact_id`. Related: 52, where the page can report success when nothing was saved.
9. **A system event for "unsubscribe applied", and how a Maintainer chooses events.** `MailPolicyApplied` records that a
   gateway applied a policy change; no event says an unsubscribe took effect. Add one if wanted. Separately, the
   Preferences API has no settings for events, and events leave through one Kafka topic that a consumer reads whole. A
   Maintainer who wants some events can filter in their own consumer today; per-event settings would be new design.
   An earlier option was events out and nothing in.
10. **Importer** producing pages, forms and email templates. `code/TransFormeR/importer.py` does HTML: it drafts the TrustedSender
    version of a captured set from a mapping the Maintainer fills in, and lists what needs a decision. Left: Google and
    Microsoft Forms and question lists; form fields are not mapped to dictionary terms; `form_render.py` has no widget for one choice
    out of several or for long text, so those are drawn as checkboxes and a line of text.
11. **Trust analysis of forms and web pages.** `trust_classifier.py` covered email only (see 19). Whether this is one
    script or one per artifact type is open.
13. **Archive event for what was sent.** `SentEmailArchived` is in the dictionary, alongside `EmailSent`. It records the SHA-256 and S3 version of the captured copy, so we
    can show what someone was sent months ago. Received mail needs no second event: `EmailReceived` records its stored
    copy. The bytes stay outside the repo, because they can hold personal data.
    Built, tested against mocks only: `sent_log.py` (send with a blind copy, log `EmailSent`) and `sent_archive.py`
    (log `SentEmailArchived`; log hand-sent copies as sent). The AWS side is `config/implementation_guides/aws/sam/
    capture-template.yaml` (deployed 2026-12-25 as stack `ts-capture`, with `ExistingRuleSetName=INBOUND_MAIL` because another mail service's rule
    set is the one active in us-east-1): its own bucket and key, receipt rule, queue, dead-letter queue and alarm. Setting its rule set active and adding the MX record stay by hand. Only one rule set can be active per region; where one is
    already active (`INBOUND_MAIL`), `ExistingRuleSetName` adds the rule to it instead of creating a set. Saving the same rule in the console failed
    with "Could not write to bucket" against an older bucket; the cause is unknown; the stack wrote to its own bucket at once. Verified with real mail: a
    message to the capture address is stored and announced on the queue, and a message sent through SES with a blind copy to it arrives with
    `Message-ID` `<id@email.amazonses.com>` in both copies. The SES setup notice (`AMAZON_SES_SETUP_NOTIFICATION`) is also announced on the queue
    whenever the rule is created or changed; `sent_archive.py` refuses it, so it ends in the dead-letter queue: purge it by hand, or accept it quietly if
    that ever becomes noise. The step
    runs as a Lambda, `sent-archive-template.yaml` (package it with `package_lambda.py --sent-archive`), deployed as stack `ts-sent-archive`
    and proven on real AWS on 2026-12-27; `run_queue.py --handler sent_archive` is no longer needed. Left: a check that hand-sent mail is
    DKIM-signed for an own domain. The capture rule lives in the rule set of a mail service that ends on March 31, 2027: it must outlive that or be replaced.
    Alerts: `alarm-topic-template.yaml` creates an SNS topic with an email subscription (the address is a deploy parameter, never stored); pass its
    `AlertTopicArn` as `AlarmTopicArn` to the capture stack so the dead-letter alarm reaches a person. The subscription needs one confirmation click.
    `code/EmailAnalysis/intake/dead_letters.py` shows what is in the dead-letter queue (SQS id, receive count, SES message id; no address or body) and, with
    `--purge --yes`, empties it; it refuses a queue not named DeadLetter. The SES setup notice ends up there once.
38. **`Code.gs` and the unsubscribe payloads.** `code/FormIntake/Code.gs` hashes token fields but would store a
    `registrationId` as sent; the dictionary marks `registration-id` as public. The new universal-unsubscribe pages send
    `contactEmail` and `token`. Check what `Code.gs` does with them. Its `representativeSignature` column stays, always empty: taking it out
    would shift the columns of a file that already exists.
43. **`TransFormeR` does not write `x-endpoint`, `x-schema-ref` or `x-agent-card`** (checked 2026-12-17: `form_render.py`
    has none of them). Let the caller pass them, and leave them out when not given.
48. **The UI files still call the receipt settings `receiptPdf`**, though the receipt is an HTML page. Found in
    `form_render.py`, `general-unsubscribe.ui.json` and the sample
    traces. Rename it (for example `receipt`) together with the generator, tests and samples.
52. **The general unsubscribe page can report success when nothing was saved** (confirmed 2026-12-17). The script that
    `form_render.py` writes into the page tests the HTTP status (`r.ok`), and Apps Script answers 200 even with
    `ok: false`. The shared `generic_form_submission_handler.js` already checks the reply body; make the generated script
    do the same.
53. **Record what a submission was filled in on.** Add `code/FormIntake/Code.gs` to the set (checked 2026-12-17: it is not
    a member), and have each submission carry the artifact ID or set version. Low priority: `Code.gs` runs only when the other endpoints
    are down, to keep CAN-SPAM compliance. See 4.

84. **One id generator, with `artifact_id` as its first new kind.** `code/TrustedSenderService/idmint.py` has one function
    per kind (`mint_entity_id`, `mint_event_id`), while `registry.py` mints `idn_` and `trusted_sender_id` values itself
    by calling the module's private `_b32`, and gets `registration_id` from `mint_event_id`. The dictionary's `idKinds`
    already gives each kind a format, a visibility and a source (`csprng` or `uuidv7`), and the service refuses to start
    if a kind has no format. Proposed: one `mint_id(kind)` that takes the format and source from that entry, so a new
    kind is a dictionary entry and not new code; `mint_entity_id` and `mint_event_id` stay as thin wrappers so existing
    code and tests do not change. `artifact_id` (3, 5) is the first new kind: a public UUIDv7, issued whenever an
    artifact changes, which has its `artifact-id` entry in `idKinds` since 5.0.0. To decide:
    whether the generator reads the dictionary when it runs or a table generated from it; moving the `idn_` and
    `trusted-sender-id` call sites onto it; a tool that issues an `artifact_id` and records it in the private manifest
    with the files, hashes and dictionary version.

## Mail path: gate, intake, classifier, registry

19. **The classify step is wired, and has run only against mocks.** `trust_classifier.py` judges one raw message against
    allow and block lists. `intake/classify_step.py` reads an `EmailReceived` event, fetches the message version it
    points to, checks the recorded hash, classifies and logs `MessageClassified`. `intake/classify_chain.py` is the
    intake Lambda that then calls the step, so a failure in either leaves the notification in the queue and ends in the
    dead-letter queue. `intake/policy_lists.py` reads the lists from the owner's current `addresses` policy and stops,
    not empties the lists, if that policy cannot be read or does not match its hash. The policy gained optional
    `entries` (a subdomain flag, an expiry, a reason, who added it); a policy without them keeps its digest. Entries are
    judged here and are not carried to a gateway. Left: the classifier has no way to hold a sender that an allow entry
    covers, so `hold` entries are skipped and counted in the log; nothing produces `restrict`; the Lambda is not
    deployed and needs the gate's notification (45); `HASH_KEY` comes from Secrets Manager in the registration stack; one owner's
    policy decides (`OWNER_ENTITY_ID`). `POST /trusted-sender/classify/{event_id}` queues a request to classify a
    message again (scope `classify:run`, decision `change-mail-policy`); the step reads it from its own queue, so the
    API never touches mail. Deploying it needs `CLASSIFY_QUEUE_URL`, send permission on that queue for the API Lambda
    and the scope granted to a client. Nothing records who asked beyond the request log: a `ClassificationRequested`
    event and a decision of its own would be dictionary changes, to decide.
33. **Inbound decision step: what is left.** It runs inside our system, reads the internal `EmailReceived` record by
    `event_id`, and logs `MessageClassified`; the public schema may show that it happened, but not the result. To do:
    - Decide how the sender lookup, `lookup()` in `code/TrustedSenderService/registry.py`, and the classifier's lists
      combine (19). The step records the lookup's `senderClass` and `trustedSenderId` on the event for the explanation, but
      the lists alone decide, except for a TrustedSender in good standing (103).
    - A message the step cannot read, or whose bytes no longer match the hash on its `EmailReceived` event, gets no
      `MessageClassified` event: the step raises and the message stays undecided. Log `MessageUndecided`, and wire it to a retry, a dead-letter queue
      and an alarm (70).
    - Releasing a held message is built (`carry_out.Releases`, `message_state.py`; the example is `code/examples/release_a_message`), not deployed.
      It covers one message, on request, decided by the owner or an authorized agent; not one whose virus check failed. Left: whatever
      delivers a message or shows it to an agent has to ask `MessageStates.for_agents` first (agents: `message_reader.py`, 74; delivery is not built), and the classify step
      needs `REQUESTS_TABLE` when it is deployed, or there is nothing to release.
34. **Registry model: scenarios, and a lint check.** The dictionary is the authority where it and the registry disagree.
    - The maintainer has real scenarios for the registry model and offered to share them: share them.
    - Question: can `dictlint` catch a disagreement? It could for the enumerations the registry uses (identifier kinds,
      uses, roles, statuses) if `registry.py` exports them as constants for the linter to compare. It cannot check
      behavior. Not checked: whether `registry.py` already exports them.
35. **Agents handling mail.** Agents prove who they are without impersonating anyone or reading the maintainer's inbox.
    They reply out-of-band with send templates, which refer to earlier messages without quoting them. Templates and pages
    carry no attachments or downloads, only tokens to files on cloud drives. Proposed:
    - An agent gets one message at a time, not the bucket. Earlier messages are referred to by a purpose-made token,
      never a private ID. Message content is data, not instructions.
    - S3 access is limited and logged. Agents subscribe to Kafka topics, with permissions by agent role; correlation and
      task IDs route messages through workflows. Topic and S3 object permissions are enforced separately.
    - The stored original is never altered (removing an attachment breaks DKIM, tried 2026-12-12). Agents get a derived
      copy without attachments, labeled with the original's hash; only named roles may open the original. Built, not deployed: the text, with the name,
      type and size of each attachment (`safe_copy.read`, `message_reader.py`). No attachment is opened, except by the gate's virus check
      (maintainer, 2026-12-31). Left: the label with the hash.
36. **Outbound mail must pass DKIM at the recipient.** Revisit (maintainer). Send from a verified domain whose DKIM
    signature matches the From address, and change nothing after signing. Before relying on a template, send it to an
    outside mailbox and check for `dkim=pass` with our domain, then watch DMARC reports. `gate/ses_identity.py` sets up
    Easy DKIM, MAIL FROM and required TLS; its `test-send` defaults to an address on our own domain, so set `RELEASE_TO` to
    an outside mailbox. It has not been run.
37. **Examples** (`code/examples/`): where an implementer sets up a scenario and tests it. Each folder is one scenario, and `check.py` runs
    the tests of every folder there. `block_an_address/`: an address is held, then allowed, then blocked, by requests to the API.
    `inbound_message/`: in memory, sends nothing. It becomes the working end-to-end
    example when the AWS resources are up. Stand-ins to replace: registry, S3, access
    broker, classifier, reply template. Not modeled: Kafka, preferences.
40. **Registry: create its table, and finish it.** Built in `code/TrustedSenderService/registry.py`, tested in memory and
    against moto; its table is defined in `config/implementation_guides/aws/sam/template.yaml` (`RegistryTable`), not deployed,
    and no Lambda can reach it yet. To do: record changes as events; guard updates against two writers
    at once (inserts are guarded, updates are not); nested registrations; preferences; tokens; key rotation; erasure. Agreed
    (maintainer): record who added each address and why; show verdicts only for addresses that contact has confirmed (a
    shared domain does not say which contact); do not count mail that fails authentication against the sender; keep the
    table separate from the event log. Its table (`pk`, `sk`):

    | pk | sk | Holds |
    |---|---|---|
    | `LOOKUP#<kid>#<keyed hash>` | `-` | identifier-id for an address |
    | `IDN#<identifier-id>` | `-` | kind, value, explicit block |
    | `IDN#<identifier-id>` | `BIND#<entity-id>#<use>#<from>` | valid from/to, added by, confirmed |
    | `ENT#<entity-id>` and `TS#<trusted-sender-id>` | `-` | link between contact, TrustedSender and root registration |
    | `TS#<trusted-sender-id>` | `REG#<registration-id>` | status |
41. **A sending identity per agent.** Proposed: one From address per agent on the verified domain, each agent role limited
    to its own address by an IAM `ses:FromAddress` condition; a subdomain per agent only if agents need separate DKIM keys
    or reputation. Questions (maintainer): how many agents have their own address, not an alias? How many have several
    instances, and how is each instance identified so its activity can be tracked: a session ID? Each Google Workspace
    mailbox costs $5 to $10 a month and 100 inboxes cost more to manage than two (the maintainer's and the public agent's,
    which brokers to federated A2A agents through a Universal Capability Router, out of scope here). Possible answer, not
    checked: a From address that only sends needs a verified SES domain, not a mailbox, and replies can be routed by Mail
    Manager to the broker.
45. **The gate notifies nothing.** Its rules only write to S3, so `sns_intake.py` (`code/EmailAnalysis/intake/`) never
    hears of new mail. Prove "Publish to SNS" with the fork test, then add it to the gate, with a dead-letter queue and
    alarms. Proposed end-to-end proof (maintainer): registration by email to the public agent. The agent reads the intent,
    asks the sender for any missing fields through the send-email API, calls the trusted-sender action to register on the
    requester's behalf, and the registration flow continues as usual.
47. **S3 Object Lock** (decided yes, maintainer). Turn it on for the mail bucket, which is versioned but not protected from
    deletion, and use it for a tamper-evidence copy of the event log. Add it to `gate_mailmanager.py storage` and its tests.
57. **Logos and signature images in registered senders' mail.** Most mail carries one, and it often doubles as a tracker.
    Proposed (maintainer): for a registered sender, allow an exception if the image matches an expected baseline known to
    hold no hidden scripts or malware. Attachments are otherwise kept only as the unmodified original and are not
    accessible. Decide how a baseline is defined, stored and compared, and who may register one.
67. **Mail sent through an intermediary has no basis for "allow".** The classifier allows only on a DKIM signature aligned
    with the From domain, and a service that sends on someone's behalf usually signs with its own domain, so its mail stays
    held. Intended (decided, maintainer): `sender_org_inference.py` names the organization the intermediary sends for, the
    intermediary's sending address is added to that organization's registration, and the registered contact is told by a
    TrustedSenderPreferences change event. Today only the inference helper exists, and it works on an exported CSV, not on live
    mail. Not built: a registration field for the intermediary's address (the dictionary has IntermediaryParty and
    on-behalf-of, but no address field), the connecting address on `EmailReceived` (`sns_intake.py` does not record it; check
    that the gate's notification carries it), a classifier rule that uses it, and the change event. To settle: a service's
    addresses are shared by all its customers, so the address alone does not show which organization sent the message. The
    dictionary changes need a patch (ask first).
68. **Own-domain mail needs a provenance header** (decided, maintainer). Today any signed, aligned message from an owned
    domain is allowed (`own-domain-authenticated`), so a compromised mailbox, or an agent sending as a user, passes. To decide:
    the header's name and format, whether the DKIM signature must cover it so it cannot be added after signing, and who adds
    and checks it. Related: 41, one From address per agent.
69. **Forwarded and list mail, and releases done by forwarding.** The classifier judges the outer message only. SPF, ARC and
    SRS are not evaluated, and a forward from an allowed sender is judged as that sender's message whatever it contains.
    Releasing a held message by forwarding it from another address (the earlier manual workaround) works but leaves no
    logged decision. To decide: how forwarded and list mail is judged, and that every release is a logged `MessageReleased` (33).
70. **No count reconciliation, and no alarm on the oldest undecided message.** Nothing compares the S3 objects with the
    `EmailReceived` and `MessageClassified` events, and nothing alarms when a message waits too long. With every message
    held until it is classified, a stalled stage holds all mail silently. Needs 45 (queue, dead-letter queue, alarms).
71. **The classifier does not say when it hit a limit, and its lists are not kept.** A message with more than five DKIM
    signatures, or one dkimpy cannot parse, is held under the ordinary reasons. Give limits a reason code of their own; the
    codes are in `trust_classifier.py` only, not in the dictionary. A decision records `rulesSha256`, the hash of one
    document holding the list entries and the owner's own domains (the own domains change decisions and are not list
    entries, so `TrustLists.sha256()` alone would not explain one). The step passes that document to an `archive(sha256,
    bytes)` function before it logs the event. `intake/rules_archive.py` keeps the document in S3 under its hash and never
    overwrites it. The bucket needs versioning and encryption; the document holds list entries, so it is private (33).
72. **Agent reads of message content are not logged.** Agents are meant to read a derived copy, one message at a time, with
    every read an event. Not built: the derived copy, the read path and the read event. Until then "no AI reads the mail, or
    every read is logged" (S6 in `docs/acceptance-standards.md`) cannot be shown.
73. **`gate apply` and the applier each replace the whole rule list, so each undoes the other.** Mail Manager's
    `update_rule_set` replaces every rule. `gate_mailmanager.py apply` sends `inbound-store`, plus `journal-copy` when
    capture is on. The applier's adapter (`mailmanager_policy_adapter.py`) sends `ts-copy` and the two block rules. Whichever
    ran last wins: an `apply` after the applier removes an applied block list and the copy's SNS publish, and the applier
    with capture on removes `journal-copy`. Seen in the code of both builders; not run against Mail Manager. To check, apply
    one builder's rules and then the other's to a fake and compare the rule names. Proposed, not decided: one builder owns
    the rule list, and `gate apply` leaves rules alone unless given `--rules`.

87. **Notices need a type, and the ones that need something from the owner must stand out** (maintainer). The mailbox report
    sorts mail into broad kinds (service notice, auto-reply, delivery notice, bulk, personal) and stops there. A notice is
    not an answer to a request, but it can still call for an action or a decision. Work out its type, starting from the
    subject line: a sign-in code (2FA), a templated report, an auto-response, a delivery failure and so on. Then say
    whether the owner has to act or decide, and list those. It applies to mail from any address. Open: the list of types,
    which of them call for action, and what to do when the subject alone does not settle it.
88. **The engagement report overstates silence.** On hold (maintainer). `verify/responses.py` says "nothing" when the inbox that
    would receive the answer is not in the export; it should say "cannot tell". Also: a counterparty whose only messages
    from the owner failed should read "never reached them", not "you write, no answer"; delivery notices need their own column
    instead of counting in `their_automatic`; and drafts should not count as sent. Until then, the engagement counts are
    reliable only when every sending address's inbox is in the export.

90. **A workflow for onboarding TrustedSenders** (maintainer). Not the same as onboarding API clients (56). The registration form
    stays short, because a long one loses the people it is for; the workflow does the rest. After registering, the contact is
    asked for their preferences, a configuration is proposed, and the two sides settle on one. An example question: "Do you
    want me to block other senders in your organization from sending me email?" Choices like that are the contact's to
    answer, not defaults to build in. Open: the questions, who sends them, how an answer is recorded, and what applies until
    they are settled. Related: 42, 75.
    The workflow also offers a **signature agreement**, so that sign-in codes and CAPTCHAs are not needed between the two sides
    (maintainer). Its terms: the owner publishes the agent's public key and the agent signs every request; the partner accepts that
    signature in place of CAPTCHAs and codes, for named actions and limits; either side can cancel at any time, and both keep a
    log. The onboarding form's `providesFrictionlessControls` question is where it starts. It needs the partner to agree and to
    configure its side. Web Bot Auth (HTTP Message Signatures, RFC 9421), still a draft, is the likely format for web traffic.
    A Host's campaign is an artifact set in its private store; the System has no campaign concept (maintainer).
91. **Delete: placeholder** (maintainer). Not one operation but a workflow that starts with a request, from a Sender, the owner, an
    agent or anyone else, and carries legal obligations. Do not build a delete operation until the workflow is designed. It
    has to be reconciled with Object Lock (47), the append-only log (59) and erasure (64).

## Dictionary decisions

No dictionary change is made here. Each item needs a decision first; then it goes in as a pending patch in
`code/data-dictionary/patches/` applied with `dictpatch.py` (AGENTS.md). The dictionary's own rule: MINOR = additions,
MAJOR = removal, rename or meaning change, and released keys are never repurposed. Budgets: item 83. The owner's principles, so changes are judged against them: there is
no absolute trust score; "Preferences" in the API's name means each owner configures their own; the owner negotiates
with and cultivates senders and does not isolate them; the Mom Rule: some senders are never blocked, only restricted to
the owner.

74. **Fourth outcome: delivered, restricted to the owner (the Mom Rule).** In the dictionary: `MessageClassified.action` has the value
    `restrict`, and a reader that does not know a value must treat the message as not for agents. Built, not deployed: the
    classify step makes a message `restrict` if it has a stop word (101). The agent read path is `code/EmailAnalysis/intake/message_reader.py`, which refuses
    it; it is built, has no endpoint, and is not deployed. The delivery step is not built. An endpoint needs the maintainer's decision: it would hand
    out message content over the API, and needs access to the stored mail and the address-hash key. Left: whether some senders are restricted whatever they write.
75. **Sender classes: names decided, the rest open.** The dictionary lists TrustedSender, InvitedSender,
    VisitingSender, UnknownSender and UnTrustedSender in the meaning of `MessageClassified`. Open: what each class means, an
    invitation date and a deadline for the owner's rules (block an invited sender who does not register by a deadline;
    block a TrustedSender who keeps writing to both addresses), what records an invitation (an `EmailSent` of the Change
    of Address template, by its `templateId`) and what records registration
    (`RegistrationStatusChanged` exists).
76. **Evidence for sent mail: what is left.** `EmailSent` has the template's id, version and hash, `SentEmailArchived` points to the
    saved copy, and the Message-ID ties a bounce, a complaint or a `VerificationSent` to its send. Left: a hand-sent message has no
    `templateId`. A notice to a contact has no event of its own; the `templateId` says which it was.
77. **Notice limits.** The owner wants a global cap and a per-recipient cap on notices, and one notice per sender per period, as cost
    controls. A notice that a cap stops is recorded as `SendWithheld` with the reason `limit`. Left: decide what the counters are
    keyed on, and whether the limits are configuration or dictionary content; then build them.
79. **What may be public is undecided.** `MessageClassified` and `EmailReceived` have no `publicEvidence`; the only
    public verdicts are `TlsAuditCompleted` and the policy kind on `MailPolicyChanged`. The owner shares findings by
    email to a TrustedSender's contact address on record, not through the event stream. Decide whether any
    classification field is ever public, what the registry's `visible_to` permits, and whether a disclosure to a sender
    is logged (item 76).
80. **Reason codes are not in the dictionary.** The approved codes live in `trust_classifier.py`. The owner's rules over
    time (invited but not registered, wrote to both addresses, notice capped) need new ones. A message the classify step
    cannot read, or whose bytes changed, should be logged as `MessageUndecided`, which the dictionary has and nothing logs yet;
    the alarm in item 70 can count it. Decide whether the codes become dictionary vocabulary.
81. **Decision-factor ids have no home in the dictionary.** The current list is the v2 Decision-Factors worksheet: 23
    factors in four groups, ids like `auth-spf` and `inf-tls`, labels Validated, Observed, Inferred and Unknown. The v2
    file is `artifacts/templates/TrustedSender_Decision-Factors_Template_v2.html`, and a test keeps its ids equal to `factors.py`. The dictionary has none
    of them. `code/EmailAnalysis/verify` holds the ids in `factors.py`, five checks that need only the message
    (`id-reply`, `con-links`, `con-files`, `trk-open`, `opt-out`), two that look up DNS and run only with `--live`
    (`auth-spf`, `auth-dkim`) and the label rules: an AI cannot claim Validated, and only a passing check awards it. A
    check that finds nothing cannot contradict a claim; the status is UNCONFIRMED. `share.py` builds the shareable
    report from the owner's worksheet: private unless Share is yes, only five fields, cleaned evidence, inferences only
    after approval. The SPF evaluator expands macros and handles exists, but does not decide records with ptr or the p
    macro, and does not count void lookups; an UNVERIFIABLE result says why. The DNS checks have run for real on a
    message whose SPF record uses macros: the record was followed to a pass, and a wrong delivering address gave
    UNCONFIRMED. DKIM has only seen a copy with no sender signature. Not
    built: checks for the other 16 factors (history and the live-network ones need their sources), event logging and
    any rule that acts on a finding.
    Decide whether the ids and verdicts become evidence vocabulary, and whether the v2 worksheet joins
    `artifacts/templates`.
82. **Decision-Impacts has no concept.** The page says TrustedSenders can input and query the decision-impacts of named
    stakeholders and that both sides log the events. The dictionary has only the Stakeholder Party role (`SP`). Decide
    whether this becomes events and an API, or the page stops promising it.
83. **The budgets.** Defined today: 21 of 96 placeholder keys, 30 of 32 event types, 19 of 24 action types. Trimmed in 5.0.0, and in 8.0.0
    by the 50 keys that nothing used (maintainer); an intermediary (`IP_`) and a stakeholder (`SP_`) have none now. A key comes back when a form,
    page or template uses it. The patch is `code/data-dictionary/patches/applied/unused-placeholder-keys.patch.json`.

92. **Events for requests and mail operations: what is still to build.** In the dictionary since 3.7.0, all agreed with the
    maintainer: `RequestRecorded`, `RequestStatusChanged`, `MessageReleased`, `MessageDelivered`, `MessageUndecided`,
    `RecordAccessed`, `SuppressionChanged`, `ClientChanged`, `SendWithheld`; the `requests`, `messageKinds` and
    `registration.preferences` vocabulary; address link statuses and mailbox types; the `recipient` role. Logged today: `RequestRecorded`, `RequestStatusChanged`,
    `MessageDelivered` and `ClientChanged`. To build, each on its own:
    - Found addresses carry no trust: done in `registry.py` (`add_found`). Nobody is asked to confirm one (maintainer): it is closer to a connectivity
      test, and people take it for proof of identity. Nothing finds addresses yet. When mail looks like a TrustedSender's and is not from an address
      they declared, what they get is the notice and analysis of a possible spoof.
    - Withhold a send to a found or unregistered address: `registry.withhold_reason()` gives the reason, from the statuses the
      owner sends to. Left: call it before sending, keep the owner's setting somewhere, and log `SendWithheld`.
    - Recognize sign-in codes and classify them `restrict`. Then build expected codes (the SIGN-IN CODES FOR AGENTS rule in the dictionary): an
      agent records the service, the workflow and a time limit, and gets only the code that matches. Never store the code in an event. Also let in thread answers by the 30-day rule; read `onBehalfOf` (87, 69).
    - SES deliveries and delays are logged as `MessageDelivered`, together with bounces and complaints, by a Lambda: `feedback_log.py`,
      `feedback-lambda-template.yaml`, `package_lambda.py --feedback`, `feedback_parameters.py`. Deployed on 2026-12-28 as stack
      `ts-feedback-log` and proven there with one delivery and one simulated bounce. A bounce is logged as `BounceReceived` only, not also as a refused
      `MessageDelivered`. Inbound deliveries are not logged.
    - Copy all mail sent from Google to the capture address and fill in `forwards` and `recipientStanding` on `EmailSent`. A second,
      optional Google rule marks or quarantines a forward; it is off by default and never rejects, because a rejected message
      gets no other rule and so would leave no record. To test: what Gmail writes in a forward, whether automatic forwards are
      copied, and whether a quarantined message is.
    - Match failure notices for mail sent by hand from Gmail (`BounceReceived.matchedBy`). The mailbox report already does it offline.
    - The registry's roles, and `view-own-mail`, need the API to limit a Recipient to mail addressed to them.
    - Filtered event feeds: today one Kafka topic carries everything (9).

93. **One schema for every request and response** (maintainer). `artifacts/forms/trustedsender-request-response.schema.json`: one of
    the dictionary's 19 actions, that action's parameters, and the answer. No version in the message, and no due date: the system
    works out `dueAt`. A test keeps the schema and the dictionary equal. The routes are built, tested
    and deployed: `request_routes.py` and `code/TrustedSenderService/request_desk.py`, which has the rules for who may ask and who
    answers. How they are deployed: `template.yaml` with `api_parameters.py` (two deploys: the second needs the first one's address and key),
    then `sign_ins.py` for the Host's own sign-in, then `first_request.py`, which sends one request and one response through the API
    and looks for them in the event log. The API was deployed on 2026-12-28 as stack `ts-api`; the Host's sign-in and the first request
    passed there on 2026-12-29. The next deploy updates it: `ts-events` first (99), then `ts-api`, then `first_request.py` again, which now also tries a
    preference, a limit and the activity. `what_is_here.py`, beside the templates, shows what is in the account and whether a waiting change is
    safe to apply. `update_api.py` does a whole update of `ts-api` and asks once. They record and track. `AllowAddress`, `BlockAddress`
    and `ReleaseMessage` are also carried out (`carry_out.py`), and `done` is logged only after that worked. That is not in the deployed
    stack yet. The three ways to unsubscribe are built too (96). So are preferences (98), activity (99) and limits (100). Each comes with a folder in `code/examples`. Also: `answer_days`
    from the owner's settings, and a timer that logs `WorkflowTimedOut` and expires what is overdue; `Connected` or `Permissions` wired in `app.from_env` (it uses `Default`); the registry, without
    which the owner cannot ask a TrustedSender anything; a partner on a grant for actions about an address; an index for `list`,
    which reads every request of a party; and a generic response template. The two
    `trustedsender-request-response` template answers only "become a TrustedSender", and it
    says that new addresses are added automatically and that a tracking pixel is used; both statements are out of date (*maintainer*).

94. **Who decides whether an agent may go ahead: the implementer** (maintainer). Implementers, Maintainers, Recipients and TrustedSenders
    each answer for the controls around their own use of TrustedSender. `code/TrustedSenderService/permissions.py` has one question
    with three possible answers (yes, no, ask the owner) and three things that can answer it: `Default`; `Permissions`, an option for
    implementers with no permission system, with "don't ask again during this workflow"; and `Connected`, which asks the
    implementer's own decision-maker. What stands behind `Connected` is out of scope here (AGENTS.md, "Where the TrustedSender System ends").
    The request routes call it. Left: call it from the sender and the expected-code check; let a deployment name the function that
    reaches its decision-maker (`app.from_env`); and a table for `Permissions`.
    **Rule for allowing and blocking an address** (maintainer): an agent makes a request, always. Somebody else decides: the owner, or an
    agent to which the owner gave a role that holds `change-mail-policy`. An agent cannot decide its own request, and cannot replace the
    lists with `PUT /policy/addresses`. The proof is the deciding agent's own sign-in and its role on record; `MailPolicyChanged` names it.
    How that agent decides is out of scope. It cannot be seen here if one agent was given two sign-ins.
    To consider, once there is a better way than a dictionary change for each new permission (maintainer): narrower authority. The only role that
    holds `change-mail-policy` is `owner`, so an agent that decides these requests can sign in with all the owner role allows an agent. The
    dictionary already lets a deployment supply its own role-to-decisions policy; that may be the way.

95. **Artifacts: one pass over the forms, pages and templates, with TransFormeR** (maintainer: set aside until just before the first end-to-end
    test, which may be only a request and a response). To bring in line with the dictionary's `glossary`:
    - The contact address: `{{CP_contact_email}}` in templates, never a fixed one. By convention `trustedsender@` the Host's own domain.
    - Names of the Host's own agents, out of the pages and templates. The links to an
      `agent.json` become the `x-agent-card` tag.
    - "TrustedSender" alone where the System or the Program is meant.
    - The out-of-date statements in the request-response pages (93), and the form vendor's embed (18).
    Sets to make, each with a landing page, form, script, handler and send template: registration, universal unsubscribe, general
    unsubscribe, request and response. Registration is made: `sets/registration@1.0.0`, the generic pages
    in `artifacts/pages`, `registration_handler.py` and `confirm_handler.py`, and the email in `artifacts/templates`. A test takes it from
    the page to the accepted TrustedSender. It has its own stack, `registration-template.yaml`, with
    `registration_setup.py` for the parameters and the Host's own pages: a public API with two routes, two Lambdas, the registry's hash
    key in Secrets Manager, and two limits (posts an hour for a visitor, emails a day in all). Not deployed yet. The main API reads the
    registry with the same key, which the API stack makes (output `AddressHashKeyArn`). Left: a receipt with the registration's id and an unsubscribe link, which the old page
    promised and nothing sends. Universal unsubscribe has a set without its handler and send template.
    Decided (maintainer): only generic pages, forms and templates are in the repo, named by pattern (request, response, notice, report) and
    not by subject; a Host's own versions stay in its private folder, and it may publish them itself. `artifact_id` replaces
    `formVersion` in submissions (4). A form's address stays empty until the API has a route for it; `Code.gs` is the backup.
    Responses and reports need more thought before any is built. An agent answers with a versioned template and never with
    text of its own, so the Host controls which information it can use. Built: `template_render.py`, where a manifest says for each key whether
    the Host, the System or an agent may supply it, and anything else is refused. Not built: a template that an agent answers with. A response links to personal information and does not attach it: an attachment can be
    passed on to someone it was not meant for. A link needs its own check of who opens it, and an end date.
    Older backlog items and docstrings use "maintainer" and "owner" in the old way; change them only when they are edited anyway.
96. **The three ways to unsubscribe** (maintainer): *one-click*, the link in a message (RFC 8058); *general*, a page for everybody else; *universal*, for
    registered TrustedSenders only, with a single-use link sent to the contact address. Built and tested, not deployed: `unsubscribe.py`,
    `unsubscribe_handler.py`, and `stops.py`, which is asked before a message is sent. The example is `code/examples/unsubscribe`. There is no
    Resubscribe: registering again and confirming the address is the way back, and lifts a stop that came from an unsubscribe. To build:
    - The deployment: a template, `package_lambda.py`, a limits table. The registry table and hash key are those of `ts-registration`.
    - The pages: the first universal page and the general page need their `artifact-id`, and their schemas `artifactId` in place of `formVersion`.
      The general page needs a set of its own.
    - News and other mail to others goes out through `Unsubscribe.send`, which adds the one-click link. Nothing does yet.
    - Check with a real message that SES signs both List-Unsubscribe headers, as RFC 8058 requires.
    - The universal page answers a little later when it has an email to send, which could show who is registered. Send from a queue.
    - A TrustedSender whose registration ended can still sign in to the API until the Host revokes the sign-in (`sign_ins.py`).
    - A registration made by hand, without a form, has no contact address on record, so its contact cannot use the universal page.
    - A reply to a message that says "unsubscribe" is not read. Neither is the postal address that CAN-SPAM requires put into messages.
97. **Other channels: an event, and no more for now** (maintainer). What an agent asks of a sender, such as to stop texting, is a request that the
    service logs (`RequestRecorded`): `LimitProcessing` with the channels. The example is `code/examples/stop_texting_me`. How it reaches a sender is up to
    the Host's agents. Connecting to a phone provider is out of scope for now. When it is taken up: the text STOP is itself the request, unlike an
    opened link; what a caller or texter said is stored and never an instruction; `stops.py` already takes phone numbers, but nothing
    asks it before a call or a text; and nothing records when and how a number agreed to texts.
    More than one registered channel makes a TrustedSender harder to spoof: use that in the analysis of possible spoofs.
98. **Preferences: read and set through the API.** Built, not deployed: `preferences.py`, `preference_routes.py`; the example is `code/examples/preferences`.
    The names and values are those of `registration.preferences` in the dictionary. Only a person changes the owner's own. Left:
    - `agents-read-body` is asked by `message_reader.py` (74), for the owner and for the TrustedSender. Nothing asks the others before it acts yet:
      whatever sends or forwards has to.
    - "The stricter one applies" when a TrustedSender's choice and the owner's differ, but the dictionary does not say which value is stricter.
    - `channels` says which channels a TrustedSender accepts. Whatever picks a channel to reach them on has to ask it, and the stop list, which wins.
      The registration form does not ask for it: it says that channels are chosen after the registration is confirmed.
99. **Activity: a party reads the events about itself.** Built, not deployed: `activity.py`, `activity_routes.py`; the example is `code/examples/activity`.
    Everybody gets the public projection. Each event is in one party's list; `trusted_sender_service.about` says whose. Left:
    - To deploy: update `ts-events` first (it gets `about-index`), then everything that logs events, then `ts-api`. An event logged by older code is not
      found. A test table made by `create_table` has to be made again.
    - Events that name only an address (`SuppressionChanged`, `SendWithheld`, `EmailSent`) are in the owner's list, so a TrustedSender does not see them.
    - Few events have public evidence, so most show only that something happened. Decided for now (maintainer): the details of requests and
      preferences stay private.
    - An event feed that is sent (`event-feed`, 9) is not built; this one is read.
100. **Limits: a TrustedSender's instruction about reaching them.** Built, not deployed: `limits.py`, `limit_routes.py`; the example is
    `code/examples/limit_processing`, which reads it as the clauses of a data processing agreement (maintainer). `LimitProcessing` from a
    TrustedSender is in force at once, until they withdraw it, and nobody else can end it (maintainer); asked of a TrustedSender it is still
    a request (97). Email is kept by the sending code; for any other channel the Host's agents have to read `GET /trusted-sender/limits` first. Left:
    - To deploy: fill in `Intermediaries`, and give whatever sends the Host's mail the requests table, to read.
    - The log says that a limit was given and withdrawn, not what it limits: no event has a field for it. The request has it.
    - **Sensitive information, to the standard for businesses that the CCPA covers** (maintainer: whether or not the law requires it; Civil Code
      1798.121, 11 CCR 7027). Built: `sensitiveInformation` (dictionary 7.2.0); while it is in force `message_reader.py` gives the owner's agents none of
      that TrustedSender's messages. The example is `code/examples/limit_sensitive_information`. Left, before a Host can say that it honors that right:
      - The public page is built, not deployed: set `limit-sensitive-information`, `limit_form.py`, `limit_form_handler.py`. It asks for one address and
        nothing else, and is in force at once; taking it back needs the link sent to that address. To deploy it: a template, `package_lambda.py`,
        a limits table, the registry and requests tables and the hash key; and a Host has to link to it by the name that the rules give, "Limit the
        Use of My Sensitive Personal Information", and offer a second way to ask (7027(b)).
      - The page says what the Host does. A Host has to check that every word is true of it, and that its privacy policy says the same.
      - The page answers a little later when it has an email to send, which could show that an address has a limit. Send from a queue (as in 96).
      - An address limited on the page is not shown in `GET /trusted-sender/limits`; the request is in the owner's list, without the address.
      - Word to the intermediaries, and to anyone the information was disclosed to since the request, within 15 business days.
      - Nobody may be asked to agree to such use again for 12 months. Nothing asks today; whatever will has to look at the date of the limit.
      - A request by somebody's agent may be refused without that person's signed permission. The page asks for none.
      - Whatever else uses content has to look at the limit: `EmailAnalysis` reports on a mailbox do not.
      - A Host's own copies outside the System (a mail program, exports) are the Host's to deal with.
    - Nothing tells a TrustedSender that the Host is about to use a new intermediary, so that they can object first.
    - Of such an agreement the System does not cover: purposes, retention and deletion (`RequestDeletion` is a placeholder), audits, and what an
      intermediary does by itself.
101. **From an event to an action: one pattern** (maintainer). AGENTS.md has the five steps. Built, not deployed: the map (`eventActions`,
    dictionary 8.1.0), its check (`event_actions.py`), and the report of what the code does (`coverage.py`). Left:
    - Step 4, asking a preference. The first action that needs it is an agent reading a message; `message_reader.py` asks `agents-read-body` by
      itself today. The values to add are a default and "ask": me, or us together (maintainer). It needs an order from strict to loose (98).
    - Stop words, health information among them (maintainer, 2026-12-31). Built, not deployed: `stop_words.py`. Only a sample is in the repository; the
      list is in the private folder, and an encrypted copy goes to `POLICY_BUCKET` with `stop_words.py put`. A match makes a message `restrict`, or stays
      with a held one as `ownerOnly`, so a release does not open it to agents. Who sent it cannot tell. No list: nothing is for agents. No match
      proves nothing. In the same step: a message that cannot be read in full, or whose virus check did not pass, is held also for a TrustedSender
      in good standing, and only the Host's side lets it in; one that failed the virus check nobody does. Left:
      - A TrustedSender who always encrypts waits every time (maintainer: held, at least for now). The Host is told that it waits (116).
      - Before deploying, see in a real notification that the gate gives `virusVerdict`: PASS. Without it every message is held.
      - The classify step needs `s3:GetObject` on `stop-words/*` and `s3:ListBucket`. Its own stack does not exist yet.
      - A new list counts for what an agent reads from then on. The recorded decision changes only when a message is classified again.
    - Which analysis of a message runs by itself, and for which senders: not decided (maintainer). The more a check reveals, and to more people,
      the less it should run by itself.
    - Due dates: nothing acts when one passes, and nothing tells a TrustedSender that something waits for them.
    - `ContactReacted` has no meaning and nothing logs it: define it or take it out.
102. **Complaints.** Built, not deployed: `complaints.py`; the example is `code/examples/report_phishing`. A phishing complaint about a message holds
    all mail from that From address at once. Refused by a person of the Host's, or withdrawn by the TrustedSender or Recipient who complained, it opens
    again. Done, it stays closed to everyone, whoever complained (maintainer): new mail is classified `block`, reason `closed-by-complaint`, and
    neither a release nor `AllowAddress` opens it. Any other complaint is recorded and answered. Left:
    - An investigation, audit or assessment is a process of its own, to be added on (maintainer). Until then a person of the Host's can open an
      address again that was closed by mistake: `address_list.py reopen`.
    - Whoever complained is reached through another channel or an intermediary, not at the closed address (maintainer). The System sends nothing
      there (104); there is no other channel yet.
    - To deploy: the classify step has to be updated with the API, because it notes who sent a message. One that was classified before has to be
      classified again before it can be reported.
    - It holds an address, not a domain or messages that look alike. A sender who changes the address gets past it.
    - Whatever delivers mail to a person's mailbox has to ask `message_state.py`. Nothing does, because delivery is not built (74).
    - The Host is told that a complaint waits (116). Nothing gives a TrustedSender the event-id of a message that was forged in their name.
    - A Recipient can report any message whose event-id they know, because no event says whose mailbox it was for.
    - The hash of an address changes with the registry's key, so neither a hold nor a closed address outlasts a new key. For a closed one that matters: move
      them when the key is changed.
103. **No lock-out: a TrustedSender in good standing always gets through** (maintainer: anything else is a catastrophic failure). Good standing =
    the registration is accepted and the address confirmed. Built, not deployed: `registry.in_good_standing`, the classify step, `complaints.py`,
    and `standing.py`, with which the Host suspends a registration and gives it back. Left, and until then the promise is not kept:
    - Mail sent for a TrustedSender by a service that signs with its own domain is held, because it looks like a forgery (67).
    - Nobody is told that a message was held. The registered contact has to hear of it, not at the address that may be forged, and be able to see
      a safe copy (maintainer).
    - Whoever registers and confirms an address is in good standing under the `open` admission policy. An address that a complaint closed gets no
      confirm link (104), so its holder cannot register until a person of the Host's reopens it (102).
104. **One door out** (maintainer: matters most). Built, not deployed: `stops.Stops.allowed` checks every message for closed addresses, stops and
    limits, and `transport_adapter.py`, the only code that calls the mail provider, refuses a recipient that was not checked. Left:
    - It cannot see what the Host sends with its own mail program. The provider's own suppression list would cover more, and is not filled.
    - The preferences for outgoing mail (`channels`, `replies`) are not asked here yet (98).
    - To deploy: `ts-registration` has a new parameter, `RequestsTableName`; `registration_setup.py` fills it in.
105. **Spam reports and bounces stop the mail** (maintainer: whoever marks a message as spam gets nothing more, the messages of the Program included,
    until they contact the Host or register again). Built, not deployed: `feedback_log.py` puts the address on the stop list, `address_list.py` shows,
    stops and resumes one by hand. An address that does not exist is treated the same. Left:
    - To deploy: `ts-feedback-log` runs an older version. Deploy `ts-api` first, which makes the key, and then this again with `--api-stack`.
      Until then a report is logged and stops nothing, with `not_stopped` in the log; no alarm watches for that word.
    - Not every provider passes spam reports on, Gmail among them. The one-click link is what works there.
    - A report on a message to several people at one provider can name all of them, and then all are stopped.
    - The one message that can still go to such an address is the link that somebody asks for on a page, which anybody can type an address into.
      It is limited to one an hour.
    - Nothing tells the Host that somebody was stopped, or a TrustedSender why the mail ended (103).
106. **One address list, and no address in it that can be read** (maintainer). Built, not deployed: allow, hold and block entries, complaints and the
    registry find an address by one keyed hash (`registry.list_value`), whole domains included; `address_list.py` shows everything that counts for
    one address in both directions, and stops, resumes and reopens it. The gate drops nobody by address any more. An older list is read, and is put
    right with the next change. Left:
    - Where an address can still be read, apart from the encrypted copy that a TrustedSender and the Host can open (107), because somebody has to write to it or decide about it: the registration form (`SUB#` in the registry), the
      `parameters` of a request such as `BlockAddress` (requests table), the stored mail, and what the mail provider keeps. Decide how long each stays,
      and whether a request forgets its address once it is done.
    - The hash is keyed (HMAC-SHA-256), which protects better than a plain one. A list from elsewhere that holds plain SHA-256 hashes, as DROP's does,
      cannot be compared with it; that would need the addresses, or a second hash.
    - Nobody can print the list. Whoever has to check it needs to know the address. A Host that wants more has to keep its own notes.
    - The API can now try whether an address is known, because it has the key. Only the Host's side can make it do so.
    - `hold` entries are still skipped by the classifier (19).
    - A changed key would lose every list, stop and closed address at once. There is no way yet to change it.

107. **What a TrustedSender can configure and monitor** (maintainer: the options the System gives the Host are extended to them; that is the
    incentive to register). Built, not deployed: activity, preferences, requests, limits, and their registered addresses
    (`registered_addresses.py`, `address_routes.py`), which the Host's side reads too and every reading of which is logged. Left:
    - Only the Host's Entity has a mail policy here (`api_router.only_the_owners`, and the applier checks it again). Before, a TrustedSender
      with the scope `policy:write` could have replaced the Host's.
    - A TrustedSender has no way yet to get a sign-in (56). Until then none of this reaches them.
    - Agents: `agents.py`, `agent_routes.py`. A person approves one by its public key, to read or to manage, changes that, and removes it at
      once; the Host in person does the same for its own. Left: what an agent has to hand over is a key that somebody pastes. Its agent card
      (`agentEndpoint` in the registration form) could carry it, once we fetch one safely.
    - Registering and leaving with an agent: the endpoints exist for the forms, and the agent calls the same ones.
    - Declare, correct and remove an address; say which of their own senders may write to the Host (90); who acts for them.
    - What became of each message: `messages.py`, `message_routes.py`, for the addresses that they confirmed and share with nobody, since the
      classify step notes whose mail it is. The four parts of step 4, approved (maintainer, 2026-12-31): this; a safe copy of a held message; a
      signed-in person says that it was theirs and it is released at once, an agent asks the Host; a notice by email without a link, once a day
      at most, that they can turn off (`message-notices`), and `CorrectRecord`. Built: `safe_copy.py`, `messages.may_confirm`, `request_desk.py`,
      `notices.py` (an hourly part of the registration stack), and the dictionary (8.8.0, 8.9.0). `CorrectRecord` is a request that the Host answers and
      then does by hand. Left: remember for a service that signs with its own domain that its mail was theirs (67); a second channel. To deploy, the API stack needs `MailBucket` and `GateKmsArn` for the copy.
    - Which of the Host's rules concern them.
    - The bundler: datasets put together ahead of time for whoever is signed in, also as an answer to a request for information. The parts
      that read (activity, preferences, limits, addresses) all take (caller, Entity, TrustedSender), so that it can call them.
    - Sign-in, approved (maintainer, 2026-12-31): a person with a passkey, set up from the page that confirms their address; an agent with its
      own key, approved by that person, who can widen it up to what they have. Never `policy:write` or `classify:run`. Access follows the
      registration: none while pending, reading and asking while suspended, none once it ended. A lost sign-in is given again through the
      registered address, after which addresses and agents cannot be changed for three days. Losing it never affects mail. Built: the
      dictionary (8.7.0), so that they see who read what and who can sign in, and the passkey: `sign_in.py` and `SignInFunction` on the
      server, `passkey_sign_in.js` in the browser, tried with a made-up device only. No screen is part of it (maintainer: no portal, and
      signing in is not tied to one): the confirmation page offers to set it up, `sign-in.html` is an example, and any other screen on a site
      of the Host's needs the script alone. To deploy: `--site` and `--passkey-domain` in `api_parameters.py`. Settle the domain first, because a change
      makes everybody set up again.
      A lost sign-in: `sign_in_link.py`, and the hold in `oauth_clients.HOLD_MS`. Left:
      - Whatever changes an address or who the contact is has to ask `held_until_ms` first, as `agents.py` does.
      - Somebody who lost the mailbox too registers anew with another address, and the Host ends the old registration. Moving one to a new
        address does not exist. A suspended TrustedSender who lost the device has to write to the Host.
      - The copy of the email that the Host keeps holds the link. It works once and for an hour, and the Host can do anything anyway.
108. **The "Become a TrustedSender" email reads as a door closing** (maintainer, 2026-12-31). It may be the first thing that a future TrustedSender ever gets
    from the Host. `artifacts/templates/trustedsender-request-response.html` tells somebody who asked to be trusted that everything sent to the inbox is
    "quarantined by default — deny-all, no exceptions". That was meant to show that nobody is singled out. Rewrite it around cultivating the relationship:
    what they gain, what the next step is, and who to ask. Seen while looking:
    - It is not true any more either: mail from a TrustedSender in good standing is let in once it is authenticated, and what may be forged is held, not refused (103).
    - The subject says "Your request to become a TrustedSender", and the text says that there is no record of their request.
    - The new addresses added automatically and the tracking pixel are out of date (line in 93), and there is no pixel in the file.
    - It asks to be taken off the sender's mailing list in the same message, and has spelling mistakes ("recieve", "mesages").
    To decide: when it is sent, because an answer to somebody who asked and an invitation to somebody who did not are two different emails.
109. **Two pages for agents** (maintainer, 2026-12-31). `AGENTS.md` is for agents that change the code, and keeps the working rules. `INTERACTING.md` is for an agent of
    somebody who might register. A name does not bring anybody there, so what counts are the links: `AGENTS.md` sends them on in its first line, and
    the README of `code/`, an invitation and a Host's site have to link to it. Left:
    - The README of `code/` sends agents to `AGENTS.md`: change that to `INTERACTING.md`.
    - A visiting agent meets a Host's site or email, not this repository. A Host needs a version to publish with its own address (107).
    - The working rules are never replaced or lost. If another text ever takes the name `AGENTS.md`, they move to a file of their own first.
110. **A person has no page to set their preferences on** (maintainer, 2026-12-31). After registering, preferences are read and set through the API
    (`preference_routes.py`), which is an answer for software and not for a person. `sign-in.html`, the example screen, shows addresses, activity,
    messages and corrections, and no preferences. Proposed: a preferences part on that example screen, in plain words, with what applies until they
    choose. There is no portal (107): it stays an example that a Host may take. It would also give `message-notices` its switch. Checked:
    - What somebody writes in "Communication preferences" on the registration form is kept as text. Nothing turns it into a setting, and nobody is
      asked to. Either somebody at the Host reads it and answers, or the form has to say that it is a note.
    - The dictionary has nine preferences, and the code asks two before it acts: `agents-read-body` and `message-notices`. The other seven can be
      set and change nothing yet (98). A page or a README that offers them has to say so, or offer only what works.
111. **Orientation, in both directions** (maintainer, 2026-12-31). "Orientation" is the new word for what a TrustedSender goes through after registering (90).
    Setting up an API client or an agent's key keeps the word onboarding (56), because that is another thing. It can be a live conversation, something
    done at one's own pace, or both, and that is a preference and not a rule. Each side chooses for itself, and either can invite the other: a
    TrustedSender can invite the Host, or the Host's agent, to its own. Proposed for the dictionary, to approve first: a preference `orientation`
    (live, own-pace, both, none) and an action to invite the other side. To settle:
    - An agent that attends says that it is one and for whom, and agrees to nothing there: agreements are asked for as requests, and a person answers.
    - `wantsTrustedSender` in `trustedsender-onboarding.src.schema.json` is where "both directions" starts. That form is a draft with no page.
    - Its questions about CAPTCHAs and a DPA read as a test to pass. Turn each into an offer with something in it for them: "our agent signs every request,
      so you know that it is us. Would you accept that instead of a CAPTCHA?" (the signature agreement, 90).
    - `willSignDpa` asks for a DPA that promises not to block agents. A DPA is about personal data, so that promise belongs in the signature agreement, and
      the DPA stays a question of its own.
    - "Compliance is bi-directional" (maintainer): what each side asks of the other applies to itself too. Say it as a promise the Host keeps first.
    - What applies between registering and finishing Orientation (maintainer, the happy path): their address is recognized from the day that they confirm
      it, what they have not chosen stays "not a yes", and nothing that needs an agreement starts until there is one. So Orientation is an offer and never a
      gate, and somebody who never finishes it loses nothing. Checked: the first is so under the `open` admission policy, which is the default and
      the only one built. Three limits to say aloud: recognized means that mail which is really
      theirs gets in, and mail sent by a service that signs with its own domain is held even so (67). It counts for the
      contact's address, which the form confirms, and there is no way yet to confirm another, such as the one that a newsletter or an invoice comes
      from: that belongs early in Orientation (107). And "not a yes" has one exception, by an
      earlier decision: `message-notices` is sent until they say no, because it protects them.
112. **The dictionary is written for its makers** (maintainer, 2026-12-31). `worksheet.md`, made by `worksheet.py` with `general-unsubscribe.values.csv`, was meant as
    the readable view, and nobody kept it up. Built: `dictpatch.py` makes it again with every dictionary change, and a test fails if it is out of date. Left:
    - It shows the meta tags and the placeholders of a page, and nothing else. A reader who asks what can happen, what can be asked for and what can be
      chosen (events, actions, preferences, the glossary) has no readable view. It could be made from the dictionary in the same way, with what the
      code really does beside each (`coverage.py`), so that no table is kept by hand, the one in the README of `config/` included (110).
    - The `x-artifact` in the values file is in no other file of the repository, so the lines to paste would trace a page to nothing.
113. **Only a person accepts an agreement, on either side** (maintainer, 2026-12-31). Built, not deployed: `RequestDesk.answer` refuses an agent
    (`person_needed`), which can still propose one and say that it has one. To decide: whether an agent may end an agreement, and whether a TrustedSender's
    agent may set `agents-read-body` and `phi-to-baa-holders` to yes for it, where for the Host only a person sets preferences. It can do both today.
114. **Stop words hold back what goes out, too** (maintainer, 2026-12-31). Built, not deployed: `stops.py` looks at what somebody wrote in a message, with the
    list that incoming mail is checked with, and keeps the whole message in `held_mail.py` until a person of the Host's lets it go (`ReleaseMessage` with its
    `SendWithheld`) or drops it (`held_mail.py drop`). After 14 days nobody can let it go. The wording of a template is not searched, or a stop word could
    stop the message that confirms an address and lock somebody out. Left:
    - It cannot see what the Host sends with its own mail program. That takes a rule at its mail provider.
    - Nothing that is deployed sends anything but templates, so nothing would be held there. Whatever sends free text needs `stop_words` and `held`, may write to
      `held-out/*` in `PolicyBucket`, and has to call `HeldMail.deliver`, which sends what was let go.
    - Health information may go out without waiting to whoever holds a business associate agreement (maintainer). `ProposeAgreement` has a `kind`, and
      `RequestDesk.agreement_in_force` says whether a `baa` is in force, a person of each side having agreed. Only words below `[health]` in the list count, every
      recipient has to be the confirmed address of a holder, and they have to have chosen `phi-to-baa-holders`. `X-Agreement` is on every message to one holder
      alone. It is not proof and not a secret, and says nothing about the content. Whatever sends needs `preferences` and `agreements` for this.
      Whether two recorded answers are a signed BAA is a question for the Host's lawyer. Left: no event says that something went out because of a BAA; the
      kind of an agreement is not on any screen yet; and nothing keeps the signed document (the private folder has a place for it).
    - Dropping one is kept with it and not logged: there is no event for it.
    - It does not look at the names of the people that it goes to.
115. **READMEs, written in another chat** (maintainer, 2026-12-31). Checked against the code; what was wrong went back to the maintainer. When they are added:
    - `AGENTS.md` points to parts of READMEs that will not be there: "Status" and "Rules that hold it together" in `README.md`, "Sets" in that of
      `code/data-dictionary`, and `acceptance-standards.md` to the gate's. Move what still counts, or take the pointer out.
    - The links between them have the names of drafts (`README-code.md`), and have to become paths.
    - A test could check that every file, folder, route and preference that a README names exists.
116. **The Host is told that something waits** (maintainer, 2026-12-31). Built, not deployed: `host_notice.py`, in the hourly function of the registration stack
    (new parameter `OwnerEntityId`, which `registration_setup.py` fills in). One email a day at most, with numbers and nothing else: requests that wait for the
    Host, outgoing mail that a stop word holds (114), and mail from TrustedSenders that somebody has to look at. Again after a week if something still waits.
    Left: no switch to turn it off; and the function may now read requests, their text included, to count them.

## API, authentication and policy

22. **Add one end-to-end example:** request, resulting event, response. The policy route can serve as it is.
42. **Registration intake: deploy it.** Built in `code/TrustedSenderService/registration_intake.py`, in memory only.
    - Decide: acceptance waits until the contact address is verified, which differs from `form-payload-mapping.md`.
      Accepting at once would let anyone register another person's address as trusted. Confirm, then update the mapping.
    - To build: deploy the confirm page and `confirm_handler.py` (set the page's `data-endpoint` and the link URL; API
      throttling; `HASH_KEY` from a secret store), real sending in `verification.py`, the root token and receipt email,
      and reading submissions from where the Apps Script saves them.
55. **Mail-handling policy as vendor-neutral events.** The dictionary patch is applied (3.1.0): `MailPolicyChanged`
    (decision `change-mail-policy`, owner only) and `MailPolicyApplied` (system). Built: `policy_adapter.py`, the AWS Mail
    Manager adapter, the router and `GET`/`PUT /trusted-sender/policy/{kind}`, and the DynamoDB and S3 stores. Nothing has
    run against AWS. To decide:
    - Whether `toSha256` and `appliedSha256` should be public evidence, so a counterparty can check which rules were in force.
    - A separate read decision for policy; today reading needs `change-mail-policy` because `readDecisions` holds only
      `view-activity`.
    - Whether to add a `ChangeMailPolicy` action (a lint warning until it has an operationId; the route now exists).

    Built, not deployed: the applier's Lambda entry (`gate/applier_app.py`), its template resources (`EnableApplier` in
    `config/implementation_guides/aws/sam/template.yaml`) and `gate/replay_policy.py`, which applies the decided changes that
    have no `MailPolicyApplied` (what lands in the dead-letter queue). The applier needs a system entity id (the one
    `sns_intake.py` uses) and the gate's SNS topic (45) first. Not built: a route that reads applied status, address-list
    import jobs, drift detection (someone edits the gateway by hand), other vendors' adapters. Open vendor questions are in
    the AWS gate README, "Not checked".
56. **OAuth clients: follow-ups.** Built: `oauth_clients.py`, `onboarding.py`, `totp.py`, `oauth_tokens.py`,
    `authorizer.py`. Open:
    - Lost phone, lost key, lost mailbox (see `docs/unsubscribe-token-options.md`, "To decide"). WebAuthn would resist
      phishing better than TOTP.
    - How an operator widens a client's scopes or role: `sign_ins.py` does it for the Host's own sign-in, and logs it. Left: agents,
      Recipients and TrustedSenders, and removing one. No self-service path exists, on purpose.
    - Onboarding and authorization outcomes (client onboarded, key added or revoked, token issued or refused) are not
      dictionary events. `Onboarding` takes an `on_event` hook that emits plain names; `ClientChanged` covers a client that is
      added, changed or removed (`sign_ins.py` logs it); tokens issued and refused have no event, and the event budget has room for two (83).
    - `KmsSigner` and `KmsSealer` have not run against real KMS. Package `cryptography` for the Lambda architecture.

## Event log and stand-up

51. **Event log: the go-live checklist.** Nothing goes live until all activity is logged correctly (maintainer). Agreed
    criteria, each to be shown:
    - Every action that changes state or sends something has an event type and a writer (see 60).
    - One end-to-end run per action shows the event in a real table and its projection downstream. The log is the source
      of truth and tells the story.
    - If the log cannot be written, the action stops or is kept for replay; decide which, per action. The debug log (58) is
      the backup.
    - Refusals and failures are visible somewhere, with an alarm (58).
    - Only the writer can add events, nobody can quietly edit or delete them, and a restore has been tried (59, 65).
    - No secret or token appears in an event or a log line.
58. **A debug log.** A separate table for refused, invalid and unhandled events, kept out of the event log and not exposed
    in the repo. Optionally an event such as "unhandled exception logged by system". It is the backup when the event log
    cannot be written, and what an alarm watches. The maintainer's platform has an untested handler for this; do not
    copy it.
59. **Make "append-only" enforceable.** The code only adds events (conditional puts), but DynamoDB is not append-only by
    itself: a role with `UpdateItem` or `DeleteItem` could change an item. Give the writer role `PutItem` and
    `GetItem` (`process_event` reads back the event it wrote) and no other write action, no human or other role write access,
    deletion protection and point-in-time recovery, and the Object Lock copy (47). `TransactWriteItems` has no IAM action
    of its own; the IAM documentation says each write inside it is checked as its own action, here `PutItem`. Not yet tried
    against real DynamoDB: run one transaction with only `PutItem` and `GetItem` granted. Then test a restore.
60. **Audit every module for events and event logging** (maintainer, "at some point"), against the checklist in 51.
61. **`forwarder.py` tests.** `tests/test_forwarder.py` exists. Maintainer: it "will need some tests". Say which: against a
    real DynamoDB stream and Kafka, or more cases against the mocks?
63. **Question: what counts as activity?** For example page views, refused requests, reading the log, admin changes.
64. **Question: how long are events kept, and how is an erasure request met in an append-only log?** `reasonText`
    (`FormSubmitted` evidence) is free text a person types, so it can hold their name, health details or anything about
    others: treat it as personal data. It is private evidence.
65. **Stand-up checklist (maintainer).** Create the events table (85), the registry table (40) and the state table
    (`oauth_clients.create_table`). Run `race_check.py` against the real events table. Turn on deletion protection and
    point-in-time recovery (`create_table` sets neither). Create the mail bucket with Object Lock (47). Set up the SES
    identity and send a DKIM test mail (36). Set each page's `data-endpoint`. Hosting and DNS: see 12.
85. **The events table can be deployed alone, and a local runner can feed it.**
    `config/implementation_guides/aws/sam/events-table-template.yaml` creates the table with the same layout as
    `dynamodb_store.create_table`; `template.yaml` takes that table as a parameter and makes none of its own. Deletion protection and point-in-time recovery are on, and the table is kept if the stack is deleted.
    `code/EmailAnalysis/intake/run_queue.py` reads a queue with your own AWS credentials and runs `sent_archive` or
    `classify_chain`, so events can be logged before any Lambda exists; it holds back what the handler refuses and prints
    counts only. Open: the runner acts as you, which has the write access that 59 says no
    human should have; the code only does conditional puts, but nothing enforces it, so use it for the first events
    and move to a writer role. Both ran against real AWS on 2026-12-26: the table was deployed as stack `ts-events`, and the runner
    logged `EmailSent` and `SentEmailArchived` for a message sent through SES. `code/TrustedSenderService/tail_events.py` prints the latest events with
    local times and the Message-ID; it scans the whole table, so it needs an index or a query once the table is large.

86. **A real send goes through our own code, and sends are remembered.**
    `code/TrustedSenderService/send_one.py` sends one message through `sent_log.send_and_log` and refuses any recipient or sender outside
    `OWN_DOMAINS`. It needs an SES configuration set whose TlsPolicy is REQUIRE; `ses_identity.py` names one (`CONFIG_SET`), which did not
    exist in the account until it was created by hand on 2026-12-26. With `SEND_STORE_TABLE` set it keeps each send in the DynamoDB send store
    (`send-store-template.yaml`, `dynamodb_send_store.py`): a repeat is recognised after a restart, and `normalize_event` maps a bounce's SES id
    back to its task and message. Items expire after `RetentionDays` (default 90); a bounce later than that is not mapped. Open: decide whether `send_one.py`
    stays once a Lambda sends; give the sender a writer role limited to this table.

## Repository, documentation and hosting

12. **Write a hosting and DNS guide for implementers and agents.** The old one was one Host's notes and is out of the repo. It should
    read as a guide: a site, a public API under its own name, SES records, and moving a domain, with `host.example` throughout. Input
    needed (*maintainer*): the deployment plan. Record progress in the guide as each step is built.
24. **Add `CONTRIBUTING.md`.** No `SECURITY.md` (maintainer): vulnerability reports are accepted only from TrustedSenders, who know how to
    reach the Maintainer.
25. **License.** `LICENSE` is MIT and the copyright holder is not filled in (the maintainer's edit was overwritten).
    Decide whether forms, templates and docs should instead be CC BY 4.0. Question: should the license say names and logos
    are not licensed? Why you might: CC BY 4.0 states that trademark rights are not licensed, MIT says nothing, so a note
    removes doubt and stops a reuser implying that the name of TrustedSender or of its author means endorsement. Optional,
    and not legal advice.
26. **Pin dependency versions** (checked 2026-12-17: not done). `jsdom` is pinned, with a lock file; no
    `requirements*.txt` names versions (`boto3`, `moto`, `jsonschema`, `dnspython`, `confluent-kafka`, `PyJWT`,
    `cryptography`).
27. **Duplicate files still to compare.** The copies of `dynamodb_store.py` and
    `test_sns_intake.py` under `config/implementation_guides/aws/`, which differ from `code/TrustedSenderService/` and
    `code/EmailAnalysis/intake/tests/` (checked 2026-12-17).
44. **Hard-coded domains.** Gone from code, tests, guides, pages and the dictionary: they say `host.example`, and a real value comes from the environment, a
    deploy parameter or the private folder. Idea (maintainer): start with the landing-page folders, renamed
    `business_domain` and `platform_domain`; another implementer might use one, or a `branded_domain`. It matters: it
    probably changes the party prefixes (`CP_`, `IP_`, possibly `SP_`). Also in the gate config
    (`gate_mailmanager.py`): a named mailbox as recipient, and a `capture` setting for `journal@`, though the journal is out.
89. **A sweeper or linter for dependencies on one implementation of TrustedSender** (maintainer). Anyone should be able to run
    TrustedSender in their own environment (AWS, Google, Microsoft) by following the Implementation Guides. The check reads the
    repo and lists what ties it to one installation: domains and addresses (44), account ids, regions, the names of stacks,
    buckets, tables and rule sets, and calls to one provider's services outside `config/implementation_guides/`. A strong
    guideline, not a hard rule: findings are advisory and never fail the build. Open: how to mark a dependency that is
    intended. The `Microsoft` guide holds only a placeholder, and `google` covers only journal routing.
50. **Test `code/FormIntake/Code.gs` from the live website** (*maintainer*), with `generic_form_submission_handler.js`
    uploaded beside the two pages that load it. It is deployed and saved all three forms to Drive from local pages.
## Notes for future work

Nothing here needs fixing. It is context, and decisions already made.

**Where things are**
- The processor: `code/TrustedSenderService/trusted_sender_service.py`. `process_event` validates, authorizes and writes each
  event once, to the DynamoDB event table (`dynamodb_store.py`). The table's stream feeds `forwarder.py`, which publishes only
  the public projection to Kafka and has a sweeper for anything missed. The picture is `trustedsender_event_pipeline.svg`.
- Writers: `code/EmailAnalysis/intake/sns_intake.py` (mail; its tests are beside it), and `registration_intake.py` with
  `verification.py` (registration). The unsubscribe token is `code/TransFormeR/unsubscribe_token.py`, wired into sending and intake.
- The sender lookup is `lookup()` in `registry.py`. The API is `code/TrustedSenderPreferences/`; its contract is
  `trustedsender-preferences-api.yaml`.
- Tag definitions are `metaTags` in the dictionary. The 2.0.0-draft copy that used to be in this file is gone (`x-tag-profile`,
  `x-trusted-sender-tag` and `x-legacy-endpoint` were removed in 3.0.0).
- State of the checks, 2026-12-29: `check.py` passes; the lint reports 0 errors and 0 warnings.

**TrustedSender has no domain of its own.** It runs under the Host's domain and AWS account, beside the Host's other systems, which are
separate and interoperable.

**Decisions on record (maintainer)**
- All identifiers are UUIDv7; the kinds are guidance. A token is not an identifier but has one.
- No proof of control of an address at registration; it is handled at evaluation. Registration is accepted only after the contact
  address is verified.
- Registry model: a TrustedSender is primarily the contact person; those they authorize (colleagues, ESPs) send as them. Addresses
  are registered under a TrustedSender, often by the maintainer on their behalf. Messages are judged, not entities: a registered
  address does not make every message trusted. A TrustedSender may see how their messages meet their preferences and the
  maintainer's. A second contact at the same organization is a separate TrustedSender.
- Universal unsubscribe is a single-use link the contact requests by email (option A in `docs/unsubscribe-token-options.md`): a
  request page and a confirm page, both built. Which registrations end follows from the token.
- `x-endpoint`, `x-schema-ref` and `x-agent-card` are set by the agent that generates an artifact.
- No `-draft` dictionary versions. The dictionary changes only by patch and `dictpatch.py`; ask first.
- The event log is the source of truth, and nothing goes live until it is complete (51). Whoever implements TrustedSender and sets
  themselves up as admin may read the internal record. Retry bindings expire after 7 days.
- The three forms saving to Drive through `Code.gs`, with no event, is a temporary manual stand-in for the missing API calls. It
  stays useful whenever the service is unavailable.
- The journal (capturing sent mail under `raw/journal/`) is out, and so is what depended on it: matching a reply to a task from its
  headers, comparing S3's checksum, probing that an unknown recipient is refused.
- The receipt is an HTML page, printed or saved as PDF from a browser (PDF receipts failed on the Windows CI runner).
- The virus verdict is not shared with anyone; another implementer may decide otherwise. Attachments are kept only as the
  unmodified original and are not accessible.
- Manifests may stay in the public repo. They are not published on the websites: too much to maintain, and a human reader would not
  know what they are for.
- Manifest filenames follow three patterns, from three versions of the code. The linter reads any `*.manifest.json`. It is cosmetic
  and not worth renaming.
- `generic_form_submission_handler.js` still posts to the Apps Script URL when a form has no `data-endpoint`. Marked resolved by the
  maintainer; the fallback keeps the deployed forms working.
