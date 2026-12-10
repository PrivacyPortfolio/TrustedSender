# TrustedSender form payloads → data dictionary 2.0.0-draft

The dictionary is the source of truth. This replaces `trustedsender-registry.schema.json`, which I wrote before seeing it: its `ts_`/`id_` IDs, client-issued `registrationId` and registration model do not match the dictionary. Don't use that schema.

Machine-readable mapping: `data-dictionary/forms/*.ui.json` plus one manifest each. With them in a scratch copy of your repo, `dictlint.py` reports **0 errors** and adds 4 warnings (the unmapped fields below). The campaign catalog (`common.defs.schema.json`) and your existing manifests weren't uploaded, so I used a one-campaign stand-in. Re-run the linter in the real repo.

## What the dictionary changes about the forms as built

- **IDs and times are server-minted.** A message-id (a form submission is a message) is "never taken from a client", and an event-id's embedded time must equal `recordedAt`. The forms' `submissionId`, `unsubscribeId`, `submittedAt` and `requestedAt` have no home and should be dropped. Your UUIDv7 and timestamp requirement is met by the message-id and event-id.
- **There is no separate registration ID.** `trusted-sender-id` is public and "a name, not a credential". The unsubscribe form should take the party-scope `unsubscribe_token` (an identifier kind the dictionary already lists). It is secret and stored hashed. No `idKinds` entry defines it yet (decision 1).

## Registration form (`RegisterParty`)

| Payload field | Maps to | Note |
|---|---|---|
| `contactName` | RegisterParty `contact`; Party `contact_name` | |
| `contactEmail` | RegisterParty `contact`; Identifier kind `email`, use `contact` | Normalized, then resolve-or-create. Always a new binding to the new Entity, never "find the Entity by email" (a consultant or agent may file for many clients). |
| `entityRepresented` | RegisterParty `type` | person→Person, organization→Organization |
| `organizationName` | RegisterParty `organization`; `org_name` | Falls back to `OBO` when absent |
| `senderDomains` | RegisterParty `domains`; Party `domain` | Plural action param, singular attribute. Placeholder renders the first. |
| `respondentType` | log envelope `actor.type` | unmapped in lint (decision 2) |
| `agentIdentifier` | log envelope `actor.agent_id` | unmapped in lint (decision 2) |
| `agentEndpoint` | none | decision 3 |
| `preferences` | none | decision 4 |
| `formVersion`, `website` | not data | version belongs to the manifest; `website` is the honeypot, discard on sight |

Server steps under the default `open` admission policy:
1. Read the clock once. Mint the message-id, event-id and a correlation-id (UUIDv7, all from that one timestamp).
2. Keep the raw payload as the submission's immutable record.
3. Create the registrant Entity (`ent_`), bind the contact Identifier (`idn_`), mint `trusted-sender-id`, mint the unsubscribe token.
4. Log `FormSubmitted` (no evidence fields apply), then `RegistrationStatusChanged` ∅→pending and pending→accepted (policy `open`), since "both transitions are logged".
5. Next workflow step, outside the form: `VerificationSent` to the contact Identifier. Later forms add channels and proofs (`SenderDeclared`, `PreferencesChanged`). `senderDomains` are not Sender Identifiers, so the form declares no senders.
6. Respond `{ok:true, trustedSenderId, unsubscribeToken}`, showing the token once.

## Universal Unsubscribe form (`Unsubscribe`)

| Payload field | Maps to |
|---|---|
| token (currently `registrationId`) | Identifier kind `unsubscribe_token`, scope `party` |

Steps: hash the token and look it up. Log `FormSubmitted`. Apply `Unsubscribe(everything)` to that Registration's party. Log `RegistrationStatusChanged` → revoked (system-logged, reason `universal-unsubscribe`). NO CASCADE applies: the registrant's ESP and other intermediaries are untouched. Respond identically whether or not the token matched. Per-channel unsubscribes later use the action's existing `channels` and `campaigns` params.

## Decisions needed

1. **Define the token's idKind.** This sketch lints clean (0 errors) when added to `idKinds`:
```json
"unsubscribe-token": {
  "class": "primary", "visibility": "secret",
  "locates": "The credential that lets its holder end one Registration through Universal Unsubscribe. Issued once to the registrant at registration; it is the Identifier of kind unsubscribe_token with scope party.",
  "format": "unt_ followed by 128 random bits as Crockford base32 (26 characters)",
  "mint": {"module": "registration-registry", "source": "csprng",
           "idempotent": "minted in the same conditional write as the Registration; a retry finds the existing Registration and issues no second token"},
  "relations": [{"role": "registration", "kind": "trusted-sender-id"}],
  "lifecycle": "stored as a keyed hash only and shown to the registrant once; ends when the Registration is revoked",
  "exposure": "never logged and never in a URL; presented in a form body"
}
```
   A registrant who loses the token needs a re-issue flow, which isn't defined.
2. **Who is the filler in the log?** `eventAuthorization` says `FormSubmitted` is system-only, with actor = acted_for by convention, but the envelope has `actor{type, agent_id}`. I'd record the respondent there. Also unresolved: whether the filler is CP (RELATIVE ROLES: the initiator) or CTP (page profile: CP is the operator).
3. **`agentEndpoint`.** The `api` channel exists but there is no handle kind. Add one to `identifier.kinds`, `identifier-id.covers` and its normalization rules, or keep the endpoint only in the raw record.
4. **`preferences` free text.** Drop it from the form, or add an evidence field to `FormSubmitted`.
5. **Token-authorized revoke.** I mapped it to a system-logged status change, not `RegistrationClosed`, which requires a role with `close-registration`. This matches your design (token holder acts, no permission step) but anyone holding the token can end the Registration. Confirm.
6. **Showing the token.** `generic_form_submission_handler.js` reads only `j.ok`, so the registrant never sees the token. One added line that dispatches the response (for example a `yoai:submitted` event) fixes it.

## Not yet done

The HTML forms still generate client UUIDv7s, the unsubscribe field expects a UUIDv7, and neither page is listed in a manifest (so their `x-` meta tags aren't linted). I'll change them once decisions 1 and 6 are settled.
