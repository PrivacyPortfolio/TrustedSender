# TrustedSender form payloads → data dictionary 2.0.0-draft

The dictionary is the source of truth. This replaces `trustedsender-registry.schema.json` (written before I saw the dictionary; don't use it).

Files: `unsubscribe_token.py` (extended), `data-dictionary/forms/*.ui.json` and `manifests/*.manifest.json` map the fields. `data-dictionary/dictionary.patch.json` holds the dictionary changes below. In a scratch copy of your repo, `dictlint.py` reports **0 errors**, with and without the patch. It reports no warnings for these forms. I ran it with your uploaded `common.defs.schema.json`. Your existing manifests weren't uploaded, so re-run it in the real repo. Without the patch it fails on the new `agent_endpoint` kind and `preference_notes` param, as it should.

## The model, as I now read it

| Thing | What it is |
|---|---|
| `trusted-sender-id` | One per TrustedSender. A public name for the program membership. Never a receipt or a credential. |
| `registration-id` | UUIDv7, server-minted. A consent receipt. A TrustedSender has one root Registration, plus nested ones (add, modify, remove preferences) for finer-grained preferences. |
| token | Random secret (`secrets.token_urlsafe(32)`). Only its `sha256:` hash is stored. Delivered once, by email. |
| `token-id` | UUIDv7 key of the token's stored record. The record says what the token was issued for and when it expires. |

Two kinds of token share one module. A **recipient** token is bound to `(identifier-id, message-id)` and can only unsubscribe. A **registration** token is bound to a `registration-id`. It ends or changes that Registration alone, and a root token ends the whole tree. Because a token can't be re-issued, a registrant who loses theirs needs a new one.

The log actor for both forms is **system**. The filler is unauthenticated and assumed unidentified, which also matches `eventAuthorization` (`FormSubmitted` is system-only).

## Registration form (`RegisterParty`)

| Payload field | Maps to |
|---|---|
| `contactName` | RegisterParty `contact`; Party `contact_name` |
| `contactEmail` | RegisterParty `contact`; Identifier kind `email`, use `contact` (normalized, resolve-or-create, always a new binding, never "find the Entity by email") |
| `entityRepresented` | RegisterParty `type` (person→Person, organization→Organization) |
| `organizationName` | RegisterParty `organization`; `org_name` |
| `senderDomains` | RegisterParty `domains`; Party `domain` (placeholder renders the first) |
| `respondentType`, `agentIdentifier` | Raw record only. Self-asserted by an unauthenticated filler, so never in the log envelope. |
| `agentEndpoint` | Identifier kind `agent_endpoint` (new), use `contact`. An absolute `https` URI: the service URL (A2A). |
| `preferences` | RegisterParty `preference_notes` (new); a Registration receipt attribute. A string or array of strings, 1000 characters in total. Links allowed. |
| `formVersion`, `website` | Not data (`website` is the honeypot; discard) |

Server steps (default `open` admission policy):
1. Read the clock once. Mint message-id, event-id and correlation-id (UUIDv7) from that timestamp.
2. Keep the raw payload as the submission's immutable record.
3. Create the registrant Entity, bind the contact Identifier, mint `trusted-sender-id`.
4. Log `FormSubmitted` (actor system, no evidence fields apply), then `RegistrationStatusChanged` ∅→pending and pending→accepted.
5. Respond `{ok:true}` and nothing else. The page shows no IDs.
6. Run the verification checks (`VerificationSent`, `VerificationConfirmed`). Then mint the root `registration-id` and a token (with its `token-id` and `expires_at`) and email both to the contact Identifier, logging `ContactNotified`. Nothing sensitive is minted for an unverified filler.

Later forms add or change preferences by creating nested Registrations, each with its own receipt and token. Their `PreferencesChanged` events are logged by the system on a valid token.

## Universal Unsubscribe form (`Unsubscribe`)

| Payload field | Maps to |
|---|---|
| `token` | Identifier kind `unsubscribe_token`, scope `registration`. Pattern `[A-Za-z0-9_-]{16,128}`, prefilled from `?token=` (same as your recipient form). In an HTML `pattern` attribute write `[A-Za-z0-9_\-]`: browsers compile it in `v` mode, which rejects a bare trailing hyphen. |

Steps: hash the token (`token_hash`, same `sha256:` format as the Apps Script), so the capture-all stub must hash before it writes to Drive. Call `revoke()` in `unsubscribe_token.py`; it checks expiry (one year by default) and returns what it revoked. Log `FormSubmitted`. A nested token ends that Registration's preferences (`Unsubscribe` for its channels and campaigns, then `PreferencesChanged`). A root token ends the root and every nested Registration (`RegistrationStatusChanged` → revoked). Expired, revoked and unknown tokens get the same response; `lookup()` gives the reason for your log. Respond the same way whether or not the token matched. NO CASCADE still applies to intermediaries. Ending the root ends the registrant's own tree.

## Dictionary changes this implies (`dictionary.patch.json`)

- `identifier.scopes.unsubscribe_token` gains `registration`. The linter doesn't validate scopes, but the dictionary should say it.
- New `idKinds`: `registration-id` and `token-id`.
- `trusted-sender-id.locates` currently says "there is no separate registration id" and calls it the Universal Unsubscribe key. That is now wrong, so it's reworded.
- New `registration.receipts` describes the root and nested structure, and holds the `preference_notes` attribute.
- `agent_endpoint` joins `identifier.kinds` and `identifier-id.covers`, with a normalization rule. It gets no placeholder: the dictionary is at 95 of 96 keys, and an attribute costs 2 to 4.
- `RegisterParty` gains the `preference_notes` param.

## Alignment with `common.defs.schema.json`

The unsubscribe token already matches `unsubscribeToken` (16 to 128 of `A-Za-z0-9_-`). The forms now use its limits: email 254 characters, organization name 200. `hostname` validates `senderDomains`, but the HTML pattern uses a per-label version, because that schema's length lookahead anchors to the whole string and breaks on a list. Your `organizationNameList` allows up to 20 names, while the form takes one.

## Open

1. **Role in `parties[]`.** The registrant's role (CP or CTP) in the `FormSubmitted` entry is still unsettled.
2. **`agentEndpoint` scheme.** I required `https`, as A2A does in production. Say if plain `http` should be allowed.
3. **Preferences limit.** I read "1000 characters" as the total across entries, the stricter reading. The schema can't express a sum, so enforce it in code.
4. **Nested lifecycle.** Left undefined, as you asked. Token behavior is the only rule.

## HTML forms

Both are updated and need no handler change. The registration form also enforces the new limits. They send no IDs or times (the server mints them), show a plain "received" message, and mention the emailed receipt. The unsubscribe form's field is `token`, prefilled from `?token=`. Neither page is listed in a manifest yet, so their `x-` meta tags aren't linted.
