# Universal unsubscribe: secret token options

Version 1.1.0, 2026-12-14. Input for `SECURITY.md`. **Option A chosen** (maintainer, 2026-12-14). It is not
built into the page yet.

The person is a TrustedSender contact with a verified email address. Using the token ends a Registration
and those nested under it, so a public `registration-id` is not enough. People forget or lose secrets,
so each option lets them get a new one by email.

## Options

**A. Link on request (chosen).** Nothing to remember. The contact enters their email address and
gets a single-use link that expires (proposed: 1 hour). The link opens a page with a confirm button.
`verification.py` already does this for registration.

**B. Long-lived token, replaced on request.** A token is sent at registration and kept by the contact, like
an API key. `unsubscribe_token.py` has `mint_registration` (default life 1 year). Asking for a new one
revokes the old. Works without waiting for email, but the secret sits in mailboxes and files for months.

**C. Short code on request.** As A, but the contact types a code into the same page. It needs a short
life and a strict limit on guesses, so it is more work than A for little gain here.

Agents using the Preferences API have their own credential: OAuth client credentials with a signed assertion
(`code/TrustedSenderService/oauth_tokens.py`; open follow-ups in `BACKLOG.md` item 56). That is separate from this token.

## Rules for any option

- Make tokens with a cryptographic random generator; store only a hash.
- Give the same reply whether or not the address is registered.
- Limit requests per address and per caller. Do not lock the registration.
- Change nothing when a link is opened, only when the button is pressed (mail scanners open links).
- Put the link's token after `#`, and use a fixed site address in the email.
- Email the contact after the token is used, and log request, use and refusal without the token.

## Limit of email

A link proves control of the mailbox, nothing more. NIST SP 800-63B-4 does not allow email as an
authentication factor, although it allows it for address checks and recovery codes. Treat this as
recovery-style proof. If ending a registration must be harder than that, add a second check.

## To decide

- Whether an ended registration can be restored, and for how long.
- What happens when the contact has lost the mailbox.

## Sources

- OWASP Forgot Password Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html
- NIST SP 800-63B-4: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-63B-4.pdf
