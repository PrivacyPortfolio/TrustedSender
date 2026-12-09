# Backlog

1. Bind `x-sender-system` to `IP_org_name` and add `x-sender-domain` bound to `IP_domain` (direction agreed).
2. Redefine `interaction-page` around request and response.
3. Split template ID from form ID (proposed: manifest `template` and `x-template-id`).
4. Write the worksheet generator script (agreed).
5. Report outcomes per channel for partial results.
6. Define `x-artifact`: unique, on every public asset, pointing to a public manifest on the site. Require it, `x-tag-profile` and `x-dictionary-version` on every web page.
7. Website integrity: file hashes and a signature in public manifests; fail the build if Terms or Privacy text changes without a new Effective Date.
8. Review all tags: `metaTags.tags` below, plus the references elsewhere.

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

9. A submitter response for each action.
10. A system event for "unsubscribe applied".
11. Form importer (HTML, Google and Microsoft Forms, question lists) producing pages, forms and email templates.
12. Trust analysis of forms and web pages.
13. Expand the DNS README.
14. Add `SentEmailArchived` and `ReceivedEmailArchived`, kept alongside `EmailSent` and `EmailReceived`.
15. Wire `unsubscribe_token.py` into sending and intake, with a real table.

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
