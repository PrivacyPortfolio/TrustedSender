# Worksheet: page (dictionary 8.11.0)

Generated. Type values in `general-unsubscribe.values.csv`, not here.

## Meta tags

| Tag | Usage | Your value |
|---|---|---|
| `x-dictionary-version` | Dictionary version the tags were written against. Same MAJOR as dictionaryVersion. | 8.11.0 |
| `x-origin-domain` | Domain the message or page originates from. | example.com |
| `x-operator` | Organization accountable for the site. |  |
| `x-contact` | Where to reach the accountable party. |  |
| `x-resource-type` | What the site is: Data\|Tool\|Service\|Product. |  |
| `x-endpoint` | Full-schema action endpoint. |  |
| `x-schema-ref` | API schema an agent should read. |  |
| `x-agent-card` | Agent card for the platform's own agents. |  |
| `x-artifact` | Identifier of the released artifact this page or message was produced from. Opaque. A new identifier is issued whenever the artifact changes. The Maintainer's private manifest maps it to the files and their hashes, the dictionary version and the date. | 01a25091-6486-7937-ba0f-263b8c601f80 |

Paste into `<head>`:

```html
<meta name="x-dictionary-version" content="8.11.0">
<meta name="x-origin-domain" content="example.com">
<meta name="x-artifact" content="01a25091-6486-7937-ba0f-263b8c601f80">
```

## CP: Controlling Party (You)

| Placeholder | Usage | Your value |
|---|---|---|
| `{{CP_sender_email}}` | Mailbox sent from (current Identifier: kind=email, use=sent-from) |  |
| `{{CP_sender_email_display_name}}` | Display name sent from |  |
| `{{CP_contact_email}}` | Mailbox to contact (current Identifier: kind=email, use=contact) |  |
| `{{CP_sender_prior_email}}` | Prior mailbox sent from (expired Identifier) |  |
| `{{CP_location}}` | Street address, city, state, postal code, country |  |
| `{{CP_domain}}` | TLD affiliated with, or registered to |  |
| `{{CP_org_name}}` | Organization name |  |
| `{{CP_OBO}}` | Person or organization represented |  |

## R: Resources

| Placeholder | Usage | Your value |
|---|---|---|
| `{{R_resource_uuid}}` | Identifier |  |
| `{{R_resource_type}}` | Data\|Tool\|Service\|Product |  |
| `{{R_resource_url}}` | Location |  |
