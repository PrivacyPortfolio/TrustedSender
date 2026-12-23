# Worksheet: page (dictionary 3.5.0)

Generated. Type values in `general-unsubscribe.values.csv`, not here.

## Meta tags

| Tag | Usage | Your value |
|---|---|---|
| `x-dictionary-version` | Dictionary version the tags were written against. Same MAJOR as dictionaryVersion. | 3.5.0 |
| `x-origin-domain` | Domain the message or page originates from. | privacyportfolio.com |
| `x-operator` | Organization accountable for the site. |  |
| `x-contact` | Where to reach the accountable party. |  |
| `x-resource-type` | What the site is: Data\|Tool\|Service\|Product. |  |
| `x-endpoint` | Full-schema action endpoint. |  |
| `x-schema-ref` | API schema an agent should read. |  |
| `x-agent-card` | Agent card for the platform's own agents. |  |

Not in the dictionary yet: `x-artifact`

Paste into `<head>`:

```html
<meta name="x-dictionary-version" content="3.5.0">
<meta name="x-origin-domain" content="privacyportfolio.com">
<meta name="x-artifact" content="01a25091-6486-7937-ba0f-263b8c601f80">
```

## CP: Controlling Party (You)

| Placeholder | Usage | Your value |
|---|---|---|
| `{{CP_sender_email}}` | Mailbox sent from (current Identifier: kind=email, use=sent-from) |  |
| `{{CP_sender_email_display_name}}` | Display name sent from |  |
| `{{CP_caller_phone}}` | Phone number called from (current Identifier: kind=phone, use=called-from) |  |
| `{{CP_caller_phone_display_name}}` | Phone display name called from |  |
| `{{CP_contact_email}}` | Mailbox to contact (current Identifier: kind=email, use=contact) |  |
| `{{CP_contact_email_display_name}}` | Display name to contact |  |
| `{{CP_contact_phone}}` | Phone number to contact (current Identifier: kind=phone, use=contact) |  |
| `{{CP_contact_phone_display_name}}` | Phone display name to contact |  |
| `{{CP_sender_prior_email}}` | Prior mailbox sent from (expired Identifier) |  |
| `{{CP_sender_prior_email_display_name}}` | Prior display name sent from |  |
| `{{CP_caller_prior_phone}}` | Prior phone number called from |  |
| `{{CP_caller_prior_phone_display_name}}` | Prior phone display name called from |  |
| `{{CP_location}}` | Street address, city, state, postal code, country |  |
| `{{CP_domain}}` | TLD affiliated with, or registered to |  |
| `{{CP_org_name}}` | Organization name; falls back to {ROLE}_OBO if no organization |  |
| `{{CP_OBO}}` | Person or organization represented |  |
| `{{CP_type}}` | Entity type: Person\|Organization (same meaning for every role) |  |
| `{{CP_trusted_sender_tag}}` | Trust tag of the Identifier this Party used in the current Message. Tags belong to channel Identifiers, never to a Party. |  |
| `{{CP_channel_preferences}}` | Allowed/preferred channels (email\|sms\|voice\|video\|chat\|social\|usps\|api) |  |
| `{{CP_campaign_preferences}}` | Notify, Report |  |
| `{{CP_decision_factor_reciprocity}}` | yes\|no\|maybe (tri-state). DRAFT CHANGE from true\|false; if released, treat as MAJOR. |  |
| `{{CP_decision_factor_friction}}` | yes\|no\|maybe (tri-state). DRAFT CHANGE from true\|false; if released, treat as MAJOR. |  |
| `{{CP_decision_factor_dpa}}` | yes\|no\|maybe (tri-state). DRAFT CHANGE from true\|false; if released, treat as MAJOR. |  |
| `{{CP_contact_name}}` | Contact's name (person) |  |
| `{{CP_jurisdiction}}` | Jurisdiction, free text (country, or country and state/region) |  |

## R: Resources

| Placeholder | Usage | Your value |
|---|---|---|
| `{{R_resource_uuid}}` | Identifier |  |
| `{{R_resource_type}}` | Data\|Tool\|Service\|Product |  |
| `{{R_resource_label}}` | Governance tag |  |
| `{{R_resource_url}}` | Location |  |
| `{{R_resource_owner}}` | Person\|Organization |  |
| `{{R_resource_consumer}}` | Person\|Organization |  |
