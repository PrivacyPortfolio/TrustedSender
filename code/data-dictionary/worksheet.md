# Worksheet: interaction-page (dictionary 2.0.0-draft)

Generated. Type values in `general-unsubscribe.values.csv`, not here.

## Meta tags

| Tag | Usage | Your value |
|---|---|---|
| `x-tag-profile` | Which profile this carrier follows. Must equal the manifest's tagProfile. | interaction-page |
| `x-dictionary-version` | Dictionary version the tags were written against. Same MAJOR as dictionaryVersion. | 2.0.0-draft |
| `x-origin-domain` | Domain the message or page originates from. | privacyportfolio.com |
| `x-sender-system` | Organization sending the message. Pages use x-operator. | Yo-AI Assurance Platform |
| `x-message-uuid` | Our message-id for the message this carrier belongs to. Not the RFC Message-ID header. |  |
| `x-template-id` | Template or form identifier. |  |
| `x-trusted-sender-tag` | Trust tag of the Identifier used in this message (IDENTIFIER principle). |  |
| `x-endpoint` | Full-schema action endpoint. |  |
| `x-legacy-endpoint` | Paubox-compatible alias; not advertised on general pages. |  |
| `x-schema-ref` | API schema an agent should read. |  |

Not in the dictionary yet: `x-artifact`

Paste into `<head>`:

```html
<meta name="x-tag-profile" content="interaction-page">
<meta name="x-dictionary-version" content="2.0.0-draft">
<meta name="x-origin-domain" content="privacyportfolio.com">
<meta name="x-sender-system" content="Yo-AI Assurance Platform">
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

## CTP: Counter Party (Them)

| Placeholder | Usage | Your value |
|---|---|---|
| `{{CTP_sender_email}}` | Mailbox sent from (current Identifier: kind=email, use=sent-from) |  |
| `{{CTP_sender_email_display_name}}` | Display name sent from |  |
| `{{CTP_caller_phone}}` | Phone number called from (current Identifier: kind=phone, use=called-from) |  |
| `{{CTP_caller_phone_display_name}}` | Phone display name called from |  |
| `{{CTP_contact_email}}` | Mailbox to contact (current Identifier: kind=email, use=contact) |  |
| `{{CTP_contact_email_display_name}}` | Display name to contact |  |
| `{{CTP_contact_phone}}` | Phone number to contact (current Identifier: kind=phone, use=contact) |  |
| `{{CTP_contact_phone_display_name}}` | Phone display name to contact |  |
| `{{CTP_sender_prior_email}}` | Prior mailbox sent from (expired Identifier) |  |
| `{{CTP_sender_prior_email_display_name}}` | Prior display name sent from |  |
| `{{CTP_caller_prior_phone}}` | Prior phone number called from |  |
| `{{CTP_caller_prior_phone_display_name}}` | Prior phone display name called from |  |
| `{{CTP_location}}` | Street address, city, state, postal code, country |  |
| `{{CTP_domain}}` | TLD affiliated with, or registered to |  |
| `{{CTP_org_name}}` | Organization name; falls back to {ROLE}_OBO if no organization |  |
| `{{CTP_OBO}}` | Person or organization represented |  |
| `{{CTP_type}}` | Entity type: Person\|Organization (same meaning for every role) |  |
| `{{CTP_trusted_sender_tag}}` | Trust tag of the Identifier this Party used in the current Message. Tags belong to channel Identifiers, never to a Party. |  |
| `{{CTP_channel_preferences}}` | Allowed/preferred channels (email\|sms\|voice\|video\|chat\|social\|usps\|api) |  |
| `{{CTP_campaign_preferences}}` | Notify, Report |  |
| `{{CTP_decision_factor_reciprocity}}` | yes\|no\|maybe (tri-state). DRAFT CHANGE from true\|false; if released, treat as MAJOR. |  |
| `{{CTP_decision_factor_friction}}` | yes\|no\|maybe (tri-state). DRAFT CHANGE from true\|false; if released, treat as MAJOR. |  |
| `{{CTP_decision_factor_dpa}}` | yes\|no\|maybe (tri-state). DRAFT CHANGE from true\|false; if released, treat as MAJOR. |  |
| `{{CTP_contact_name}}` | Contact's name (person) |  |
| `{{CTP_jurisdiction}}` | Jurisdiction, free text (country, or country and state/region) |  |

## IP: Intermediary Party (Via)

| Placeholder | Usage | Your value |
|---|---|---|
| `{{IP_sender_email}}` | Mailbox sent from (current Identifier: kind=email, use=sent-from) |  |
| `{{IP_sender_email_display_name}}` | Display name sent from |  |
| `{{IP_caller_phone}}` | Phone number called from (current Identifier: kind=phone, use=called-from) |  |
| `{{IP_caller_phone_display_name}}` | Phone display name called from |  |
| `{{IP_contact_email}}` | Mailbox to contact (current Identifier: kind=email, use=contact) |  |
| `{{IP_contact_email_display_name}}` | Display name to contact |  |
| `{{IP_contact_phone}}` | Phone number to contact (current Identifier: kind=phone, use=contact) |  |
| `{{IP_contact_phone_display_name}}` | Phone display name to contact |  |
| `{{IP_location}}` | Street address, city, state, postal code, country |  |
| `{{IP_domain}}` | TLD affiliated with, or registered to |  |
| `{{IP_org_name}}` | Organization name; falls back to {ROLE}_OBO if no organization |  |
| `{{IP_OBO}}` | Person or organization represented |  |
| `{{IP_type}}` | Entity type: Person\|Organization (same meaning for every role) |  |
| `{{IP_trusted_sender_tag}}` | Trust tag of the Identifier this Party used in the current Message. Tags belong to channel Identifiers, never to a Party. |  |
| `{{IP_channel_preferences}}` | Allowed/preferred channels (email\|sms\|voice\|video\|chat\|social\|usps\|api) |  |
| `{{IP_campaign_preferences}}` | Notify, Report |  |

## SP: Stakeholder Party (referenced entities)

| Placeholder | Usage | Your value |
|---|---|---|
| `{{SP_sender_email}}` | Mailbox sent from (current Identifier: kind=email, use=sent-from) |  |
| `{{SP_sender_email_display_name}}` | Display name sent from |  |
| `{{SP_caller_phone}}` | Phone number called from (current Identifier: kind=phone, use=called-from) |  |
| `{{SP_caller_phone_display_name}}` | Phone display name called from |  |
| `{{SP_contact_email}}` | Mailbox to contact (current Identifier: kind=email, use=contact) |  |
| `{{SP_contact_email_display_name}}` | Display name to contact |  |
| `{{SP_contact_phone}}` | Phone number to contact (current Identifier: kind=phone, use=contact) |  |
| `{{SP_contact_phone_display_name}}` | Phone display name to contact |  |
| `{{SP_location}}` | Street address, city, state, postal code, country |  |
| `{{SP_domain}}` | TLD affiliated with, or registered to |  |
| `{{SP_org_name}}` | Organization name; falls back to {ROLE}_OBO if no organization |  |
| `{{SP_OBO}}` | Person or organization represented |  |
| `{{SP_type}}` | Entity type: Person\|Organization (same meaning for every role) |  |
| `{{SP_trusted_sender_tag}}` | Trust tag of the Identifier this Party used in the current Message. Tags belong to channel Identifiers, never to a Party. |  |
| `{{SP_channel_preferences}}` | Allowed/preferred channels (email\|sms\|voice\|video\|chat\|social\|usps\|api) |  |
| `{{SP_campaign_preferences}}` | Notify, Report |  |

## M: Message Metadata

| Placeholder | Usage | Your value |
|---|---|---|
| `{{M_message_uuid}}` | Our message-id (UUIDv7; the submission's ID for a form). The RFC Message-ID header is written by the sending system and is a different value, recorded as an alias. |  |
| `{{M_message_type}}` | Lookup key for the versioned template or form, e.g. form:universal-unsubscribe@1.0.0 |  |
| `{{M_sent_date}}` | Date sent (or submitted) |  |
| `{{M_event_date}}` | Date referenced |  |
| `{{M_message_content}}` | HTML content snippet |  |
| `{{M_correlation_id}}` | Workflow ID linking related messages across domains |  |
| `{{M_unsubscribe_url}}` | One-click URL bound to (recipient Party, this Message). Never print or log the raw token elsewhere. |  |

## R: Resources

| Placeholder | Usage | Your value |
|---|---|---|
| `{{R_resource_uuid}}` | Identifier |  |
| `{{R_resource_type}}` | Data\|Tool\|Service\|Product |  |
| `{{R_resource_label}}` | Governance tag |  |
| `{{R_resource_url}}` | Location |  |
| `{{R_resource_owner}}` | Person\|Organization |  |
| `{{R_resource_consumer}}` | Person\|Organization |  |
