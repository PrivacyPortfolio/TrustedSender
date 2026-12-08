# TrustedSenderPreferencesAPI

`trustedsender-preferences-api.yaml` is the OpenAPI 3.1 contract for unsubscribe, limit, block and resubscribe requests, at `/trusted-sender/action` (full schema) and `/unsubscribe` (legacy alias, kept as-is for now).

The API is a product Yo-AI uses and should have no hard dependency on Yo-AI. There is no implementation in this repo.

To settle before it is published: the host (see the root README), where the YAML is hosted (a versioned path under your schema registry is one option), and the server/contact fields that still name yo-ai.ai. When the API is replaced, the legacy alias, the `LegacyPauboxUnsubscribe` schema and the dictionary's `x-legacy-endpoint` description can go. The events it emits are described by `../TrustedSenderService/contract/trusted-sender-event.schema.json`.
