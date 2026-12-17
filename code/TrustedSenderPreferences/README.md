# TrustedSenderPreferencesAPI

`trustedsender-preferences-api.yaml` is the OpenAPI 3.1 contract: unsubscribe, limit, block and resubscribe requests at `/trusted-sender/action`, the token endpoint `/oauth/token`, and the mail-handling policy routes `/trusted-sender/policy/{kind}`.

The API is a product Yo-AI uses and should have no hard dependency on Yo-AI.

## What runs

One Lambda behind API Gateway (HTTP API, payload 2.0) serves every operation except `/oauth/token`, which has its own (`TrustedSenderService/oauth_tokens.py`).

| File | What it is |
|---|---|
| `api_router.py` | The router. Per request: the caller comes only from the authorizer (401 otherwise), then route (404/405), scope (403), body (JSON object, 64 KiB, `application/json`), handler. Errors use the contract's `ErrorResponse` and never carry a stack trace; the router never logs a body. An operation is one row: id, method, path, scope, handler. |
| `policy_routes.py` | `GET`/`PUT /trusted-sender/policy/{kind}` (`connection`, `handling`, `addresses`). A PUT logs a `MailPolicyChanged` decision and answers 202; a separate applier changes the gateway. Owner only. `If-Match` / `If-None-Match: *` refuse lost updates (428 and 412); `Idempotency-Key` is required. |
| `app.py` | Wiring: `build_deps` from clients (what the tests use), `from_env` for Lambda, and the `OPERATIONS` list. |
| `tests/` | In-memory API with the real processor and dictionary, DynamoDB/S3 stores on moto, and `test_router_contract.py`, which fails if the router and this contract disagree on path, method, operationId or scope. |

The stores the API needs are in `../TrustedSenderService`: `policy_stores.py` (policy heads, applied state, S3 specs) and `representation_store.py` (who holds which role, strongly consistent). One DynamoDB state table, made by `oauth_clients.create_table`, holds heads, representations and clients.

## Lambda environment

`EVENTS_TABLE`, `STATE_TABLE`, `POLICY_BUCKET`, optional `POLICY_KMS_KEY_ARN`, `DICTIONARY_PATH` (the packaged `dictionary.source.json`) and `API_BASE_PATH` (the stage prefix, if the API uses a named stage). No publisher is configured: the event table's stream and `forwarder.py` publish, so a request never waits on Kafka.

## Adding an operation

Write the handler, add one `Operation` row to the owning module's `OPERATIONS`, add it to the OpenAPI file with its `security` scope. If it logs an event, the processor decides who may. Without the OpenAPI entry the contract test fails.

## Not done

- `trusted_sender_action.py` is still the broken stub (BACKLOG item 18). `/trusted-sender/action`, `/trusted-sender/status/{sender_email}` and `/unsubscribe` are not in the router yet.
- Nothing has run against real AWS. Reading a policy needs `change-mail-policy` because the dictionary has no separate read decision for policy yet.
