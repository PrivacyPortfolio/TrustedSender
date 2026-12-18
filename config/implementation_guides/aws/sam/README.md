# SAM template for the Preferences API

`template.yaml` creates the HTTP API, three Lambdas (router, token endpoint, authorizer), the event, state and registry tables, the policy-spec bucket and the token-signing KMS key. With `EnableApplier=true` it also creates the mail-policy applier. `package_lambda.py` builds the code folder it deploys. Neither has been deployed: the template is checked with `cfn-lint` and expanded offline with the SAM translator, the package is import-checked, and the applier's wiring is tested on moto (`gate/tests/test_applier_app.py`). Nothing more.

## What it creates

| Resource | Notes |
|---|---|
| `EventsTable` | Same settings as `dynamodb_store.create_table` (key `pk`, sparse `unpublished-index`, new-image stream, TTL on `expires_at`), plus deletion protection and point-in-time recovery. Retained if the stack is deleted. |
| `StateTable` | Same as `oauth_clients.create_table`, plus the same two protections. Holds policy heads, roles, clients, what the applier last applied, and assertion ids. The authorizer and token Lambdas read it as `CLIENTS_TABLE`. |
| `RegistryTable` | Key `pk` and `sk`, as `registry.py` and BACKLOG 40 describe it, with the same two protections. No Lambda can reach it yet. |
| `PolicyBucket` | Private, versioned, TLS only, SSE-S3 or your KMS key (`PolicyKmsKeyArn`). |
| `TokenSigningKey` | `ECC_NIST_P256`, sign and verify. |
| `HttpApi` | Every route needs the authorizer except `POST /oauth/token`. One catch-all route goes to the router, which answers 404 and 405 itself, so the template does not repeat the OpenAPI paths. Throttling per route; the access log has no path, query or client address, because `/trusted-sender/status/{sender_email}` carries an address. |
| Three Lambdas | One role each, below. |
| Applier (`EnableApplier`) | `ApplierFunction`, a stream mapping from the events table, a dead-letter queue and an alarm on it. See below. |

Not here: the mail bucket (`gate/gate_mailmanager.py storage` makes it; Object Lock is BACKLOG 47), the forwarder and sweeper (see `README.md` in the parent folder), a secret for the registry's address hashes, and a custom domain (`hosting-and-dns.md`).

## The applier

`MailPolicyChanged` in the event log reaches the events table's stream. The stream mapping passes only inserted events of that type to `applier_app.handler`, which reads the spec from the policy bucket by its hash, changes Mail Manager through `mailmanager_policy_adapter.py`, logs `MailPolicyApplied` as the system, and records what it applied in the state table. The mapping runs one shard reader in order, without bisecting, and reports the failed record so Lambda retries from it. After 10 tries or an hour (starting values) a record goes to the dead-letter queue and the alarm changes state. Pass `AlarmTopicArn` to be notified.

To turn it on, set `EnableApplier=true` and fill in: `SystemEntityId`, the five values `gate_mailmanager.py up` saved in `.gate_state.json` (`gate_tp_id` as `GateTrafficPolicyId`, `gate_rs_id` as `GateRuleSetId`, `role_arn` as `GateRoleArn`, `kms_arn` as `GateKmsArn`, `bucket` as `MailBucket`), and `NotificationTopicArn`. A `Rules` block refuses the stack if any is empty; the applier also names any missing variable when it starts.

Before it can do anything useful:
- **The SNS topic must exist.** A `handling` policy rewrites the rule set so rule 1 copies every message to S3 and publishes its headers to the topic. The gate does not create that topic yet (BACKLOG 45).
- **`SystemEntityId`** should be the id `sns_intake.py` uses, so every system event has one actor.
- **A record the stream gave up on needs `gate/replay_policy.py`.** The dead-letter queue says that one was lost, not which. The script lists the `MailPolicyChanged` events that have no `MailPolicyApplied` (a dry run unless you pass `--apply`) and applies them oldest first, as the stream would have. Its docstring says how to run it; it scans the events table, so it needs credentials no Lambda role has.

## Permissions

| Lambda | Allowed |
|---|---|
| Router | Events table: `PutItem`, `GetItem`. State table: `PutItem`, `GetItem`. Policy bucket: `PutObject`, `GetObject` under `policies/`, and `ListBucket` for that prefix. KMS data-key use only if `PolicyKmsKeyArn` is set. |
| Token | State table: `GetItem`, `PutItem`. Signing key: `Sign`, `GetPublicKey`. |
| Authorizer | State table: `GetItem`. |
| Applier | Read this table's stream only (plus `ListStreams`, which cannot be limited). Events and state tables: `PutItem`, `GetItem`. Policy bucket: `GetObject`, and `ListBucket` for the prefix. `SendMessage` to its dead-letter queue. Mail Manager: get and update on the one traffic policy and rule set, the address-list calls on address lists, `ListAddressLists`. `iam:PassRole` for the gate role, to Mail Manager only. `kms:Decrypt` on `PolicyKmsKeyArn` if set. |

No role has `UpdateItem`, `DeleteItem`, `Query` or `Scan`. The router reads one event back after writing it (`process_event`), so it needs `GetItem` on the event table as well as `PutItem`. `TransactWriteItems` has no IAM action of its own; the two puts inside it are authorized as `PutItem`. `ListBucket` is there because S3 answers 403 instead of `NoSuchKey` for a missing key without it, and `S3SpecStore.get` treats only `NoSuchKey` as "not found".

The applier's Mail Manager action names, the resource ARN shapes (`mailmanager-traffic-policy/<id>`, `mailmanager-rule-set/<id>`, `mailmanager-address-list/*`) and the need for `iam:PassRole` are from memory of the SES documentation. Nothing here checks them. A wrong one appears as `AccessDenied` in the applier's log on its first run.

## Parameters

`TokenIssuer`, `TokenAudience` and `TokenUrl` have no defaults: choose them with the API's public name in mind. `TokenUrl` is a parameter because the token function cannot read its own API's address without a circular reference. `TokenPublicJwks` starts as `[]`, which makes the authorizer refuse every request. `AuthorizerCacheSeconds` (0 to 60, default 0) is how long a client you disabled or a role you changed can keep working. The throttling numbers are starting values, not measurements. `Architecture` must match the `--arch` given to `package_lambda.py`. `BounceSender` is an address and stack parameters are readable by anyone who can read the stack: use a role address.

## Deploy

Steps 2 and 3 call AWS. Run them only with the maintainer's approval.

1. `python package_lambda.py` (add `--arch arm64` for Graviton). It needs `pip` to reach PyPI and installs PyJWT and cryptography as Linux wheels for Python 3.13.
2. `sam deploy --guided` from this folder. A `samconfig.toml` is the easiest place to keep `TokenPublicJwks`, which is a JSON string.
3. Read the public key and put it in `TokenPublicJwks`: `oauth_tokens.KmsSigner(boto3.client("kms"), <TokenSigningKeyId output>).public_jwk()`, wrapped in a list. Deploy again. Until then every request gets 403.
4. Point a custom domain at the API and make `TokenIssuer`, `TokenAudience` and `TokenUrl` match it.

The first request after a deploy is the first test of `KmsSigner`, the `$default` route and the authorizer against real API Gateway; the first policy change is the first test of the applier against Mail Manager. None of them has run there.
