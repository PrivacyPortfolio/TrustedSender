# SAM template for the Preferences API

`template.yaml` creates the HTTP API, three Lambdas (router, token endpoint, authorizer), the event and state tables, the policy-spec bucket and the token-signing KMS key. `package_lambda.py` builds the code folder it deploys. Neither has been deployed: the template is checked with `cfn-lint` and expanded offline with the SAM translator, and the package is import-checked, nothing more.

## What it creates

| Resource | Notes |
|---|---|
| `EventsTable` | Same settings as `dynamodb_store.create_table` (key `pk`, sparse `unpublished-index`, new-image stream, TTL on `expires_at`), plus deletion protection and point-in-time recovery. Retained if the stack is deleted. |
| `StateTable` | Same as `oauth_clients.create_table`, plus the same two protections. Holds policy heads, roles, clients, applied state and assertion ids. The authorizer and token Lambdas read it as `CLIENTS_TABLE`. |
| `PolicyBucket` | Private, versioned, TLS only, SSE-S3 or your KMS key (`PolicyKmsKeyArn`). |
| `TokenSigningKey` | `ECC_NIST_P256`, sign and verify. |
| `HttpApi` | Every route needs the authorizer except `POST /oauth/token`. One catch-all route goes to the router, which answers 404 and 405 itself, so the template does not repeat the OpenAPI paths. Throttling per route; the access log has no path, query or client address, because `/trusted-sender/status/{sender_email}` carries an address. |
| Three Lambdas | One role each, below. |

Not here: the mail bucket (`gate/gate_mailmanager.py storage` makes it; Object Lock is BACKLOG 47), the registry table (40), the forwarder and sweeper (see `README.md` in the parent folder), the applier, and a custom domain (`hosting-and-dns.md`).

## Permissions

| Lambda | Allowed |
|---|---|
| Router | Events table: `PutItem`, `GetItem`. State table: `PutItem`, `GetItem`. Policy bucket: `PutObject`, `GetObject` under `policies/`, and `ListBucket` for that prefix. KMS data-key use only if `PolicyKmsKeyArn` is set. |
| Token | State table: `GetItem`, `PutItem`. Signing key: `Sign`, `GetPublicKey`. |
| Authorizer | State table: `GetItem`. |

No role has `UpdateItem`, `DeleteItem`, `Query` or `Scan`. The router reads one event back after writing it (`process_event`), so it needs `GetItem` on the event table as well as `PutItem`. `TransactWriteItems` has no IAM action of its own; the two puts inside it are authorized as `PutItem`. `ListBucket` is there because S3 answers 403 instead of `NoSuchKey` for a missing key without it, and `S3SpecStore.get` treats only `NoSuchKey` as "not found".

## Parameters

`TokenIssuer`, `TokenAudience` and `TokenUrl` have no defaults: choose them with the API's public name in mind. `TokenUrl` is a parameter because the token function cannot read its own API's address without a circular reference. `TokenPublicJwks` starts as `[]`, which makes the authorizer refuse every request. `AuthorizerCacheSeconds` (0 to 60, default 0) is how long a client you disabled or a role you changed can keep working. The throttling numbers are starting values, not measurements. `Architecture` must match the `--arch` given to `package_lambda.py`.

## Deploy

Steps 2 and 3 call AWS. Run them only with the maintainer's approval.

1. `python package_lambda.py` (add `--arch arm64` for Graviton). It needs `pip` to reach PyPI and installs PyJWT and cryptography as Linux wheels for Python 3.13.
2. `sam deploy --guided` from this folder. A `samconfig.toml` is the easiest place to keep `TokenPublicJwks`, which is a JSON string.
3. Read the public key and put it in `TokenPublicJwks`: `oauth_tokens.KmsSigner(boto3.client("kms"), <TokenSigningKeyId output>).public_jwk()`, wrapped in a list. Deploy again. Until then every request gets 403.
4. Point a custom domain at the API and make `TokenIssuer`, `TokenAudience` and `TokenUrl` match it.

The first request after a deploy is the first test of `KmsSigner`, the `$default` route and the authorizer against real API Gateway; none of them has run there.
