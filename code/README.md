# code

| Folder | What it is | How to check it |
|---|---|---|
| `data-dictionary/` | The source of truth and its linter | `python dictlint.py` |
| `TrustedSenderService/` | Event processor, DynamoDB store, stream forwarder, Kafka publisher | `python -m unittest test_trusted_sender_service test_dynamodb_store test_forwarder` |
| `TrustedSenderPreferencesAPI/` | The OpenAPI contract for unsubscribe, limit and block requests | |
| `EmailAnalysis/` | TLS audit of mail servers, S3/SQS mail intake consumer, trusted_sender_decision-factors | |
| `TransFormeR/` | Renders forms, templates, web pages from their schemas | `python test_render.py` |

Run everything from the repo root with `python check.py`. Each folder with dependencies has a `requirements.txt`.
