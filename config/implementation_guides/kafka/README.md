# Kafka

`code/TrustedSenderService/kafka_publisher.py` sends each public projection and waits for the acknowledgement.

- **Producer settings:** `enable.idempotence=true`, `acks=all`, and `delivery.timeout.ms` below the Lambda timeout.
- **Key:** the registrant's `trusted-sender-id` (`program`), else the workflow, else the event ID, so one registrant's events stay together and in order.
- **Consumers dedupe on `event_id`.** Delivery is at least once.
- **MSK in a VPC:** the forwarder then needs VPC access. Keep it the only function that does.
- **Authentication:** not built. Add MSK or broker credentials to the producer config where `build_from_env` creates it.
