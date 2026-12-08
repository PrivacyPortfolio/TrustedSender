"""kafka_publisher: the Publisher port on Kafka, via a confluent-kafka style Producer.

publish() sends one public projection and waits until Kafka acknowledges it, so a returned call means delivered and
a raised one means the forwarder should retry. Producer settings that matter (set them where the producer is built):
  enable.idempotence=true   so a retry inside the producer cannot duplicate a message
  acks=all                  so an acknowledged message is not lost on a broker failure
  delivery.timeout.ms       keep below the Lambda timeout, or a hung send outlives the invocation
Consumers still dedupe on event_id, because a retry of the whole Lambda record can resend.

Key: the registrant's trusted-sender-id (`program`) so one registrant's events stay together and in order on a
partition; else the workflow; else the event id. The value is the projection as compact, key-sorted JSON.
"""
from __future__ import annotations

import json


class KafkaDeliveryError(RuntimeError):
    """Kafka did not acknowledge the message."""


class KafkaPublisher:
    def __init__(self, producer, topic: str, flush_timeout_s: float = 10.0):
        self._p = producer
        self._topic = topic
        self._timeout = flush_timeout_s

    @staticmethod
    def key_for(projection: dict) -> bytes:
        return (projection.get("program") or projection.get("workflow") or projection["event_id"]).encode()

    def publish(self, projection: dict) -> None:
        errors: list = []

        def on_delivery(err, _msg):
            if err is not None:
                errors.append(err)

        self._p.produce(self._topic, key=self.key_for(projection),
                        value=json.dumps(projection, separators=(",", ":"), sort_keys=True).encode(),
                        on_delivery=on_delivery)
        still_queued = self._p.flush(self._timeout)
        if errors:
            raise KafkaDeliveryError(str(errors[0]))
        if still_queued:
            raise TimeoutError(f"{still_queued} message(s) not acknowledged within {self._timeout}s")
