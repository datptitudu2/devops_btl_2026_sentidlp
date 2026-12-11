import json
from typing import Any, Dict

import pika

from app.config import settings


def declare_topology(channel: pika.adapters.blocking_connection.BlockingChannel) -> None:
    """Declares durable AMQP Exchange, Primary Queue, and Dead-Letter Exchange/Queue (DLX/DLQ)."""
    channel.exchange_declare(exchange=settings.RABBITMQ_DLX, exchange_type="direct", durable=True)
    channel.queue_declare(queue=settings.RABBITMQ_DLQ, durable=True)
    channel.queue_bind(queue=settings.RABBITMQ_DLQ, exchange=settings.RABBITMQ_DLX, routing_key="dlq")

    channel.exchange_declare(exchange=settings.RABBITMQ_EXCHANGE, exchange_type="direct", durable=True)
    channel.queue_declare(
        queue=settings.RABBITMQ_QUEUE,
        durable=True,
        arguments={
            "x-dead-letter-exchange": settings.RABBITMQ_DLX,
            "x-dead-letter-routing-key": "dlq",
        },
    )
    channel.queue_bind(
        queue=settings.RABBITMQ_QUEUE,
        exchange=settings.RABBITMQ_EXCHANGE,
        routing_key=settings.RABBITMQ_ROUTING_KEY,
    )


class RabbitMQBroker:
    """
    AMQP 0-9-1 Persistent Message Broker (van Steen & Tanenbaum Ch. 4.3.4):
    - Durable Exchange + Persistent Messages (delivery_mode=2)
    - Fair Dispatch (prefetch_count=1) + Manual Ack/Nack
    - Native Dead-Letter Exchange (DLX) -> DLQ for failed jobs
    """

    def _connect(self) -> pika.BlockingConnection:
        params = pika.URLParameters(settings.RABBITMQ_URL)
        params.socket_timeout = 5
        params.heartbeat = 30
        return pika.BlockingConnection(params)

    def ping(self) -> bool:
        try:
            conn = self._connect()
            conn.close()
            return True
        except Exception:
            return False

    def publish_job(self, job_payload: Dict[str, Any]) -> bool:
        conn = self._connect()
        try:
            ch = conn.channel()
            declare_topology(ch)
            body = json.dumps(job_payload, ensure_ascii=False).encode("utf-8")
            props = pika.BasicProperties(
                delivery_mode=2,  # Persistent message surviving broker restarts
                content_type="application/json",
                message_id=str(job_payload.get("event_id", "")),
                correlation_id=str(job_payload.get("trace_id", "")),
            )
            ch.basic_publish(
                exchange=settings.RABBITMQ_EXCHANGE,
                routing_key=settings.RABBITMQ_ROUTING_KEY,
                body=body,
                properties=props,
            )
            return True
        finally:
            conn.close()

    def get_queue_stats(self) -> Dict[str, int]:
        try:
            conn = self._connect()
            try:
                ch = conn.channel()
                q_main = ch.queue_declare(queue=settings.RABBITMQ_QUEUE, passive=True)
                q_dlq = ch.queue_declare(queue=settings.RABBITMQ_DLQ, passive=True)
                return {
                    "broker": "rabbitmq_amqp",
                    "stream_length": int(q_main.method.message_count),
                    "pending": int(q_main.method.message_count),
                    "consumers": int(q_main.method.consumer_count),
                    "dlq_length": int(q_dlq.method.message_count),
                }
            finally:
                conn.close()
        except Exception:
            return {"broker": "rabbitmq_amqp", "stream_length": 0, "pending": 0, "consumers": 0, "dlq_length": 0}
