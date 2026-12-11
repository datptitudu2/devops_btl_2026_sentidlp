import json
import signal
import sys
import threading
import time

import pika
from prometheus_client import start_http_server

from app.config import settings
from app.db import DLPIncident, DLPPolicyRule, SessionLocal, init_db
from app.distributed.rabbitmq_bus import declare_topology
from app.distributed.redis_bus import DistributedRedisBus
from app.distributed.storage import QuarantineStorage
from app.logging_setup import setup_logging
from app.metrics import (
    DLP_INSPECTION_LATENCY,
    DLP_REQUESTS_TOTAL,
    DLP_WORKER_JOBS_TOTAL,
)
from app.security.ml_engine import get_ml_engine
from app.security.output_guard import sanitize_output
from app.security.tier1_engine import redact_sensitive_text, run_tier1_inspection
from app.security.tier2_rag import run_tier2_rag_classification

logger = setup_logging(settings.NODE_ID)
redis_bus = DistributedRedisBus()
quarantine_storage = QuarantineStorage()
_running = True


def _handle_signal(_signum, _frame):
    global _running
    logger.info("Worker received shutdown signal", extra={"event_type": "worker_shutdown"})
    _running = False


def _heartbeat_thread():
    while _running:
        try:
            ver = redis_bus.get_policy_version()
            redis_bus.register_heartbeat(settings.NODE_ID, "ai_worker_amqp", ver)
        except Exception:
            pass
        time.sleep(10)


def _load_active_rules(db):
    rows = db.query(DLPPolicyRule).filter(DLPPolicyRule.enabled == True).all()
    return [
        {
            "code": r.code,
            "name": r.name,
            "pattern": r.pattern,
            "severity": r.severity,
            "action": r.action,
            "enabled": r.enabled,
        }
        for r in rows
    ]


def handle_amqp_message(ch, method, _properties, body: bytes) -> None:
    payload = json.loads(body.decode("utf-8"))
    event_id = payload["event_id"]
    trace_id = payload["trace_id"]

    # Idempotency guard via Redis SET NX EX
    if redis_bus.ping() and not redis_bus.mark_idempotent_done(event_id):
        logger.info("Duplicate AMQP event skipped (idempotent)", extra={"trace_id": trace_id, "job_id": event_id})
        ch.basic_ack(delivery_tag=method.delivery_tag)
        return

    t0 = time.perf_counter()
    db = SessionLocal()
    try:
        rules = _load_active_rules(db)
        tier1 = run_tier1_inspection(payload["content"], custom_policies=rules)
        ml_res = get_ml_engine().predict(tier1.canonical.normalized, len(tier1.canonical.obfuscation_flags))
        tier2 = run_tier2_rag_classification(db, tier1)

        final_action = tier2.action if tier2.ai_available else tier1.action
        final_risk = tier2.risk_level if tier2.ai_available else tier1.risk_level
        ai_reason = sanitize_output(tier2.reason) if tier2.ai_available else f"Worker 3-Tier ML ({ml_res.predicted_class}, score {ml_res.ml_risk_score}/100)"

        if not tier1.hard_block and final_action == "ALLOW" and ml_res.ml_risk_score >= 62:
            final_action = "QUARANTINE"
            final_risk = "HIGH"

        quarantine_obj = None
        if final_action in ("BLOCK", "QUARANTINE"):
            quarantine_obj = quarantine_storage.store_quarantine_evidence(
                event_id=event_id,
                metadata={
                    "trace_id": trace_id,
                    "worker_id": settings.NODE_ID,
                    "broker": "rabbitmq_amqp",
                    "username": payload["username"],
                    "channel": payload["channel"],
                    "action": final_action,
                    "risk_level": final_risk,
                    "ml_score": ml_res.ml_risk_score,
                    "ai_reason": ai_reason,
                },
                content=redact_sensitive_text(payload["content"]).encode("utf-8"),
            )

        incident = db.query(DLPIncident).filter(DLPIncident.event_id == event_id).first()
        if incident:
            incident.worker_id = settings.NODE_ID
            incident.status = "COMPLETED"
            incident.action = final_action
            incident.risk_level = final_risk
            incident.ml_score = ml_res.ml_risk_score
            incident.ml_class = ml_res.predicted_class
            incident.ml_anomaly = ml_res.is_anomaly
            incident.ai_reason = ai_reason
            incident.quarantine_object = quarantine_obj
            incident.latency_ms = int((time.perf_counter() - t0) * 1000)
            db.commit()

        DLP_INSPECTION_LATENCY.labels(node_id=settings.NODE_ID, tier="worker_amqp_ai").observe(
            time.perf_counter() - t0
        )
        DLP_WORKER_JOBS_TOTAL.labels(node_id=settings.NODE_ID, status="completed").inc()
        DLP_REQUESTS_TOTAL.labels(
            node_id=settings.NODE_ID, channel=payload["channel"], action=final_action, risk_level=final_risk
        ).inc()

        ch.basic_ack(delivery_tag=method.delivery_tag)
        logger.info(
            f"AMQP Worker completed 3-Tier job: {final_action} ({final_risk})",
            extra={
                "event_type": "worker_amqp_done",
                "trace_id": trace_id,
                "job_id": event_id,
                "action": final_action,
                "risk_level": final_risk,
                "latency_ms": int((time.perf_counter() - t0) * 1000),
            },
        )
    except Exception as exc:
        logger.error(
            f"AMQP Worker failed {event_id} -> routing to Dead-Letter Queue: {exc}",
            extra={"event_type": "worker_amqp_dlq", "trace_id": trace_id, "job_id": event_id},
        )
        if redis_bus.ping():
            redis_bus.client.delete(f"dlp:idem:{event_id}")
        incident = db.query(DLPIncident).filter(DLPIncident.event_id == event_id).first()
        if incident:
            incident.status = "FAILED_DLQ"
            incident.worker_id = settings.NODE_ID
            incident.ai_reason = f"Routed to RabbitMQ DLQ: {str(exc)[:200]}"
            db.commit()
        DLP_WORKER_JOBS_TOTAL.labels(node_id=settings.NODE_ID, status="dlq").inc()
        # Reject without requeue -> RabbitMQ automatically routes to dlp.dlx -> dlp.ai.dlq
        ch.basic_nack(delivery_tag=method.delivery_tag, requeue=False)
    finally:
        db.close()


def main():
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    init_db()
    get_ml_engine()
    start_http_server(8001)
    threading.Thread(target=_heartbeat_thread, daemon=True).start()
    logger.info("Distributed AMQP AI Worker started", extra={"event_type": "worker_startup"})

    while _running:
        try:
            params = pika.URLParameters(settings.RABBITMQ_URL)
            params.heartbeat = 30
            conn = pika.BlockingConnection(params)
            ch = conn.channel()
            declare_topology(ch)
            ch.basic_qos(prefetch_count=1)  # Fair Dispatch across distributed workers
            ch.basic_consume(queue=settings.RABBITMQ_QUEUE, on_message_callback=handle_amqp_message, auto_ack=False)
            while _running:
                conn.process_data_events(time_limit=1.0)
            conn.close()
        except Exception as exc:
            logger.warning(f"Waiting for RabbitMQ AMQP ({exc})...", extra={"event_type": "worker_wait_mq"})
            time.sleep(3)

    sys.exit(0)


if __name__ == "__main__":
    main()
