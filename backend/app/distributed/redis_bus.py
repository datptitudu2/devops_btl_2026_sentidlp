import json
import time
from typing import Any, Dict, List, Optional, Tuple

import redis

from app.config import settings


class DistributedRedisBus:
    """
    Unified distributed coordination layer over Redis:
    - Distributed Rate Limiting & Auto-Ban across all DLP Gateway nodes
    - Redis Streams + Consumer Groups for async Tier-2 AI Worker scaling (with Retry & DLQ)
    - Idempotency deduplication via event_id
    - Redis Pub/Sub for real-time Policy Cache Synchronization (Eventual Consistency)
    - Active Node Heartbeat registry for cluster health dashboard
    """

    def __init__(self) -> None:
        self.client = redis.Redis.from_url(settings.REDIS_URL, decode_responses=True, socket_timeout=5)

    def ping(self) -> bool:
        try:
            return bool(self.client.ping())
        except Exception:
            return False

    # Node Heartbeat (Cluster Membership)
    def register_heartbeat(self, node_id: str, role: str, policy_version: int) -> None:
        key = f"dlp:node:{node_id}"
        payload = json.dumps(
            {
                "node_id": node_id,
                "role": role,
                "policy_version": policy_version,
                "last_seen": int(time.time()),
            }
        )
        self.client.setex(key, 30, payload)

    def list_active_nodes(self) -> List[Dict[str, Any]]:
        nodes = []
        for key in self.client.scan_iter(match="dlp:node:*"):
            raw = self.client.get(key)
            if raw:
                try:
                    nodes.append(json.loads(raw))
                except Exception:
                    continue
        return sorted(nodes, key=lambda x: x.get("node_id", ""))

    # Distributed Rate Limit & Auto-Ban
    def check_rate_limit(self, subject: str) -> Tuple[bool, int]:
        key = f"dlp:ratelimit:{subject}"
        pipe = self.client.pipeline()
        pipe.incr(key)
        pipe.expire(key, settings.RATE_LIMIT_WINDOW_SECONDS)
        count, _ = pipe.execute()
        return count <= settings.RATE_LIMIT_REQUESTS, int(count)

    def is_banned(self, subject: str) -> Tuple[bool, int]:
        key = f"dlp:ban:{subject}"
        ttl = self.client.ttl(key)
        return (ttl > 0), max(ttl, 0)

    def record_security_violation(self, subject: str) -> Tuple[bool, int]:
        """Increments violation counter; triggers distributed auto-ban if threshold exceeded."""
        v_key = f"dlp:violations:{subject}"
        pipe = self.client.pipeline()
        pipe.incr(v_key)
        pipe.expire(v_key, settings.AUTOBAN_WINDOW_SECONDS)
        count, _ = pipe.execute()
        if int(count) >= settings.AUTOBAN_VIOLATION_THRESHOLD:
            self.client.setex(f"dlp:ban:{subject}", settings.AUTOBAN_DURATION_SECONDS, "guardrail_bypass")
            return True, int(count)
        return False, int(count)

    def unban(self, subject: str) -> None:
        self.client.delete(f"dlp:ban:{subject}", f"dlp:violations:{subject}")

    def list_banned_subjects(self) -> List[Dict[str, Any]]:
        banned = []
        for key in self.client.scan_iter(match="dlp:ban:*"):
            subject = key.replace("dlp:ban:", "", 1)
            ttl = self.client.ttl(key)
            reason = self.client.get(key) or "guardrail_bypass"
            if ttl > 0:
                banned.append({"subject": subject, "ttl_seconds": int(ttl), "reason": reason})
        return sorted(banned, key=lambda x: x["ttl_seconds"], reverse=True)

    # Distributed Policy Sync (Pub/Sub)
    def publish_policy_update(self, version: int, updated_by: str) -> None:
        self.client.set("dlp:policy:version", str(version))
        msg = json.dumps({"version": version, "updated_by": updated_by, "ts": int(time.time())})
        self.client.publish(settings.POLICY_PUBSUB_CHANNEL, msg)

    def get_policy_version(self) -> int:
        val = self.client.get("dlp:policy:version")
        return int(val) if val and val.isdigit() else 1

    # Async Message Queue (Redis Streams + Consumer Group + DLQ)
    def ensure_consumer_group(self) -> None:
        try:
            self.client.xgroup_create(
                name=settings.DLP_STREAM_KEY,
                groupname=settings.DLP_CONSUMER_GROUP,
                id="0",
                mkstream=True,
            )
        except redis.exceptions.ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def enqueue_ai_job(self, job_payload: Dict[str, Any]) -> str:
        """Publishes a Tier-2 AI inspection job to Redis Streams."""
        self.ensure_consumer_group()
        fields = {
            "event_id": str(job_payload["event_id"]),
            "trace_id": str(job_payload["trace_id"]),
            "payload": json.dumps(job_payload, ensure_ascii=False),
            "retries": str(job_payload.get("retries", 0)),
        }
        return self.client.xadd(settings.DLP_STREAM_KEY, fields)

    def push_to_dlq(self, job_payload: Dict[str, Any], error_msg: str) -> str:
        fields = {
            "event_id": str(job_payload.get("event_id", "")),
            "trace_id": str(job_payload.get("trace_id", "")),
            "payload": json.dumps(job_payload, ensure_ascii=False),
            "error": error_msg[:500],
            "ts": str(int(time.time())),
        }
        return self.client.xadd(settings.DLP_DLQ_STREAM_KEY, fields)

    def mark_idempotent_done(self, event_id: str) -> bool:
        """Returns True if first time seeing event_id, False if duplicate."""
        return bool(self.client.set(f"dlp:idem:{event_id}", "1", nx=True, ex=86400))

    def get_queue_stats(self) -> Dict[str, int]:
        stream_len = self.client.xlen(settings.DLP_STREAM_KEY) if self.client.exists(settings.DLP_STREAM_KEY) else 0
        dlq_len = self.client.xlen(settings.DLP_DLQ_STREAM_KEY) if self.client.exists(settings.DLP_DLQ_STREAM_KEY) else 0
        pending = 0
        try:
            info = self.client.xpending(settings.DLP_STREAM_KEY, settings.DLP_CONSUMER_GROUP)
            pending = int(info.get("pending", 0)) if isinstance(info, dict) else 0
        except Exception:
            pending = 0
        return {"stream_length": int(stream_len), "pending": pending, "dlq_length": int(dlq_len)}
