import io
import json
import threading
import time
import uuid
from contextlib import asynccontextmanager
from typing import Dict, List, Optional

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, Response, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field
from pypdf import PdfReader
from sqlalchemy.orm import Session

from app.auth import create_access_token, get_current_user, hash_password, require_roles, verify_password
from app.config import settings
from app.db import DLPIncident, DLPPolicyRule, PolicyDocument, SessionLocal, User, get_db, init_db, seed_initial_data
from app.distributed.rabbitmq_bus import RabbitMQBroker
from app.distributed.redis_bus import DistributedRedisBus
from app.distributed.storage import QuarantineStorage
from app.logging_setup import setup_logging
from app.metrics import (
    DLP_AUTOBAN_TOTAL,
    DLP_GUARDRAIL_BLOCKS_TOTAL,
    DLP_INSPECTION_LATENCY,
    DLP_POLICY_VERSION,
    DLP_QUEUE_DEPTH,
    DLP_DLQ_DEPTH,
    DLP_REQUESTS_TOTAL,
)
from app.security.ml_engine import get_ml_engine
from app.security.output_guard import sanitize_output
from app.security.tier1_engine import redact_sensitive_text, run_tier1_inspection
from app.security.tier2_rag import get_embedding, run_tier2_rag_classification

logger = setup_logging(settings.NODE_ID)
redis_bus = DistributedRedisBus()
mq_broker = RabbitMQBroker()
quarantine_storage = QuarantineStorage()

# In-memory synchronized policy cache (updated via Redis Pub/Sub)
_policy_lock = threading.Lock()
_cached_rules: List[Dict] = []
_local_policy_version: int = 1
_stop_event = threading.Event()


def reload_policy_cache() -> int:
    global _cached_rules, _local_policy_version
    db = SessionLocal()
    try:
        rows = db.query(DLPPolicyRule).filter(DLPPolicyRule.enabled == True).all()
        rules = [
            {
                "id": r.id,
                "code": r.code,
                "name": r.name,
                "pattern": r.pattern,
                "severity": r.severity,
                "action": r.action,
                "enabled": r.enabled,
            }
            for r in rows
        ]
        ver = redis_bus.get_policy_version() if redis_bus.ping() else _local_policy_version
        with _policy_lock:
            _cached_rules = rules
            _local_policy_version = ver
        DLP_POLICY_VERSION.labels(node_id=settings.NODE_ID).set(ver)
        return ver
    finally:
        db.close()


def _get_cached_rules() -> List[Dict]:
    with _policy_lock:
        return list(_cached_rules)


def _heartbeat_loop() -> None:
    while not _stop_event.is_set():
        try:
            redis_bus.register_heartbeat(settings.NODE_ID, "gateway", _local_policy_version)
            stats = redis_bus.get_queue_stats()
            DLP_QUEUE_DEPTH.set(stats["pending"])
            DLP_DLQ_DEPTH.set(stats["dlq_length"])
        except Exception:
            pass
        _stop_event.wait(10)


def _policy_pubsub_loop() -> None:
    while not _stop_event.is_set():
        try:
            pubsub = redis_bus.client.pubsub()
            pubsub.subscribe(settings.POLICY_PUBSUB_CHANNEL)
            for msg in pubsub.listen():
                if _stop_event.is_set():
                    break
                if msg.get("type") == "message":
                    ver = reload_policy_cache()
                    logger.info(
                        "Synced DLP policy cache via Redis Pub/Sub",
                        extra={"event_type": "policy_sync", "trace_id": f"sync-v{ver}"},
                    )
        except Exception:
            _stop_event.wait(3)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    db = SessionLocal()
    try:
        seed_initial_data(db, hash_password, embed_fn=get_embedding if settings.AI_ENABLED else None)
    finally:
        db.close()

    reload_policy_cache()
    get_ml_engine()
    if redis_bus.ping():
        redis_bus.ensure_consumer_group()

    t_hb = threading.Thread(target=_heartbeat_loop, daemon=True)
    t_ps = threading.Thread(target=_policy_pubsub_loop, daemon=True)
    t_hb.start()
    t_ps.start()
    logger.info("DLP Gateway node started", extra={"event_type": "startup"})
    yield
    _stop_event.set()


app = FastAPI(
    title="Distributed AI-Powered DLP Gateway",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-Node-ID", "X-Request-ID"],
)


@app.middleware("http")
async def distributed_tracing_middleware(request: Request, call_next):
    trace_id = request.headers.get("X-Request-ID") or f"tr-{uuid.uuid4().hex[:12]}"
    request.state.trace_id = trace_id
    response: Response = await call_next(request)
    response.headers["X-Request-ID"] = trace_id
    response.headers["X-Node-ID"] = settings.NODE_ID
    return response


# Pydantic Schemas
class LoginRequest(BaseModel):
    username: str
    password: str


class InspectRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=settings.MAX_INPUT_CHARS)
    channel: str = Field(default="ai_prompt", pattern="^(web_form|ai_prompt|api_egress|file_upload|endpoint_agent)$")
    async_ai: bool = False
    force_ai: bool = False


class RuleCreateRequest(BaseModel):
    code: str = Field(..., min_length=3, max_length=64)
    name: str = Field(..., min_length=3, max_length=200)
    pattern: str = Field(..., min_length=2)
    severity: str = Field(default="HIGH", pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")
    action: str = Field(default="BLOCK", pattern="^(MASK|QUARANTINE|BLOCK)$")


class PolicyDocCreateRequest(BaseModel):
    code: str = Field(..., min_length=3, max_length=64)
    title: str = Field(..., min_length=5, max_length=255)
    content: str = Field(..., min_length=10, max_length=8000)
    severity: str = Field(default="HIGH", pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("X-Forwarded-For")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


# Health & Metrics
@app.get("/health")
def health_check():
    redis_ok = redis_bus.ping()
    return {
        "status": "ok",
        "node_id": settings.NODE_ID,
        "redis": "connected" if redis_ok else "degraded",
        "policy_version": _local_policy_version,
        "rules_loaded": len(_get_cached_rules()),
    }


@app.get("/metrics")
def metrics_endpoint():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


# Authentication
@app.post("/api/auth/login")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    ip = _client_ip(request)
    if redis_bus.ping():
        allowed, _ = redis_bus.check_rate_limit(f"login:{ip}")
        if not allowed:
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Too many login attempts")

    user = db.query(User).filter(User.username == payload.username, User.is_active == True).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        logger.warning(
            "Failed login attempt",
            extra={"event_type": "auth_failure", "user": payload.username, "client_ip": ip, "trace_id": request.state.trace_id},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")

    token = create_access_token(user.username, user.role)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {"username": user.username, "role": user.role},
        "node_id": settings.NODE_ID,
    }


@app.get("/api/auth/me")
def me(user: User = Depends(get_current_user)):
    return {"username": user.username, "role": user.role, "node_id": settings.NODE_ID}


# Core Distributed DLP Inspection Endpoint
@app.post("/api/dlp/inspect")
def inspect_content(
    payload: InspectRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    trace_id = request.state.trace_id
    ip = _client_ip(request)
    subject = f"{user.username}:{ip}"

    # 1. Distributed Auto-Ban & Rate Limit Check (Redis)
    if redis_bus.ping():
        banned, ttl = redis_bus.is_banned(subject)
        if banned:
            DLP_GUARDRAIL_BLOCKS_TOTAL.labels(node_id=settings.NODE_ID, vector="AUTOBAN_ACTIVE").inc()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Subject temporarily banned for repeated guardrail violations. Retry after {ttl}s.",
            )
        allowed, _ = redis_bus.check_rate_limit(f"inspect:{subject}")
        if not allowed:
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Distributed rate limit exceeded")

    t0 = time.perf_counter()
    event_id = f"evt-{uuid.uuid4().hex[:14]}"

    # 2. Tier-1 Deterministic Engine (Anti-obfuscation + Secrets + PII + Prompt Injection)
    t1_start = time.perf_counter()
    tier1 = run_tier1_inspection(payload.content, custom_policies=_get_cached_rules())
    DLP_INSPECTION_LATENCY.labels(node_id=settings.NODE_ID, tier="tier1").observe(time.perf_counter() - t1_start)

    # 2.5 Tier-1.5 Real ML Engine (TF-IDF + LogisticRegression + IsolationForest Anomaly)
    t15_start = time.perf_counter()
    ml_res = get_ml_engine().predict(tier1.canonical.normalized, len(tier1.canonical.obfuscation_flags))
    DLP_INSPECTION_LATENCY.labels(node_id=settings.NODE_ID, tier="tier15_ml").observe(time.perf_counter() - t15_start)
    ml_payload = {
        "predicted_class": ml_res.predicted_class,
        "ml_risk_score": ml_res.ml_risk_score,
        "class_probabilities": ml_res.class_probabilities,
        "anomaly_score": ml_res.anomaly_score,
        "is_anomaly": ml_res.is_anomaly,
        "top_features": ml_res.top_features,
        "inference_ms": ml_res.inference_ms,
    }

    findings_dicts = [
        {
            "category": f.category,
            "rule_id": f.rule_id,
            "severity": f.severity,
            "description": f.description,
            "matched_snippet": f.matched_snippet,
            "ambiguous": f.ambiguous,
        }
        for f in tier1.findings
    ]

    for f in tier1.findings:
        if f.category in ("PROMPT_INJECTION", "SECRET", "OBFUSCATION"):
            DLP_GUARDRAIL_BLOCKS_TOTAL.labels(node_id=settings.NODE_ID, vector=f.rule_id).inc()

    # 3. Record security violations -> Distributed Auto-Ban on repeated prompt injection / obfuscated attacks
    autoban_triggered = False
    has_malicious_attempt = any(f.category == "PROMPT_INJECTION" for f in tier1.findings) or (
        tier1.hard_block and len(tier1.canonical.obfuscation_flags) > 0
    )
    if has_malicious_attempt and redis_bus.ping():
        autoban_triggered, v_count = redis_bus.record_security_violation(subject)
        if autoban_triggered:
            DLP_AUTOBAN_TOTAL.labels(node_id=settings.NODE_ID, reason="guardrail_bypass").inc()
            logger.warning(
                f"Distributed auto-ban triggered for {subject} after {v_count} violations",
                extra={"event_type": "autoban", "user": user.username, "client_ip": ip, "trace_id": trace_id},
            )

    # 4. Decide sync vs async Tier-2 AI RAG invocation (escalated if ML risk >= 55)
    should_run_ai = (tier1.needs_ai_review or payload.force_ai or ml_res.ml_risk_score >= 55) and not tier1.hard_block
    if payload.async_ai and should_run_ai and redis_bus.ping():
        incident = DLPIncident(
            event_id=event_id,
            trace_id=trace_id,
            node_id=settings.NODE_ID,
            username=user.username,
            client_ip=ip,
            channel=payload.channel,
            status="PENDING_AI",
            action="QUARANTINE",
            risk_level=tier1.risk_level,
            findings_json=json.dumps(findings_dicts, ensure_ascii=False),
            ai_reason="Queued for asynchronous distributed AI RAG policy classification",
            ml_score=ml_res.ml_risk_score,
            ml_class=ml_res.predicted_class,
            ml_anomaly=ml_res.is_anomaly,
            ml_details_json=json.dumps(ml_payload, ensure_ascii=False),
            content_preview=sanitize_output(payload.content[:400]),
            latency_ms=int((time.perf_counter() - t0) * 1000),
        )
        db.add(incident)
        db.commit()

        stream_id = "amqp"
        if mq_broker.ping():
            mq_broker.publish_job(
                {
                    "event_id": event_id,
                    "trace_id": trace_id,
                    "username": user.username,
                    "client_ip": ip,
                    "channel": payload.channel,
                    "content": payload.content,
                }
            )
            stream_id = f"amqp:{settings.RABBITMQ_QUEUE}"
        else:
            stream_id = redis_bus.enqueue_ai_job(
                {
                    "event_id": event_id,
                    "trace_id": trace_id,
                    "username": user.username,
                    "client_ip": ip,
                    "channel": payload.channel,
                    "content": payload.content,
                }
            )
        DLP_REQUESTS_TOTAL.labels(
            node_id=settings.NODE_ID, channel=payload.channel, action="PENDING_AI", risk_level=tier1.risk_level
        ).inc()
        return {
            "event_id": event_id,
            "trace_id": trace_id,
            "node_id": settings.NODE_ID,
            "status": "PENDING_AI",
            "stream_id": stream_id,
            "action": "QUARANTINE",
            "risk_level": tier1.risk_level,
            "findings": findings_dicts,
            "ml_analysis": ml_payload,
            "message": "Queued for distributed Tier-2 AI RAG analysis. Poll /api/dlp/incidents/{event_id}.",
        }

    # Synchronous 3-Tier Verdict Merge (Tier-1 Rules + Tier-1.5 ML + Tier-2 AI RAG)
    final_action = tier1.action
    final_risk = tier1.risk_level
    ai_reason = f"Tier-1 Deterministic + Tier-1.5 ML ({ml_res.predicted_class}, risk {ml_res.ml_risk_score}/100)"
    retrieved_policies: List[str] = []

    # ML Escalation when Tier-1 allowed free-form confidential/attack text
    if not tier1.hard_block and final_action == "ALLOW":
        if ml_res.predicted_class == "PROMPT_INJECTION" and ml_res.ml_risk_score >= 65:
            final_action = "BLOCK"
            final_risk = "CRITICAL"
            ai_reason = f"Blocked by Tier-1.5 ML Classifier ({ml_res.predicted_class}, score {ml_res.ml_risk_score}/100)"
        elif ml_res.predicted_class in ("CONFIDENTIAL_BUSINESS", "PII_SENSITIVE") and ml_res.ml_risk_score >= 62:
            final_action = "QUARANTINE"
            final_risk = "HIGH"
            ai_reason = f"Quarantined by Tier-1.5 ML Classifier ({ml_res.predicted_class}, score {ml_res.ml_risk_score}/100)"
        elif ml_res.is_anomaly and ml_res.anomaly_score >= 0.72:
            final_action = "QUARANTINE"
            final_risk = "MEDIUM"
            ai_reason = f"Flagged by IsolationForest Anomaly Detector (anomaly {ml_res.anomaly_score})"

    if should_run_ai:
        t2_start = time.perf_counter()
        tier2 = run_tier2_rag_classification(db, tier1)
        DLP_INSPECTION_LATENCY.labels(node_id=settings.NODE_ID, tier="tier2_ai_rag").observe(
            time.perf_counter() - t2_start
        )
        if tier2.ai_available:
            final_action = tier2.action
            final_risk = tier2.risk_level
            ai_reason = sanitize_output(tier2.reason)
            retrieved_policies = tier2.retrieved_policy_codes

    safe_output = (
        sanitize_output(payload.content)
        if final_action == "MASK"
        else (payload.content if final_action == "ALLOW" else "[CONTENT BLOCKED BY DLP POLICY]")
    )

    quarantine_obj = None
    if final_action in ("BLOCK", "QUARANTINE"):
        quarantine_obj = quarantine_storage.store_quarantine_evidence(
            event_id=event_id,
            metadata={
                "trace_id": trace_id,
                "node_id": settings.NODE_ID,
                "username": user.username,
                "channel": payload.channel,
                "action": final_action,
                "risk_level": final_risk,
                "ml_analysis": ml_payload,
                "findings": findings_dicts,
            },
            content=redact_sensitive_text(payload.content).encode("utf-8"),
        )

    latency_ms = int((time.perf_counter() - t0) * 1000)
    incident = DLPIncident(
        event_id=event_id,
        trace_id=trace_id,
        node_id=settings.NODE_ID,
        username=user.username,
        client_ip=ip,
        channel=payload.channel,
        status="COMPLETED",
        action=final_action,
        risk_level=final_risk,
        findings_json=json.dumps(findings_dicts, ensure_ascii=False),
        ai_reason=ai_reason,
        ml_score=ml_res.ml_risk_score,
        ml_class=ml_res.predicted_class,
        ml_anomaly=ml_res.is_anomaly,
        ml_details_json=json.dumps(ml_payload, ensure_ascii=False),
        content_preview=sanitize_output(payload.content[:400]),
        quarantine_object=quarantine_obj,
        latency_ms=latency_ms,
    )
    db.add(incident)
    db.commit()

    DLP_REQUESTS_TOTAL.labels(
        node_id=settings.NODE_ID, channel=payload.channel, action=final_action, risk_level=final_risk
    ).inc()

    logger.info(
        f"DLP inspection completed: {final_action} ({final_risk})",
        extra={
            "event_type": "dlp_inspection",
            "trace_id": trace_id,
            "user": user.username,
            "client_ip": ip,
            "action": final_action,
            "risk_level": final_risk,
            "attack_vectors": [f["rule_id"] for f in findings_dicts],
            "latency_ms": latency_ms,
        },
    )

    return {
        "event_id": event_id,
        "trace_id": trace_id,
        "node_id": settings.NODE_ID,
        "status": "COMPLETED",
        "action": final_action,
        "risk_level": final_risk,
        "hard_block": tier1.hard_block,
        "autoban_triggered": autoban_triggered,
        "findings": findings_dicts,
        "obfuscation_flags": tier1.canonical.obfuscation_flags,
        "ml_analysis": ml_payload,
        "ai_reason": ai_reason,
        "retrieved_policies": retrieved_policies,
        "sanitized_content": safe_output,
        "quarantine_object": quarantine_obj,
        "latency_ms": latency_ms,
    }


@app.post("/api/dlp/inspect-file")
async def inspect_file(
    request: Request,
    file: UploadFile = File(...),
    async_ai: bool = Form(default=True),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    raw_bytes = await file.read()
    if len(raw_bytes) > 2 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="File too large (max 2MB)")

    filename = (file.filename or "upload.txt").lower()
    if filename.endswith(".pdf"):
        try:
            reader = PdfReader(io.BytesIO(raw_bytes))
            extracted = "\n".join((page.extract_text() or "") for page in reader.pages)
        except Exception:
            raise HTTPException(status_code=400, detail="Unable to parse PDF text")
    else:
        extracted = raw_bytes.decode("utf-8", errors="replace")

    if not extracted.strip():
        raise HTTPException(status_code=400, detail="Empty file content")

    req = InspectRequest(
        content=extracted[: settings.MAX_INPUT_CHARS],
        channel="file_upload",
        async_ai=async_ai,
        force_ai=True,
    )
    return inspect_content(req, request, user, db)


# Aggregated SOC Dashboard Stats
@app.get("/api/dlp/stats")
def dlp_stats(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(DLPIncident)
    if user.role not in ("admin", "analyst"):
        q = q.filter(DLPIncident.username == user.username)
    rows = q.order_by(DLPIncident.id.desc()).limit(500).all()

    by_action = {"ALLOW": 0, "MASK": 0, "QUARANTINE": 0, "BLOCK": 0}
    by_risk = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    by_node: Dict[str, int] = {}
    by_channel: Dict[str, int] = {}
    by_ml_class: Dict[str, int] = {}
    vectors: Dict[str, int] = {}
    timeline_map: Dict[str, Dict[str, int]] = {}
    total_latency = 0
    total_ml = 0
    anomaly_count = 0

    for r in rows:
        by_action[r.action] = by_action.get(r.action, 0) + 1
        by_risk[r.risk_level] = by_risk.get(r.risk_level, 0) + 1
        by_node[r.node_id] = by_node.get(r.node_id, 0) + 1
        by_channel[r.channel] = by_channel.get(r.channel, 0) + 1
        m_cls = r.ml_class or "BENIGN"
        by_ml_class[m_cls] = by_ml_class.get(m_cls, 0) + 1
        total_latency += r.latency_ms or 0
        total_ml += r.ml_score or 0
        if r.ml_anomaly:
            anomaly_count += 1
        if r.created_at:
            bucket = r.created_at.strftime("%H:00")
            if bucket not in timeline_map:
                timeline_map[bucket] = {"blocked": 0, "masked": 0, "allowed": 0}
            if r.action in ("BLOCK", "QUARANTINE"):
                timeline_map[bucket]["blocked"] += 1
            elif r.action == "MASK":
                timeline_map[bucket]["masked"] += 1
            else:
                timeline_map[bucket]["allowed"] += 1
        for f in json.loads(r.findings_json or "[]"):
            rid = f.get("rule_id", "UNKNOWN")
            vectors[rid] = vectors.get(rid, 0) + 1

    total = len(rows)
    prevented = by_action["BLOCK"] + by_action["QUARANTINE"] + by_action["MASK"]
    top_vectors = sorted(vectors.items(), key=lambda x: x[1], reverse=True)[:6]
    timeline = [{"label": k, **v} for k, v in sorted(timeline_map.items())][-8:]

    return {
        "total_inspections": total,
        "prevented_count": prevented,
        "prevention_rate": round((prevented / total) * 100, 1) if total else 0.0,
        "avg_latency_ms": round(total_latency / total, 1) if total else 0.0,
        "avg_ml_score": round(total_ml / total, 1) if total else 0.0,
        "anomaly_count": anomaly_count,
        "by_action": by_action,
        "by_risk": by_risk,
        "by_node": by_node,
        "by_channel": by_channel,
        "by_ml_class": by_ml_class,
        "timeline": timeline,
        "top_vectors": [{"vector": k, "count": v} for k, v in top_vectors],
    }


def _serialize_incident(r: DLPIncident) -> Dict:
    return {
        "event_id": r.event_id,
        "trace_id": r.trace_id,
        "node_id": r.node_id,
        "worker_id": r.worker_id,
        "username": r.username,
        "channel": r.channel,
        "status": r.status,
        "action": r.action,
        "risk_level": r.risk_level,
        "findings": json.loads(r.findings_json or "[]"),
        "ai_reason": r.ai_reason,
        "ml_score": r.ml_score,
        "ml_class": r.ml_class,
        "ml_anomaly": r.ml_anomaly,
        "ml_analysis": json.loads(r.ml_details_json) if r.ml_details_json else None,
        "content_preview": r.content_preview,
        "quarantine_object": r.quarantine_object,
        "latency_ms": r.latency_ms,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    }


# Incidents & RBAC Ownership Enforcement (Prevents IDOR)
@app.get("/api/dlp/incidents")
def list_incidents(
    limit: int = 40,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(DLPIncident)
    if user.role not in ("admin", "analyst"):
        q = q.filter(DLPIncident.username == user.username)
    rows = q.order_by(DLPIncident.id.desc()).limit(min(limit, 100)).all()
    return [_serialize_incident(r) for r in rows]


@app.get("/api/dlp/incidents/{event_id}")
def get_incident(
    event_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    row = db.query(DLPIncident).filter(DLPIncident.event_id == event_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Incident not found")
    if user.role not in ("admin", "analyst") and row.username != user.username:
        raise HTTPException(status_code=403, detail="Access denied (RBAC ownership check)")
    return _serialize_incident(row)


class ReviewRequest(BaseModel):
    decision: str = Field(..., pattern="^(RELEASE|CONFIRM_BLOCK)$")
    note: str = Field(default="", max_length=300)


@app.post("/api/dlp/incidents/{event_id}/review")
def review_incident(
    event_id: str,
    payload: ReviewRequest,
    user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    row = db.query(DLPIncident).filter(DLPIncident.event_id == event_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Incident not found")
    if payload.decision == "RELEASE":
        row.action = "ALLOW"
        row.status = "RELEASED"
        row.ai_reason = f"[Reviewed & Released by {user.username}] {payload.note or row.ai_reason}"
    else:
        row.action = "BLOCK"
        row.status = "CONFIRMED_BLOCK"
        row.ai_reason = f"[Confirmed Block by {user.username}] {payload.note or row.ai_reason}"
    db.commit()
    return _serialize_incident(row)


# Distributed Dynamic Policies (Redis Pub/Sub Sync)
@app.get("/api/policies/rules")
def list_rules(_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(DLPPolicyRule).order_by(DLPPolicyRule.id.desc()).all()
    return {
        "node_id": settings.NODE_ID,
        "policy_version": _local_policy_version,
        "rules": [
            {
                "id": r.id,
                "code": r.code,
                "name": r.name,
                "pattern": r.pattern,
                "severity": r.severity,
                "action": r.action,
                "enabled": r.enabled,
            }
            for r in rows
        ],
    }


@app.post("/api/policies/rules")
def create_rule(
    payload: RuleCreateRequest,
    user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    if db.query(DLPPolicyRule).filter(DLPPolicyRule.code == payload.code).first():
        raise HTTPException(status_code=409, detail="Policy rule code already exists")
    rule = DLPPolicyRule(**payload.model_dump())
    db.add(rule)
    db.commit()
    new_ver = (redis_bus.get_policy_version() if redis_bus.ping() else _local_policy_version) + 1
    if redis_bus.ping():
        redis_bus.publish_policy_update(new_ver, user.username)
    reload_policy_cache()
    return {"status": "created_and_broadcasted", "policy_version": new_ver, "code": rule.code}


@app.delete("/api/policies/rules/{rule_code}")
def delete_rule(
    rule_code: str,
    user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    rule = db.query(DLPPolicyRule).filter(DLPPolicyRule.code == rule_code).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    db.delete(rule)
    db.commit()
    new_ver = (redis_bus.get_policy_version() if redis_bus.ping() else _local_policy_version) + 1
    if redis_bus.ping():
        redis_bus.publish_policy_update(new_ver, user.username)
    reload_policy_cache()
    return {"status": "deleted_and_broadcasted", "policy_version": new_ver}


# RAG Policy Knowledge Base (with Ingestion Sanitizer against Indirect Prompt Injection)
@app.get("/api/policies/documents")
def list_policy_docs(_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(PolicyDocument).order_by(PolicyDocument.id.asc()).all()
    return [
        {
            "id": r.id,
            "code": r.code,
            "title": r.title,
            "content": r.content,
            "severity": r.severity,
            "has_embedding": r.embedding is not None,
        }
        for r in rows
    ]


@app.post("/api/policies/documents")
def create_policy_doc(
    payload: PolicyDocCreateRequest,
    _user: User = Depends(require_roles("admin", "analyst")),
    db: Session = Depends(get_db),
):
    # Ingestion Sanitizer: block indirect prompt injection into the RAG Knowledge Base itself!
    t1 = run_tier1_inspection(payload.content)
    if any(f.category == "PROMPT_INJECTION" for f in t1.findings):
        raise HTTPException(
            status_code=400,
            detail="Blocked by RAG Ingestion Sanitizer: Policy document contains prompt injection patterns",
        )
    if db.query(PolicyDocument).filter(PolicyDocument.code == payload.code).first():
        raise HTTPException(status_code=409, detail="Policy document code already exists")
    emb = get_embedding(f"{payload.title}\n{payload.content}") if settings.AI_ENABLED else None
    doc = PolicyDocument(**payload.model_dump(), embedding=emb)
    db.add(doc)
    db.commit()
    return {"status": "indexed", "code": doc.code, "has_embedding": emb is not None}


# Distributed Cluster Status & Admin Utilities
@app.get("/api/cluster/status")
def cluster_status(_user: User = Depends(get_current_user)):
    redis_ok = redis_bus.ping()
    mq_stats = mq_broker.get_queue_stats() if mq_broker.ping() else (redis_bus.get_queue_stats() if redis_ok else {})
    return {
        "responding_node": settings.NODE_ID,
        "local_policy_version": _local_policy_version,
        "active_nodes": redis_bus.list_active_nodes() if redis_ok else [],
        "queue_stats": mq_stats,
        "ai_enabled": settings.AI_ENABLED,
        "ollama_model": settings.OLLAMA_CHAT_MODEL,
    }


@app.get("/api/admin/bans")
def admin_list_bans(_user: User = Depends(require_roles("admin", "analyst"))):
    return redis_bus.list_banned_subjects() if redis_bus.ping() else []


@app.post("/api/admin/unban/{subject:path}")
def admin_unban(subject: str, _user: User = Depends(require_roles("admin"))):
    if redis_bus.ping():
        redis_bus.unban(subject)
    return {"status": "unbanned", "subject": subject}
