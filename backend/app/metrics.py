from prometheus_client import Counter, Gauge, Histogram

DLP_REQUESTS_TOTAL = Counter(
    "dlp_requests_total",
    "Total DLP inspection requests processed",
    ["node_id", "channel", "action", "risk_level"],
)

DLP_GUARDRAIL_BLOCKS_TOTAL = Counter(
    "dlp_guardrail_blocks_total",
    "Total blocks triggered by Tier-1 / AI Guardrail / Prompt Injection",
    ["node_id", "vector"],
)

DLP_INSPECTION_LATENCY = Histogram(
    "dlp_inspection_latency_seconds",
    "Latency of DLP inspection stages",
    ["node_id", "tier"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 25.0),
)

DLP_AUTOBAN_TOTAL = Counter(
    "dlp_autoban_total",
    "Total distributed auto-ban events triggered",
    ["node_id", "reason"],
)

DLP_QUEUE_DEPTH = Gauge(
    "dlp_queue_depth",
    "Current pending messages in Redis DLP stream",
)

DLP_DLQ_DEPTH = Gauge(
    "dlp_dlq_depth",
    "Current messages in Dead Letter Queue",
)

DLP_POLICY_VERSION = Gauge(
    "dlp_policy_version",
    "Current synced DLP policy version on this node",
    ["node_id"],
)

DLP_WORKER_JOBS_TOTAL = Counter(
    "dlp_worker_jobs_total",
    "Total async AI RAG jobs processed by workers",
    ["node_id", "status"],
)
