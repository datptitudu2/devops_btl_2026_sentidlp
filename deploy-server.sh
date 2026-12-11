#!/usr/bin/env bash
# Safe deployment script for shared Linux GPU server (isolated project & ports)
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

if [ ! -f ".env" ]; then
  cp .env.example .env
  echo "[Init] Created .env from .env.example. Edit passwords/GPU_INDEX if needed."
fi

set -a
source .env
set +a

echo "[Check] Checking target ports are free (non-conflicting with other users)..."
for p in "${EDGE_HTTP_PORT:-18080}" "${GRAFANA_PORT:-13000}" "${PROMETHEUS_PORT:-19090}" "${MINIO_CONSOLE_PORT:-19001}" "${OLLAMA_HOST_PORT:-11435}"; do
  if ss -tuln 2>/dev/null | grep -qE ":${p}\b"; then
    echo "[WARN] Port ${p} is already in use. Update port in .env if it belongs to another user."
  fi
done

if command -v nvidia-smi >/dev/null 2>&1; then
  echo "[GPU] Current GPU memory usage:"
  nvidia-smi --query-gpu=index,name,memory.used,memory.total --format=csv,noheader
  echo "[AI] Starting isolated Ollama on GPU_INDEX=${GPU_INDEX:-1}, port ${OLLAMA_HOST_PORT:-11435}..."
  docker compose --env-file .env -f deploy/host-ai-shared.yml up -d
  sleep 3
  docker exec dlp_btl_ollama ollama pull "${OLLAMA_CHAT_MODEL:-qwen2.5:3b}"
  docker exec dlp_btl_ollama ollama pull "${OLLAMA_EMBED_MODEL:-nomic-embed-text}"
else
  echo "[AI] nvidia-smi not found; skipping GPU Ollama container."
fi

echo "[Cluster] Building and starting SentinelDLP distributed cluster (dlp_btl_2026)..."
docker compose --env-file .env -f deploy/docker-compose.local.yml up -d --build

echo "[Health] Waiting for Edge LB at http://127.0.0.1:${EDGE_HTTP_PORT:-18080}/health ..."
for i in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:${EDGE_HTTP_PORT:-18080}/health" >/dev/null 2>&1; then
    echo "[Health] Cluster is UP!"
    break
  fi
  sleep 2
done

echo "[Test] Running Red-Team Security Suite..."
python3 scripts/redteam_test.py --base-url "http://127.0.0.1:${EDGE_HTTP_PORT:-18080}"

echo "[Test] Running Distributed Systems Verification Suite..."
python3 scripts/distributed_test.py --base-url "http://127.0.0.1:${EDGE_HTTP_PORT:-18080}" --requests 20

echo ""
echo "Deployment Ready!"
echo "Web Console : http://<SERVER_IP>:${EDGE_HTTP_PORT:-18080}  (admin / Admin@DLP2026!)"
echo "Grafana     : http://127.0.0.1:${GRAFANA_PORT:-13000} (use SSH tunnel: ssh -L 13000:127.0.0.1:13000 user@server)"
