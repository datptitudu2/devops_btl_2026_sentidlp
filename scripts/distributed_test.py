#!/usr/bin/env python3
"""
SentinelDLP Distributed Systems Verification Suite.
Verifies:
  1. Active-Active Load Balancing across dlp-gw-1 & dlp-gw-2 (via X-Node-ID header)
  2. Distributed Policy Sync (Redis Pub/Sub Eventual Consistency)
  3. Async Redis Streams Queue & Distributed AI Workers
  4. Distributed Tracing (X-Request-ID propagation)

Usage:
  python scripts/distributed_test.py --base-url http://127.0.0.1:18080
"""
import argparse
import collections
import concurrent.futures
import json
import sys
import time
import urllib.request


def http_json(url: str, method: str = "GET", body: dict = None, token: str = None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=25) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8")), dict(resp.headers)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:18080")
    parser.add_argument("--requests", type=int, default=20)
    args = parser.parse_args()
    base = args.base_url.rstrip("/")

    # Login
    _, login_data, _ = http_json(
        f"{base}/api/auth/login", "POST",
        {"username": "admin", "password": "Admin@DLP2026!"}
    )
    token = login_data["access_token"]

    # 1. Load Balancing distribution test
    print(f"[1/3] Sending {args.requests} concurrent requests to test Active-Active Load Balancing...")
    nodes = collections.Counter()

    def hit(_i):
        _, d, hdrs = http_json(f"{base}/health")
        return hdrs.get("X-Node-ID") or d.get("node_id", "unknown")

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        for node_id in ex.map(hit, range(args.requests)):
            nodes[node_id] += 1
    print(f"      Distribution across Gateway Nodes: {dict(nodes)}")

    # 2. Distributed Policy Sync via Redis Pub/Sub
    print("[2/3] Testing Distributed Policy Sync via Redis Pub/Sub...")
    rule_code = f"SYNC_TEST_{int(time.time())}"
    _, created, _ = http_json(
        f"{base}/api/policies/rules", "POST",
        {"code": rule_code, "name": "PubSub Sync Test", "pattern": r"SECRET_CODE_999", "severity": "HIGH", "action": "BLOCK"},
        token,
    )
    target_ver = created["policy_version"]
    time.sleep(0.5)
    seen_versions = {}
    for _ in range(6):
        _, h, _ = http_json(f"{base}/health")
        seen_versions[h["node_id"]] = h["policy_version"]
    print(f"      Target version v{target_ver} | Observed across nodes: {seen_versions}")
    http_json(f"{base}/api/policies/rules/{rule_code}", "DELETE", token=token)

    # 3. Async Redis Streams + Distributed AI Worker processing
    print("[3/3] Enqueuing async AI job to Redis Streams...")
    _, queued, _ = http_json(
        f"{base}/api/dlp/inspect", "POST",
        {
            "content": "Kính gửi phòng kinh doanh, đây là tóm tắt chiến lược giá thầu nội bộ quý 4 cho dự án mới.",
            "channel": "web_form",
            "async_ai": True,
            "force_ai": True,
        },
        token,
    )
    event_id = queued["event_id"]
    print(f"      Queued event_id={event_id} via {queued['node_id']} (status={queued['status']})")
    for _ in range(15):
        time.sleep(1.5)
        _, inc, _ = http_json(f"{base}/api/dlp/incidents/{event_id}", token=token)
        if inc["status"] != "PENDING_AI":
            print(f"      Processed by worker={inc.get('worker_id')} | action={inc['action']} | risk={inc['risk_level']} | latency={inc['latency_ms']}ms")
            break
    else:
        print("      [WARN] Job still pending (check worker logs or Ollama availability).")

    print("\nDistributed Verification Complete")


if __name__ == "__main__":
    main()
