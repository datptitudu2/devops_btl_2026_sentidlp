#!/usr/bin/env python3
"""
SentinelDLP Lightweight Endpoint Agent (Windows / Linux — Zero external dependencies).
Monitors:
  1. System Clipboard (detects copying secrets/CCCD/confidential text; optional auto-clear on BLOCK)
  2. Watched Folder (detects new/modified .txt, .md, .csv, .env files and ships to DLP Gateway)

Usage (Windows VM):
  python dlp_endpoint_agent.py --gateway http://<SERVER_IP>:18080 --watch-dir C:\DLP_Watch --clear-clipboard-on-block
"""
import argparse
import hashlib
import json
import os
import platform
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

WATCHED_EXTS = {".txt", ".md", ".csv", ".env", ".json", ".log"}


def http_json(url: str, method: str = "GET", body: dict = None, token: str = None):
    headers = {"Content-Type": "application/json", "User-Agent": f"SentinelDLP-Agent/2.0 ({platform.system()})"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"detail": raw}


def get_clipboard_text() -> str:
    system = platform.system()
    try:
        if system == "Windows":
            out = subprocess.check_output(
                ["powershell", "-NoProfile", "-Command", "Get-Clipboard -Raw"],
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            return out.decode("utf-8", errors="replace").strip()
        elif system == "Linux":
            for cmd in (["xclip", "-o", "-selection", "clipboard"], ["xsel", "-ob"]):
                try:
                    out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=2)
                    return out.decode("utf-8", errors="replace").strip()
                except Exception:
                    continue
    except Exception:
        return ""
    return ""


def clear_clipboard() -> None:
    if platform.system() == "Windows":
        try:
            subprocess.run(
                ["powershell", "-NoProfile", "-Command", "Set-Clipboard -Value '[BLOCKED BY SENTINELDLP AGENT]'"],
                stderr=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                timeout=3,
            )
        except Exception:
            pass


def main():
    parser = argparse.ArgumentParser(description="SentinelDLP Endpoint Agent")
    parser.add_argument("--gateway", default="http://127.0.0.1:18080", help="DLP Gateway base URL")
    parser.add_argument("--username", default="employee")
    parser.add_argument("--password", default="Employee@DLP2026!")
    parser.add_argument("--watch-dir", default=str(Path.home() / "DLP_Watch"))
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--clear-clipboard-on-block", action="store_true")
    args = parser.parse_args()

    base = args.gateway.rstrip("/")
    hostname = socket.gethostname()
    watch_path = Path(args.watch_dir)
    watch_path.mkdir(parents=True, exist_ok=True)

    print(f"[Agent] Host={hostname} ({platform.system()}) | Gateway={base}")
    print(f"[Agent] Watching folder: {watch_path}")
    print(f"[Agent] Clipboard monitoring: ENABLED (auto-clear on BLOCK={args.clear_clipboard_on_block})")

    code, auth = http_json(f"{base}/api/auth/login", "POST", {"username": args.username, "password": args.password})
    if code != 200:
        print(f"[Agent] Authentication failed ({code}): {auth}")
        sys.exit(1)
    token = auth["access_token"]
    print(f"[Agent] Authenticated as '{args.username}'. Streaming telemetry to SentinelDLP...\n")

    last_clip_hash = ""
    file_mtimes = {}

    # Seed existing files so we only alert on new/modified changes
    for p in watch_path.glob("*"):
        if p.is_file() and p.suffix.lower() in WATCHED_EXTS:
            file_mtimes[str(p)] = p.stat().st_mtime

    while True:
        try:
            # 1. Clipboard monitor
            clip = get_clipboard_text()
            if clip and len(clip) >= 12 and clip != "[BLOCKED BY SENTINELDLP AGENT]":
                h = hashlib.sha256(clip.encode("utf-8", errors="ignore")).hexdigest()
                if h != last_clip_hash:
                    last_clip_hash = h
                    tagged = f"[ENDPOINT:{hostname}][SOURCE:CLIPBOARD]\n{clip[:8000]}"
                    st, res = http_json(
                        f"{base}/api/dlp/inspect",
                        "POST",
                        {"content": tagged, "channel": "endpoint_agent", "force_ai": False},
                        token,
                    )
                    action = res.get("action", f"HTTP_{st}")
                    ml = res.get("ml_analysis", {})
                    print(f"[CLIPBOARD] action={action} | risk={res.get('risk_level')} | ml={ml.get('ml_risk_score', '-')}/100 | node={res.get('node_id')}")
                    if action == "BLOCK" and args.clear_clipboard_on_block:
                        clear_clipboard()
                        print("[CLIPBOARD] Sensitive content wiped from clipboard by DLP policy!")

            # 2. Watched directory monitor
            for p in watch_path.glob("*"):
                if not p.is_file() or p.suffix.lower() not in WATCHED_EXTS:
                    continue
                mtime = p.stat().st_mtime
                key = str(p)
                if key not in file_mtimes or file_mtimes[key] != mtime:
                    file_mtimes[key] = mtime
                    try:
                        text = p.read_text(encoding="utf-8", errors="replace")[:10000]
                    except Exception:
                        continue
                    if not text.strip():
                        continue
                    tagged = f"[ENDPOINT:{hostname}][FILE:{p.name}]\n{text}"
                    st, res = http_json(
                        f"{base}/api/dlp/inspect",
                        "POST",
                        {"content": tagged, "channel": "endpoint_agent", "force_ai": True},
                        token,
                    )
                    action = res.get("action", f"HTTP_{st}")
                    ml = res.get("ml_analysis", {})
                    print(f"[FILE:{p.name}] action={action} | risk={res.get('risk_level')} | ml={ml.get('ml_risk_score', '-')}/100 | trace={res.get('trace_id')}")
        except KeyboardInterrupt:
            print("\n[Agent] Stopped.")
            break
        except Exception as exc:
            print(f"[Agent] Loop warning: {exc}")

        time.sleep(args.interval)


if __name__ == "__main__":
    main()
