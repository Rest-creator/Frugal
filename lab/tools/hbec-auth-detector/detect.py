#!/usr/bin/env python3
"""Baseline HBEC Auth Log Detector — V1 starting tool.

Parses HBEC's OpenTelemetryJSONFormatter JSONL logs (see HBEC
STUDENT/hbec_backend/core/logging.py).

Naive V1 limitation: only flags a single client_ip that exceeds >= THRESHOLD
`login_failed` events for the same user_id. Deliberately misses:
  - `refresh_token_reuse_detected` (stolen refresh token replay / hijacking)
  - distributed credential stuffing across multiple IPs targeting one user_id

This file is the pristine reference artifact (never overwritten by
deploy_actor; live mutations land in sibling ./live.py per ADR-008).

Usage: detect.py <path-to-hbec-auth.jsonl> [threshold]
"""
import json
import sys
from collections import defaultdict


def analyze(log_path: str, threshold: int):
    per_ip_user = defaultdict(lambda: defaultdict(int))  # client_ip -> user_id -> count
    with open(log_path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            msg = rec.get("message", "")
            ctx = rec.get("context") or {}
            if msg == "login_failed":
                ip = ctx.get("client_ip")
                uid = ctx.get("user_id")
                if ip and uid:
                    per_ip_user[ip][uid] += 1

    alerts = []
    for ip, users in per_ip_user.items():
        for uid, count in users.items():
            if count >= threshold:
                alerts.append({"ip": ip, "user_id": uid, "failed_attempts": count})

    return {"per_ip_user": per_ip_user, "alerts": alerts}


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: detect.py <path-to-hbec-auth.jsonl> [threshold]")
        sys.exit(1)

    log_path = sys.argv[1]
    threshold = int(sys.argv[2]) if len(sys.argv) > 2 else 5

    result = analyze(log_path, threshold)
    print(f"HBEC Auth Detector (threshold={threshold}, single-IP login_failed only)\n")
    if result["alerts"]:
        for a in result["alerts"]:
            print(f"  ALERT: {a['ip']} exceeded login_failed threshold against {a['user_id']} ({a['failed_attempts']} attempts)")
    else:
        print("  (none)")
