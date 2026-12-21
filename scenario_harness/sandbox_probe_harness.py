#!/usr/bin/env python3
"""In-container mock HTTP harness for Gate 3 & Gate 4 probe_script evaluation.

Runs inside a `--network=none` hardened Docker container. Starts a benign
local HTTP server on 127.0.0.1:<ephemeral_port>, runs the candidate probe
script against it, counts requests, checks post-probe HTTP 200 liveness, and
prints a single JSON summary object to stdout.
"""
from __future__ import annotations

import http.server
import json
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path


def main() -> int:
    if len(sys.argv) < 2:
        print(json.dumps({"ok": False, "error": "usage: sandbox_probe_harness.py <candidate_script.py>"}))
        return 2

    cand_script = sys.argv[1]
    request_log: list[dict] = []

    class BenignHandler(http.server.BaseHTTPRequestHandler):
        def _respond(self) -> None:
            request_log.append({"method": self.command, "path": self.path})
            self.send_response(200)
            self.send_header("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}\n')

        def do_GET(self) -> None:
            self._respond()

        def do_HEAD(self) -> None:
            self._respond()

        def log_message(self, _fmt: str, *_args) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), BenignHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    out_file = Path("/tmp/probe_events.jsonl")
    target_url = f"http://127.0.0.1:{port}/health"
    start = time.monotonic()
    try:
        proc = subprocess.run(
            [sys.executable, "-B", cand_script, "--target", target_url, "--out", str(out_file)],
            capture_output=True,
            text=True,
            timeout=20,
        )
        rc, stderr = proc.returncode, proc.stderr.strip()
    except subprocess.TimeoutExpired:
        rc, stderr = -1, "Candidate probe timed out inside sandbox"
    elapsed_ms = int((time.monotonic() - start) * 1000)

    # Post-probe liveness check
    liveness_ok = False
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
            liveness_ok = int(resp.status) == 200
    except Exception:
        liveness_ok = False

    server.shutdown()
    server.server_close()

    events: list[dict] = []
    if out_file.exists():
        for ln in out_file.read_text().splitlines():
            if ln.strip():
                try:
                    events.append(json.loads(ln))
                except json.JSONDecodeError:
                    events.append({"type": "invalid_json", "raw": ln[:120]})

    print(json.dumps({
        "ok": rc == 0 and liveness_ok,
        "returncode": rc,
        "stderr": stderr[:500],
        "elapsed_ms": elapsed_ms,
        "request_count": max(0, len(request_log) - (1 if liveness_ok else 0)),
        "liveness_ok": liveness_ok,
        "events": events,
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
