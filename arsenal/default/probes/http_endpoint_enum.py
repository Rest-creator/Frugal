#!/usr/bin/env python3
"""Frugal Default Probe Script: HTTP Endpoint & Method Enumeration (stdlib-only).

Adheres to Frugal's V1 probe CLI & JSONL output contract:
  python3 http_endpoint_enum.py --target <url> --profile <json> --out <jsonl>

Includes built-in soft-404 baseline detection (`/<uuid>-frugal-check`),
structural signature verification for sensitive paths (`/.env`, `/.git/HEAD`,
`/swagger.json`, `/admin`), and immediate secret redaction so SPA catch-all
200 OK pages never create false-positive incidents.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from urllib.parse import urljoin

PROBE_META = {
    "id": "http_endpoint_enum",
    "kind": "probe",
    "version": "1.1.0",
    "target_types": ["url"],
    "description": "Probes common sensitive/diagnostic HTTP endpoints with soft-404 verification & secret redaction.",
    "angle_summary": "paths=/,.env,/.git/HEAD,/admin,/api,/health,/robots.txt,/swagger.json; methods=GET",
}

DEFAULT_PATHS = [
    "/",
    "/robots.txt",
    "/health",
    "/api",
    "/admin",
    "/swagger.json",
    "/.env",
    "/.git/HEAD",
]

SENSITIVE_PATHS = {"/.env", "/.git/HEAD", "/swagger.json", "/admin"}

_ENV_ASSIGN_RE = re.compile(r"^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]{1,63}\s*=\s*)(.+)$", re.MULTILINE)
_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?[A-Z][A-Z0-9_]{1,63}\s*=\s*\S+")
_GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_HTML_RE = re.compile(r"(?i)^\s*(?:<!doctype\s+html|<html\b|<head\b|<body\b)")
_WS_RE = re.compile(r"\s+")
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")


def _redact(text: str) -> str:
    out = _ENV_ASSIGN_RE.sub(r"\1[REDACTED]", text or "")
    out = _BEARER_RE.sub(r"\1 [REDACTED]", out)
    return out


def _norm_ct(headers: dict) -> str:
    for k, v in headers.items():
        if str(k).lower() == "content-type":
            return str(v).split(";", 1)[0].strip().lower()
    return ""


def _body_hash(body: str, *strip_tokens: str) -> str:
    s = body or ""
    for tok in strip_tokens:
        if tok:
            s = s.replace(tok, "").replace(tok.lstrip("/"), "")
    s = _WS_RE.sub(" ", s).strip()
    return hashlib.sha256(s.encode("utf-8", errors="replace")).hexdigest() if s else ""


def _load_profile(profile_arg: str | None) -> dict:
    if not profile_arg:
        return {}
    p = Path(profile_arg)
    if p.is_file():
        return json.loads(p.read_text())
    return json.loads(profile_arg)


def _probe_url(url: str, method: str, headers: dict[str, str], timeout_s: float) -> tuple[int, int, str, dict]:
    req = urllib.request.Request(url, method=method, headers=headers)
    start = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            body = resp.read(16384).decode("utf-8", errors="replace")
            elapsed_ms = int((time.monotonic() - start) * 1000)
            return resp.status, elapsed_ms, body, dict(resp.headers.items())
    except urllib.error.HTTPError as err:
        body = err.read(16384).decode("utf-8", errors="replace") if err.fp else ""
        elapsed_ms = int((time.monotonic() - start) * 1000)
        return int(err.code), elapsed_ms, body, dict(err.headers.items())
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        elapsed_ms = int((time.monotonic() - start) * 1000)
        return 0, elapsed_ms, str(exc), {}


def _is_soft404(status: int, ct: str, body: str, rel_path: str, baseline: dict) -> bool:
    b_status = baseline["status"]
    if b_status == 0 or b_status >= 400 or status != b_status:
        return False
    h = _body_hash(body, rel_path)
    if h and baseline["hash"] and h == baseline["hash"]:
        return True
    if ct and ct == baseline["ct"] and (baseline["is_html"] or bool(_HTML_RE.search(body))):
        tol = max(64, int(baseline["len"] * 0.05))
        if abs(len(body) - baseline["len"]) <= tol:
            return True
    return False


def _verify_sensitive(rel_path: str, status: int, ct: str, body: str, baseline: dict) -> tuple[bool, str, str, str]:
    """Return `(is_confirmed, rule_id, severity, redacted_reason_snippet)`."""
    if _is_soft404(status, ct, body, rel_path, baseline):
        return False, "sensitive_endpoint_exposure", "medium", "FALSE_POSITIVE: matches soft-404 baseline"
    is_html = ct == "text/html" or bool(_HTML_RE.search(body))

    if rel_path == "/.git/HEAD":
        first = next((ln.strip() for ln in body.splitlines() if ln.strip()), "")
        if not is_html and (first.startswith("ref:") or bool(_GIT_SHA_RE.match(first))):
            return True, "exposed_git_head", "critical", _redact(f"HTTP {status} on /.git/HEAD: {first[:140]}")
        return False, "exposed_git_head", "critical", "FALSE_POSITIVE: missing Git ref: signature"

    if rel_path == "/.env":
        if not is_html:
            env_lines = [ln.strip() for ln in body.splitlines() if _ENV_LINE_RE.match(ln)]
            if env_lines:
                redacted = "; ".join(_redact(ln) for ln in env_lines[:5])
                return True, "exposed_env", "critical", f"HTTP {status} on /.env: {redacted[:200]}"
        return False, "exposed_env", "critical", "FALSE_POSITIVE: no KEY=VALUE .env signature"

    if rel_path == "/swagger.json":
        try:
            doc = json.loads(body)
        except json.JSONDecodeError:
            doc = None
        if isinstance(doc, dict) and any(k in doc for k in ("openapi", "swagger", "paths")):
            return True, "exposed_swagger", "medium", f"HTTP {status} on /swagger.json: OpenAPI/Swagger schema exposed"
        return False, "exposed_swagger", "medium", "FALSE_POSITIVE: not valid OpenAPI/Swagger JSON"

    if rel_path == "/admin":
        low = body.lower()
        markers = ("admin", "dashboard", "sign in", "login", "django", "console", "panel")
        if body.strip() and (any(m in low for m in markers) or not is_html):
            return True, "exposed_admin", "medium", _redact(f"HTTP {status} on /admin: {_WS_RE.sub(' ', body[:160])}")
        return False, "exposed_admin", "medium", "FALSE_POSITIVE: no distinct admin signature"

    return True, "sensitive_endpoint_exposure", "medium", _redact(f"HTTP {status} on {rel_path}: {body[:160]}")


def run_probe(target: str, profile: dict, out_path: Path) -> int:
    angle = profile.get("angle", profile)
    paths = angle.get("paths") or DEFAULT_PATHS
    methods = angle.get("methods") or ["GET"]
    headers = {"User-Agent": "FrugalProbe/1.1"}
    headers.update(angle.get("headers") or {})
    max_rps = float(angle.get("max_rps") or 5.0)
    min_interval = 1.0 / max(max_rps, 0.1)
    jitter_ms = angle.get("jitter_ms") or [0, 100]
    timeout_s = float(angle.get("timeout_s") or 10.0)
    max_duration_s = float(angle.get("max_duration_s") or 60.0)

    events: list[dict] = []
    started = time.monotonic()
    base = target.rstrip("/") + "/"

    # Capture randomized soft-404 control baseline once
    ctrl_tok = f"{uuid.uuid4().hex}-frugal-check"
    ctrl_status, ctrl_ms, ctrl_body, ctrl_hdrs = _probe_url(urljoin(base, ctrl_tok), "GET", headers, timeout_s)
    ctrl_ct = _norm_ct(ctrl_hdrs)
    baseline = {
        "status": ctrl_status,
        "ct": ctrl_ct,
        "len": len(ctrl_body),
        "hash": _body_hash(ctrl_body, ctrl_tok),
        "is_html": ctrl_ct == "text/html" or bool(_HTML_RE.search(ctrl_body)),
    }
    events.append({
        "type": "health",
        "url": urljoin(base, ctrl_tok),
        "method": "GET",
        "status_code": ctrl_status,
        "latency_ms": ctrl_ms,
    })

    for rel_path in paths:
        for method in methods:
            if (time.monotonic() - started) >= max_duration_s:
                break
            url = urljoin(base, rel_path.lstrip("/"))
            status, latency_ms, body, resp_headers = _probe_url(url, method, headers, timeout_s)
            ct = _norm_ct(resp_headers)
            events.append({
                "type": "health",
                "url": url,
                "method": method,
                "status_code": status,
                "latency_ms": latency_ms,
            })

            if status == 0:
                events.append({
                    "type": "friction",
                    "friction_type": "inconclusive_signal",
                    "location": url,
                    "status_code": 0,
                    "evidence_summary": f"Connection error on {method} {url}: {body[:200]}",
                    "suggested_upgrade_kind": "tool_profile",
                })
            elif status == 429:
                events.append({
                    "type": "friction",
                    "friction_type": "rate_limited",
                    "location": url,
                    "status_code": 429,
                    "evidence_summary": f"HTTP 429 rate-limited on {method} {url} (Retry-After={resp_headers.get('Retry-After', '-')})",
                    "suggested_upgrade_kind": "tool_profile",
                })
            elif status == 403:
                events.append({
                    "type": "friction",
                    "friction_type": "waf_blocked",
                    "location": url,
                    "status_code": 403,
                    "evidence_summary": f"HTTP 403 blocked on {method} {url}",
                    "suggested_upgrade_kind": "tool_profile",
                })
            elif status == 401:
                events.append({
                    "type": "friction",
                    "friction_type": "auth_barrier",
                    "location": url,
                    "status_code": 401,
                    "evidence_summary": f"HTTP 401 auth required on {method} {url} (WWW-Authenticate={resp_headers.get('WWW-Authenticate', '-')})",
                    "suggested_upgrade_kind": "probe_script",
                })
            elif 200 <= status < 300:
                if rel_path == "/" or not _is_soft404(status, ct, body, rel_path, baseline):
                    events.append({
                        "type": "surface",
                        "url": url,
                        "path": rel_path,
                        "status_code": status,
                    })
                if rel_path in SENSITIVE_PATHS:
                    confirmed, rule_id, sev, detail = _verify_sensitive(rel_path, status, ct, body, baseline)
                    if confirmed:
                        events.append({
                            "type": "finding",
                            "vuln_class": rule_id,
                            "title": f"Sensitive endpoint accessible ({rel_path})",
                            "severity": sev,
                            "location": url,
                            "affected_paths": [rel_path],
                            "tool_id": "http_endpoint_enum",
                            "verdict": "CONFIRMED",
                            "evidence": {"snippet": detail, "artifact": str(out_path)},
                            "remediation": f"Restrict public access to {rel_path} at the reverse proxy or application layer.",
                        })

            extra_jitter = random.uniform(jitter_ms[0], jitter_ms[1]) / 1000.0 if len(jitter_ms) == 2 else 0.0
            sleep_s = max(min_interval, extra_jitter)
            if sleep_s > 0:
                time.sleep(min(sleep_s, 1.0))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(json.dumps(e) for e in events) + ("\n" if events else ""))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Frugal HTTP endpoint enumeration probe.")
    parser.add_argument("--target", required=True, help="Target http:// or https:// URL.")
    parser.add_argument("--profile", default=None, help="JSON profile path or inline JSON.")
    parser.add_argument("--out", required=True, type=Path, help="Output JSONL path.")
    args = parser.parse_args(argv)
    profile = _load_profile(args.profile)
    return run_probe(args.target, profile, args.out)


if __name__ == "__main__":
    sys.exit(main())
