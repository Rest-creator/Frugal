"""True-Positive Verification, Secret Redaction, and Single-Rule Re-Verification (Frugal).

Eliminates false positives on SPA catch-all / soft-404 web apps by:
1. Requesting a randomized non-existent control path (`/<uuid>-frugal-check`) once per
   target to establish the baseline soft-404 status code, Content-Type, and normalized
   body length/hash.
2. Comparing every sensitive-path candidate (`/.env`, `/.git/HEAD`, `/swagger.json`, `/admin`)
   against the baseline AND validating structural signatures before marking CONFIRMED.
3. Redacting any secret values (`.env` values, Bearer/JWT/API tokens, Authorization headers)
   before they ever touch logs, `incidents.jsonl`, terminal output, or `security_report.md`.
4. Providing fast single-rule re-verification (`verify_single_incident`) for `frugal verify`.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import subprocess  # noqa: E402

import config  # noqa: E402
import scope  # noqa: E402
from tools import registry as tools_registry  # noqa: E402

USER_AGENT = "FrugalVerify/1.0"
MAX_BODY_BYTES = 16384

SENSITIVE_PATH_SPECS: dict[str, dict[str, str]] = {
    "/.env": {
        "rule_id": "exposed_env",
        "severity": "critical",
        "title": "Exposed environment file (/.env)",
        "remediation": (
            "Block dotfile access at the reverse proxy (e.g. Nginx `location ~ /\\.(?!well-known) { deny all; return 404; }`), "
            "remove `.env` from the webroot/image, and rotate all exposed secrets immediately."
        ),
    },
    "/.git/HEAD": {
        "rule_id": "exposed_git_head",
        "severity": "critical",
        "title": "Exposed Git repository metadata (/.git/HEAD)",
        "remediation": (
            "Block `/.git` at the edge reverse proxy (`return 404`), remove `.git/` from deployment artifacts, "
            "and audit commit history for leaked credentials."
        ),
    },
    "/swagger.json": {
        "rule_id": "exposed_swagger",
        "severity": "medium",
        "title": "Public OpenAPI / Swagger schema (/swagger.json)",
        "remediation": (
            "Disable public Swagger/OpenAPI JSON endpoints in production or gate them behind authentication/VPN."
        ),
    },
    "/admin": {
        "rule_id": "exposed_admin",
        "severity": "medium",
        "title": "Publicly accessible admin interface (/admin)",
        "remediation": (
            "Require strong authentication/RBAC and IP allowlisting or VPN access for `/admin`."
        ),
    },
}

DEFAULT_HEADER_ROUTES = ["/", "/robots.txt", "/health", "/api"]

# Secret redaction patterns — always applied before logging or persisting snippets
_ENV_ASSIGN_RE = re.compile(r"^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]{1,63}\s*=\s*)(.+)$", re.MULTILINE)
_AUTH_HEADER_RE = re.compile(r"(?i)\b(authorization|cookie|set-cookie|x-api-key|x-auth-token)\s*:\s*[^\r\n]+")
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{16,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{12,})\b"
)
_JSON_SECRET_RE = re.compile(
    r'(?i)("(?:password|passwd|secret|token|api_?key|private_?key|client_?secret|access_?token|dsn|connection_?string)"\s*:\s*)"[^"]*"'
)
_ENV_LINE_CHECK_RE = re.compile(r"^\s*(?:export\s+)?[A-Z][A-Z0-9_]{1,63}\s*=\s*\S+")
_GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_HTML_SIGN_RE = re.compile(r"(?i)^\s*(?:<!doctype\s+html|<html\b|<head\b|<body\b)")
_WS_RE = re.compile(r"\s+")


@dataclass
class HttpResponse:
    url: str
    status_code: int
    headers: dict[str, str]
    content_type: str
    body: str
    latency_ms: int
    error: str | None = None


@dataclass
class Soft404Baseline:
    target_url: str
    probe_path: str
    status_code: int
    content_type: str
    body_length: int
    body_hash: str
    is_html: bool
    root_body_hash: str = ""
    root_body_length: int = 0
    root_status_code: int = 0


FetcherFn = Callable[[str, str, dict[str, str] | None, float], HttpResponse]


def redact_secrets(text: str) -> str:
    """Redact `.env` values, credentials, headers, JWTs, and API tokens immediately."""
    if not text:
        return ""
    out = _ENV_ASSIGN_RE.sub(r"\1[REDACTED]", text)
    out = _AUTH_HEADER_RE.sub(r"\1: [REDACTED]", out)
    out = _BEARER_RE.sub(r"\1 [REDACTED]", out)
    out = _JWT_RE.sub("[REDACTED_JWT]", out)
    out = _TOKEN_PREFIX_RE.sub("[REDACTED_TOKEN]", out)
    out = _JSON_SECRET_RE.sub(r'\1"[REDACTED]"', out)
    return out


def _clean_content_type(raw: str | None) -> str:
    if not raw:
        return ""
    return raw.split(";", 1)[0].strip().lower()


def _normalize_headers(raw_headers: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if not raw_headers:
        return out
    items = raw_headers.items() if hasattr(raw_headers, "items") else []
    for k, v in items:
        out[str(k).strip().lower()] = str(v).strip()
    return out


def normalize_body_for_hash(body: str, *strip_tokens: str) -> str:
    """Normalize body text for stable soft-404 comparison."""
    cleaned = body or ""
    for tok in strip_tokens:
        if tok:
            cleaned = cleaned.replace(tok, "")
            cleaned = cleaned.replace(tok.lstrip("/"), "")
    cleaned = _WS_RE.sub(" ", cleaned).strip()
    return cleaned


def body_digest(body: str, *strip_tokens: str) -> str:
    norm = normalize_body_for_hash(body, *strip_tokens)
    if not norm:
        return ""
    return hashlib.sha256(norm.encode("utf-8", errors="replace")).hexdigest()


def default_fetch(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout_s: float = 10.0,
) -> HttpResponse:
    """Stdlib HTTP fetcher returning normalized headers, content_type, body, and latency."""
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, method=method, headers=req_headers)
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw_body = resp.read(MAX_BODY_BYTES).decode("utf-8", errors="replace")
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            hdrs = _normalize_headers(resp.headers)
            return HttpResponse(
                url=url,
                status_code=int(resp.status),
                headers=hdrs,
                content_type=_clean_content_type(hdrs.get("content-type")),
                body=raw_body,
                latency_ms=elapsed_ms,
                error=None,
            )
    except urllib.error.HTTPError as err:
        raw_body = err.read(MAX_BODY_BYTES).decode("utf-8", errors="replace") if err.fp else ""
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        hdrs = _normalize_headers(err.headers)
        return HttpResponse(
            url=url,
            status_code=int(err.code),
            headers=hdrs,
            content_type=_clean_content_type(hdrs.get("content-type")),
            body=raw_body,
            latency_ms=elapsed_ms,
            error=None,
        )
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return HttpResponse(
            url=url,
            status_code=0,
            headers={},
            content_type="",
            body="",
            latency_ms=elapsed_ms,
            error=str(exc),
        )


def _target_origin(target_url: str) -> str:
    parsed = urlparse(target_url.strip())
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return target_url.strip().rstrip("/")


def capture_soft404_baseline(
    target_url: str,
    *,
    fetcher: FetcherFn | None = None,
    timeout_s: float = 10.0,
    headers: dict[str, str] | None = None,
    root_response: HttpResponse | None = None,
) -> Soft404Baseline:
    """Request a randomized non-existent path once to fingerprint soft-404 / SPA fallbacks."""
    fetch = fetcher or default_fetch
    origin = _target_origin(target_url)
    token = f"{uuid.uuid4().hex}-frugal-check"
    probe_path = f"/{token}"
    probe_url = urljoin(origin + "/", token)
    resp = fetch(probe_url, "GET", headers, timeout_s)
    is_html = resp.content_type == "text/html" or bool(_HTML_SIGN_RE.search(resp.body or ""))
    b_hash = body_digest(resp.body, probe_path, token)

    root_hash = ""
    root_len = 0
    root_status = 0
    if root_response is not None:
        root_hash = body_digest(root_response.body)
        root_len = len(root_response.body or "")
        root_status = root_response.status_code

    return Soft404Baseline(
        target_url=origin,
        probe_path=probe_path,
        status_code=resp.status_code,
        content_type=resp.content_type,
        body_length=len(resp.body or ""),
        body_hash=b_hash,
        is_html=is_html,
        root_body_hash=root_hash,
        root_body_length=root_len,
        root_status_code=root_status,
    )


def matches_soft404_baseline(resp: HttpResponse, path: str, baseline: Soft404Baseline) -> bool:
    """Return True when `resp` matches the captured soft-404 / SPA catch-all baseline."""
    if baseline.status_code == 0 or baseline.status_code >= 400:
        return False
    if resp.status_code != baseline.status_code:
        return False

    resp_hash = body_digest(resp.body, path)
    if resp_hash and baseline.body_hash and resp_hash == baseline.body_hash:
        return True

    same_ct = bool(resp.content_type and resp.content_type == baseline.content_type)
    resp_is_html = resp.content_type == "text/html" or bool(_HTML_SIGN_RE.search(resp.body or ""))
    if baseline.body_length >= 256:
        tol = max(64, int(baseline.body_length * 0.05))
        similar_len = abs(len(resp.body or "") - baseline.body_length) <= tol
    else:
        similar_len = False

    if same_ct and similar_len and (baseline.is_html or resp_is_html):
        return True

    return False


def _matches_root_spa_shell(resp: HttpResponse, path: str, baseline: Soft404Baseline) -> bool:
    if not baseline.root_body_hash or baseline.root_status_code != resp.status_code:
        return False
    resp_hash = body_digest(resp.body, path)
    if resp_hash == baseline.root_body_hash:
        return True
    resp_is_html = resp.content_type == "text/html" or bool(_HTML_SIGN_RE.search(resp.body or ""))
    if resp_is_html and baseline.root_body_length >= 512:
        tol = max(64, int(baseline.root_body_length * 0.05))
        if abs(len(resp.body or "") - baseline.root_body_length) <= tol:
            return True
    return False


def verify_sensitive_path(
    target_url: str,
    path: str,
    baseline: Soft404Baseline,
    *,
    fetcher: FetcherFn | None = None,
    timeout_s: float = 10.0,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Verify whether a sensitive path is genuinely exposed (`CONFIRMED`) or a `FALSE_POSITIVE`."""
    fetch = fetcher or default_fetch
    origin = _target_origin(target_url)
    norm_path = path if path.startswith("/") else f"/{path}"
    spec = SENSITIVE_PATH_SPECS.get(norm_path, {
        "rule_id": "sensitive_endpoint_exposure",
        "severity": "medium",
        "title": f"Sensitive endpoint accessible ({norm_path})",
        "remediation": f"Restrict public access to `{norm_path}` at the reverse proxy or application layer.",
    })
    url = urljoin(origin + "/", norm_path.lstrip("/"))
    resp = fetch(url, "GET", headers, timeout_s)

    base_result: dict[str, Any] = {
        "path": norm_path,
        "url": url,
        "rule_id": spec["rule_id"],
        "vuln_class": spec["rule_id"],
        "severity": spec["severity"],
        "title": spec["title"],
        "remediation": spec["remediation"],
        "status_code": resp.status_code,
        "content_type": resp.content_type,
        "body_length": len(resp.body or ""),
        "latency_ms": resp.latency_ms,
        "verdict": "PASS",
        "reason": "",
        "evidence_snippet": "",
    }

    if resp.status_code == 0:
        base_result["reason"] = f"Connection error: {resp.error or 'unreachable'}"
        base_result["evidence_snippet"] = f"Connection error on GET {norm_path}: {(resp.error or '')[:140]}"
        return base_result

    if resp.status_code >= 400 or (300 <= resp.status_code < 400):
        base_result["reason"] = f"HTTP {resp.status_code} (not publicly exposed)"
        base_result["evidence_snippet"] = f"HTTP {resp.status_code} on GET {norm_path}"
        return base_result

    # 2xx response — check soft-404 baseline first
    if matches_soft404_baseline(resp, norm_path, baseline):
        base_result["verdict"] = "FALSE_POSITIVE"
        base_result["reason"] = "matches soft-404 baseline"
        base_result["evidence_snippet"] = (
            f"HTTP {resp.status_code} ({resp.content_type or 'unknown'}, {len(resp.body)}B) "
            f"matches soft-404 baseline {baseline.probe_path} "
            f"(HTTP {baseline.status_code}, {baseline.content_type or 'unknown'}, {baseline.body_length}B)"
        )
        return base_result

    body = resp.body or ""
    is_html = resp.content_type == "text/html" or bool(_HTML_SIGN_RE.search(body))

    if norm_path == "/.git/HEAD":
        first_line = next((ln.strip() for ln in body.splitlines() if ln.strip()), "")
        if not is_html and (first_line.startswith("ref:") or bool(_GIT_SHA_RE.match(first_line))):
            base_result["verdict"] = "CONFIRMED"
            base_result["reason"] = "valid Git HEAD ref signature"
            base_result["evidence_snippet"] = redact_secrets(f"HTTP {resp.status_code} on GET {norm_path}: {first_line[:160]}")
        else:
            base_result["verdict"] = "FALSE_POSITIVE"
            base_result["reason"] = "missing Git HEAD ref: signature"
            base_result["evidence_snippet"] = (
                f"HTTP {resp.status_code} ({resp.content_type or 'unknown'}) lacks `ref:` Git HEAD signature"
            )
        return base_result

    if norm_path == "/.env":
        if is_html:
            base_result["verdict"] = "FALSE_POSITIVE"
            base_result["reason"] = "HTML response, not a .env file"
            base_result["evidence_snippet"] = f"HTTP {resp.status_code} returned HTML instead of KEY=VALUE .env content"
            return base_result
        matched_lines = [ln.strip() for ln in body.splitlines() if _ENV_LINE_CHECK_RE.match(ln)]
        if matched_lines:
            redacted_preview = "; ".join(redact_secrets(ln) for ln in matched_lines[:5])
            base_result["verdict"] = "CONFIRMED"
            base_result["reason"] = f"verified .env KEY=VALUE structure ({len(matched_lines)} key(s), values redacted)"
            base_result["evidence_snippet"] = f"HTTP {resp.status_code} on GET {norm_path}: {redacted_preview[:240]}"
        else:
            base_result["verdict"] = "FALSE_POSITIVE"
            base_result["reason"] = "no KEY=VALUE .env signature found"
            base_result["evidence_snippet"] = f"HTTP {resp.status_code} ({resp.content_type or 'unknown'}) has no KEY=VALUE lines"
        return base_result

    if norm_path == "/swagger.json":
        try:
            doc = json.loads(body)
        except json.JSONDecodeError:
            doc = None
        if isinstance(doc, dict) and any(k in doc for k in ("openapi", "swagger", "paths")):
            spec_ver = doc.get("openapi") or doc.get("swagger") or "unknown"
            path_count = len(doc.get("paths") or {}) if isinstance(doc.get("paths"), dict) else 0
            title = str((doc.get("info") or {}).get("title", "")) if isinstance(doc.get("info"), dict) else ""
            base_result["verdict"] = "CONFIRMED"
            base_result["reason"] = f"valid OpenAPI/Swagger JSON (version={spec_ver}, paths={path_count})"
            base_result["evidence_snippet"] = redact_secrets(
                f"HTTP {resp.status_code} on GET {norm_path}: OpenAPI/Swagger {spec_ver} "
                f"{f'({title}) ' if title else ''}exposing {path_count} path(s)"
            )
        else:
            base_result["verdict"] = "FALSE_POSITIVE"
            base_result["reason"] = "not a valid OpenAPI/Swagger JSON document"
            base_result["evidence_snippet"] = f"HTTP {resp.status_code} ({resp.content_type or 'unknown'}) is not valid OpenAPI/Swagger JSON"
        return base_result

    if norm_path == "/admin":
        if _matches_root_spa_shell(resp, norm_path, baseline):
            base_result["verdict"] = "FALSE_POSITIVE"
            base_result["reason"] = "matches soft-404 / root SPA shell"
            base_result["evidence_snippet"] = f"HTTP {resp.status_code} on GET {norm_path} returned the generic SPA HTML shell"
            return base_result
        low = body.lower()
        admin_markers = ("admin", "dashboard", "sign in", "login", "django", "grafana", "kibana", "console", "panel")
        if body.strip() and (any(m in low for m in admin_markers) or not is_html):
            preview = redact_secrets(_WS_RE.sub(" ", body[:180]).strip())
            base_result["verdict"] = "CONFIRMED"
            base_result["reason"] = "distinct non-fallback admin surface returned HTTP 2xx"
            base_result["evidence_snippet"] = f"HTTP {resp.status_code} on GET {norm_path} ({resp.content_type or 'unknown'}): {preview}"
        else:
            base_result["verdict"] = "FALSE_POSITIVE"
            base_result["reason"] = "no distinct admin surface signature"
            base_result["evidence_snippet"] = f"HTTP {resp.status_code} on GET {norm_path} lacks admin surface markers"
        return base_result

    # Any other sensitive path that differed from soft-404 baseline
    preview = redact_secrets(_WS_RE.sub(" ", body[:180]).strip())
    base_result["verdict"] = "CONFIRMED"
    base_result["reason"] = "distinct non-baseline HTTP 2xx response"
    base_result["evidence_snippet"] = f"HTTP {resp.status_code} on GET {norm_path}: {preview}"
    return base_result


def _check_headers_for_response(resp: HttpResponse, path: str, is_https: bool) -> list[dict[str, Any]]:
    """Inspect HTTP security headers on one live response."""
    if resp.status_code == 0:
        return []
    hdrs = resp.headers
    issues: list[dict[str, Any]] = []

    if is_https and "strict-transport-security" not in hdrs:
        issues.append({
            "rule_id": "missing_hsts",
            "vuln_class": "missing_hsts",
            "severity": "medium",
            "title": "Missing Strict-Transport-Security (HSTS) header",
            "path": path,
            "evidence": f"HTTP {resp.status_code} on {path} omitted Strict-Transport-Security header",
            "remediation": (
                'Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` on all HTTPS responses.'
            ),
        })

    if hdrs.get("x-content-type-options", "").lower() != "nosniff":
        issues.append({
            "rule_id": "missing_nosniff",
            "vuln_class": "missing_nosniff",
            "severity": "low",
            "title": "Missing X-Content-Type-Options: nosniff header",
            "path": path,
            "evidence": f"HTTP {resp.status_code} on {path} omitted X-Content-Type-Options: nosniff",
            "remediation": "Add `X-Content-Type-Options: nosniff` globally on all HTTP responses.",
        })

    csp = hdrs.get("content-security-policy", "")
    if not csp:
        issues.append({
            "rule_id": "missing_csp",
            "vuln_class": "missing_csp",
            "severity": "medium",
            "title": "Missing Content-Security-Policy header",
            "path": path,
            "evidence": f"HTTP {resp.status_code} on {path} omitted Content-Security-Policy header",
            "remediation": (
                "Add a `Content-Security-Policy` header (start with `default-src 'self'; object-src 'none'; "
                "base-uri 'self'; frame-ancestors 'self';` and allowlist required origins)."
            ),
        })

    xfo = hdrs.get("x-frame-options", "")
    if not xfo and "frame-ancestors" not in csp.lower():
        issues.append({
            "rule_id": "missing_x_frame_options",
            "vuln_class": "missing_x_frame_options",
            "severity": "low",
            "title": "Missing clickjacking protection (X-Frame-Options / CSP frame-ancestors)",
            "path": path,
            "evidence": f"HTTP {resp.status_code} on {path} omitted X-Frame-Options and CSP frame-ancestors",
            "remediation": "Add `X-Frame-Options: DENY` (or `SAMEORIGIN`) and CSP `frame-ancestors 'self'`.",
        })

    return issues


def _check_cors(
    origin_url: str,
    path: str = "/",
    *,
    fetcher: FetcherFn | None = None,
    timeout_s: float = 10.0,
) -> dict[str, Any] | None:
    fetch = fetcher or default_fetch
    probe_origin = "https://evil.example"
    url = urljoin(origin_url + "/", path.lstrip("/"))
    resp = fetch(url, "GET", {"Origin": probe_origin}, timeout_s)
    if resp.status_code == 0:
        return None
    acao = resp.headers.get("access-control-allow-origin", "").strip()
    acac = resp.headers.get("access-control-allow-credentials", "").strip().lower()
    if acao == probe_origin and acac == "true":
        return {
            "rule_id": "cors_origin_reflection",
            "vuln_class": "cors_origin_reflection",
            "severity": "high",
            "title": "Arbitrary CORS Origin reflection with credentials",
            "path": path,
            "evidence": f"GET {path} with Origin: {probe_origin} returned ACAO={acao}, ACAC={acac}",
            "remediation": "Replace arbitrary Origin reflection with a strict allowlist of trusted origins.",
            "latency_ms": resp.latency_ms,
        }
    if acao == "*" and acac == "true":
        return {
            "rule_id": "cors_wildcard_credentials",
            "vuln_class": "cors_wildcard_credentials",
            "severity": "high",
            "title": "Wildcard CORS combined with Allow-Credentials",
            "path": path,
            "evidence": f"GET {path} returned Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true",
            "remediation": "Use an explicit origin allowlist whenever Access-Control-Allow-Credentials is true.",
            "latency_ms": resp.latency_ms,
        }
    return None


def run_verified_url_scan(
    target_url: str,
    *,
    scope_policy: dict | None = None,
    scope_path: Path = config.SCOPE_FILE,
    fetcher: FetcherFn | None = None,
    timeout_s: float = 10.0,
    header_routes: list[str] | None = None,
    sensitive_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Run an in-scope, soft-404-verified web security scan against `target_url`.

    Returns deduplicated CONFIRMED findings (with `affected_paths` lists) and
    explicitly classified FALSE_POSITIVE findings so callers can inspect or suppress them.
    """
    active_policy = scope_policy if scope_policy is not None else scope.load_scope(scope_path)
    allowed, reason = scope.validate_target(target_url, policy=active_policy, scope_path=scope_path)
    if not allowed:
        return {
            "ok": False,
            "blocked": True,
            "error": f"SCOPE BLOCKED: {reason}",
            "target": target_url,
            "baseline": None,
            "confirmed": [],
            "false_positives": [],
            "passed_checks": [],
            "latencies_ms": [],
        }

    fetch = fetcher or default_fetch
    origin = _target_origin(target_url)
    is_https = origin.lower().startswith("https://")
    latencies: list[int] = []

    # 1. Fetch root `/` and capture soft-404 baseline ONCE
    root_resp = fetch(origin + "/", "GET", None, timeout_s)
    if root_resp.latency_ms:
        latencies.append(root_resp.latency_ms)
    if root_resp.status_code == 0:
        return {
            "ok": False,
            "blocked": False,
            "error": f"Target unreachable ({origin}): {root_resp.error or 'connection failed'}",
            "target": origin,
            "baseline": None,
            "confirmed": [],
            "false_positives": [],
            "passed_checks": [],
            "latencies_ms": latencies,
        }

    baseline = capture_soft404_baseline(
        origin,
        fetcher=fetch,
        timeout_s=timeout_s,
        root_response=root_resp,
    )

    # 2. Check security headers on `/` and distinct live routes, collapsing into 1 finding per (rule_id, severity)
    routes_to_check = list(header_routes or DEFAULT_HEADER_ROUTES)
    grouped_header_findings: dict[tuple[str, str], dict[str, Any]] = {}
    checked_header_routes: list[str] = []

    for r_path in routes_to_check:
        norm_p = r_path if r_path.startswith("/") else f"/{r_path}"
        if norm_p == "/":
            resp = root_resp
        else:
            resp = fetch(urljoin(origin + "/", norm_p.lstrip("/")), "GET", None, timeout_s)
            if resp.latency_ms:
                latencies.append(resp.latency_ms)
            if resp.status_code == 0:
                continue
            # Include route in header audit if it responded with an HTTP status (even 404/200 headers matter)
        checked_header_routes.append(norm_p)
        for issue in _check_headers_for_response(resp, norm_p, is_https=is_https):
            key = (issue["rule_id"], issue["severity"])
            if key not in grouped_header_findings:
                grouped_header_findings[key] = {
                    "vuln_class": issue["vuln_class"],
                    "rule_id": issue["rule_id"],
                    "severity": issue["severity"],
                    "title": issue["title"],
                    "location": urljoin(origin + "/", norm_p.lstrip("/")),
                    "affected_paths": [norm_p],
                    "tool_id": "frugal-verify",
                    "verdict": "CONFIRMED",
                    "evidence": {"snippet": redact_secrets(issue["evidence"]), "artifact": None},
                    "remediation": issue["remediation"],
                }
            else:
                entry = grouped_header_findings[key]
                if norm_p not in entry["affected_paths"]:
                    entry["affected_paths"].append(norm_p)

    # 3. Check CORS misconfiguration on `/`
    cors_issue = _check_cors(origin, "/", fetcher=fetch, timeout_s=timeout_s)
    if cors_issue:
        if cors_issue.get("latency_ms"):
            latencies.append(int(cors_issue["latency_ms"]))
        key = (cors_issue["rule_id"], cors_issue["severity"])
        grouped_header_findings[key] = {
            "vuln_class": cors_issue["vuln_class"],
            "rule_id": cors_issue["rule_id"],
            "severity": cors_issue["severity"],
            "title": cors_issue["title"],
            "location": origin + "/",
            "affected_paths": ["/"],
            "tool_id": "frugal-verify",
            "verdict": "CONFIRMED",
            "evidence": {"snippet": redact_secrets(cors_issue["evidence"]), "artifact": None},
            "remediation": cors_issue["remediation"],
        }

    confirmed: list[dict[str, Any]] = list(grouped_header_findings.values())
    false_positives: list[dict[str, Any]] = []
    passed_checks: list[dict[str, Any]] = []

    # 4. Verify sensitive paths with soft-404 baseline + structural signatures + redaction
    paths_to_probe = list(sensitive_paths or list(SENSITIVE_PATH_SPECS.keys()))
    for spath in paths_to_probe:
        vres = verify_sensitive_path(origin, spath, baseline, fetcher=fetch, timeout_s=timeout_s)
        if vres.get("latency_ms"):
            latencies.append(int(vres["latency_ms"]))
        if vres["verdict"] == "CONFIRMED":
            confirmed.append({
                "vuln_class": vres["rule_id"],
                "rule_id": vres["rule_id"],
                "severity": vres["severity"],
                "title": vres["title"],
                "location": vres["url"],
                "affected_paths": [vres["path"]],
                "tool_id": "frugal-verify",
                "verdict": "CONFIRMED",
                "reason": vres["reason"],
                "evidence": {"snippet": redact_secrets(vres["evidence_snippet"]), "artifact": None},
                "remediation": vres["remediation"],
            })
        elif vres["verdict"] == "FALSE_POSITIVE":
            false_positives.append(vres)
        else:
            passed_checks.append(vres)

    return {
        "ok": True,
        "blocked": False,
        "error": None,
        "target": origin,
        "baseline": {
            "probe_path": baseline.probe_path,
            "status_code": baseline.status_code,
            "content_type": baseline.content_type,
            "body_length": baseline.body_length,
            "body_hash": baseline.body_hash[:16],
            "is_html": baseline.is_html,
        },
        "checked_header_routes": checked_header_routes,
        "confirmed": confirmed,
        "false_positives": false_positives,
        "passed_checks": passed_checks,
        "latencies_ms": latencies,
    }


def _extract_paths_for_incident(incident: dict[str, Any]) -> list[str]:
    paths: list[str] = []
    raw_paths = incident.get("affected_paths")
    if isinstance(raw_paths, list):
        for p in raw_paths:
            ps = str(p).strip()
            if not ps:
                continue
            if "://" in ps:
                ps = urlparse(ps).path or "/"
            if not ps.startswith("/"):
                ps = "/" + ps
            if ps not in paths:
                paths.append(ps)
    loc = str(incident.get("location") or "").strip()
    if loc and not paths:
        if "://" in loc:
            p = urlparse(loc).path or "/"
        else:
            p = loc if loc.startswith("/") else "/"
        paths.append(p)
    return paths or ["/"]


def _looks_like_path_target(target: str) -> bool:
    """A codebase target is a filesystem path, never an http(s) URL."""
    t = target.strip()
    return bool(t) and not t.lower().startswith(("http://", "https://")) and t.startswith(("/", "~", "./"))


def _verify_codebase_incident(
    incident: dict[str, Any],
    *,
    scope_path: Path = config.SCOPE_FILE,
    timeout_s: int = 180,
) -> dict[str, Any]:
    """Re-run the incident's tool against its codebase target and report whether
    the exact finding still appears.

    The finding's signature is the cleaned `ALERT:` line it was created from
    (stored verbatim as the incident title), so a re-scan that still emits the
    same line means STILL OPEN; its absence means FIXED. Path scope is checked
    with `validate_path` (not the network `validate_target`)."""
    target = str(incident.get("target") or "").strip()
    allowed, reason = scope.validate_path(target, scope_path=scope_path)
    if not allowed:
        return {
            "ok": False, "blocked": True, "error": f"SCOPE BLOCKED: {reason}",
            "incident_id": incident.get("incident_id"), "target": target,
        }

    tool_id = str(incident.get("tool_id") or "").strip()
    if not tool_id:
        vc = str(incident.get("vuln_class") or "")
        tool_id = vc.split(":", 1)[0].strip() if ":" in vc else vc.strip()
    tool = tools_registry.get_tool(tool_id)
    if tool is None:
        return {
            "ok": False, "blocked": False,
            "error": f"No codebase verifier for tool_id '{tool_id or '?'}'.",
            "incident_id": incident.get("incident_id"), "target": target,
            "vuln_class": incident.get("vuln_class"),
        }

    exe, _kind = tool.resolve_executable_for_target(target)
    try:
        proc = subprocess.run(
            [sys.executable, str(exe), target],
            capture_output=True, text=True, timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        return {
            "ok": False, "blocked": False,
            "error": f"{tool_id} re-scan timed out after {timeout_s}s.",
            "incident_id": incident.get("incident_id"), "target": target,
        }

    signatures = {
        line.split("ALERT:", 1)[1].strip()[:160]
        for line in (proc.stdout or "").splitlines()
        if "ALERT:" in line
    }
    sig = str(incident.get("title") or "").strip()[:160]
    still_present = sig in signatures
    passed = not still_present  # "passed" == finding gone == remediated

    prev_status = str(incident.get("status") or "open").lower()
    new_status = "mitigated" if passed else "open"
    if prev_status == "open" and passed:
        transition = "FIXED"
    elif prev_status == "open" and not passed:
        transition = "STILL OPEN"
    elif prev_status == "mitigated" and not passed:
        transition = "REGRESSED"
    else:
        transition = "STILL MITIGATED"

    evidence = (
        f"Re-ran {tool_id} on {target}: finding no longer present "
        f"({len(signatures)} finding(s) now)."
        if passed else
        f"Re-ran {tool_id} on {target}: finding still present among "
        f"{len(signatures)} current finding(s)."
    )
    return {
        "ok": True, "blocked": False, "error": None,
        "incident_id": incident.get("incident_id"),
        "vuln_class": incident.get("vuln_class"),
        "severity": incident.get("severity", "medium"),
        "target": target,
        "passed": passed,
        "previous_status": prev_status,
        "new_status": new_status,
        "transition": transition,
        "checked_paths": [target],
        "failing_paths": [] if passed else [target],
        "evidence": redact_secrets(evidence),
        "latency_ms": 0,
    }


def verify_single_incident(
    incident: dict[str, Any],
    *,
    scope_policy: dict | None = None,
    scope_path: Path = config.SCOPE_FILE,
    fetcher: FetcherFn | None = None,
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Re-run ONLY the specific check for one incident against its target."""
    target = str(incident.get("target") or "").strip()
    if not target:
        return {"ok": False, "error": "Incident has no target URL."}

    # Codebase incidents (path targets) are verified by re-running their tool and
    # checking whether the exact finding still appears — the web verifier below
    # only speaks HTTP and validates network scope, which a path can never pass.
    if _looks_like_path_target(target):
        return _verify_codebase_incident(incident, scope_path=scope_path, timeout_s=180)

    active_policy = scope_policy if scope_policy is not None else scope.load_scope(scope_path)
    allowed, reason = scope.validate_target(target, policy=active_policy, scope_path=scope_path)
    if not allowed:
        return {
            "ok": False,
            "blocked": True,
            "error": f"SCOPE BLOCKED: {reason}",
            "incident_id": incident.get("incident_id"),
            "target": target,
        }

    fetch = fetcher or default_fetch
    origin = _target_origin(target)
    is_https = origin.lower().startswith("https://")
    vuln_class = str(incident.get("vuln_class") or "").strip().lower()
    paths = _extract_paths_for_incident(incident)
    prev_status = str(incident.get("status") or "open").lower()

    failing_paths: list[str] = []
    evidence_notes: list[str] = []
    latencies: list[int] = []

    if vuln_class in {"missing_hsts", "missing_nosniff", "missing_csp", "missing_x_frame_options"}:
        for p in paths:
            resp = fetch(urljoin(origin + "/", p.lstrip("/")), "GET", None, timeout_s)
            latencies.append(resp.latency_ms)
            if resp.status_code == 0:
                return {
                    "ok": False,
                    "blocked": False,
                    "error": f"Target unreachable on {p}: {resp.error or 'connection error'}",
                    "incident_id": incident.get("incident_id"),
                    "target": origin,
                }
            issues = _check_headers_for_response(resp, p, is_https=is_https)
            match = next((i for i in issues if i["rule_id"] == vuln_class), None)
            if match:
                failing_paths.append(p)
                evidence_notes.append(match["evidence"])
        passed = len(failing_paths) == 0
        evidence = (
            f"Verified PASS on {len(paths)} path(s): {', '.join(paths)}"
            if passed
            else "; ".join(evidence_notes[:4])
        )
    elif vuln_class in {"cors_origin_reflection", "cors_wildcard_credentials", "cors_wildcard"}:
        for p in paths:
            cors = _check_cors(origin, p, fetcher=fetch, timeout_s=timeout_s)
            if cors:
                failing_paths.append(p)
                evidence_notes.append(cors["evidence"])
        passed = len(failing_paths) == 0
        evidence = (
            f"Verified PASS: CORS does not reflect untrusted origins with credentials on {', '.join(paths)}"
            if passed
            else "; ".join(evidence_notes[:4])
        )
    elif vuln_class in {"exposed_env", "exposed_git_head", "exposed_swagger", "exposed_admin", "sensitive_endpoint_exposure"}:
        # Map rule to canonical path if paths only contains '/'
        default_rule_paths = {
            "exposed_env": ["/.env"],
            "exposed_git_head": ["/.git/HEAD"],
            "exposed_swagger": ["/swagger.json"],
            "exposed_admin": ["/admin"],
        }
        check_paths = default_rule_paths.get(vuln_class, paths) if paths == ["/"] else paths
        root_resp = fetch(origin + "/", "GET", None, timeout_s)
        baseline = capture_soft404_baseline(origin, fetcher=fetch, timeout_s=timeout_s, root_response=root_resp)
        for p in check_paths:
            vres = verify_sensitive_path(origin, p, baseline, fetcher=fetch, timeout_s=timeout_s)
            latencies.append(int(vres.get("latency_ms", 0)))
            if vres["verdict"] == "CONFIRMED":
                failing_paths.append(p)
                evidence_notes.append(vres["evidence_snippet"])
            else:
                evidence_notes.append(f"{p}: {vres['verdict']} ({vres['reason']})")
        passed = len(failing_paths) == 0
        evidence = (
            f"Verified PASS ({'; '.join(evidence_notes[:4])})"
            if passed
            else "; ".join(evidence_notes[:4])
        )
        paths = check_paths
    else:
        return {
            "ok": False,
            "blocked": False,
            "error": f"No automated single-rule verifier registered for vuln_class '{vuln_class}'.",
            "incident_id": incident.get("incident_id"),
            "target": origin,
            "vuln_class": vuln_class,
        }

    new_status = "mitigated" if passed else "open"
    if prev_status == "open" and passed:
        transition = "FIXED"
    elif prev_status == "open" and not passed:
        transition = "STILL OPEN"
    elif prev_status == "mitigated" and not passed:
        transition = "REGRESSED"
    else:
        transition = "STILL MITIGATED"

    return {
        "ok": True,
        "blocked": False,
        "error": None,
        "incident_id": incident.get("incident_id"),
        "vuln_class": vuln_class,
        "severity": incident.get("severity", "medium"),
        "target": origin,
        "passed": passed,
        "previous_status": prev_status,
        "new_status": new_status,
        "transition": transition,
        "checked_paths": paths,
        "failing_paths": failing_paths,
        "evidence": redact_secrets(evidence),
        "latency_ms": max(latencies) if latencies else 0,
    }
