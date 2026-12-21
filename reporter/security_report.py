"""Continuous, Agent-Ready Domain Markdown Security Report Generator (Frugal V1).

Produces a clean, deduplicated, patch-ready Markdown report at:
  `<report_dir>/<sanitized-domain>/security_report.md`

Structured so human engineers and coding agents (Claude Code, Cursor, Codex, etc.)
can feed the file straight into a patch workflow:
  1. Executive Summary & Metadata (domain, scan timestamp, scope, severity counts)
  2. Prioritized Patch Queue Table (`ID`, `Severity`, `Rule`, `Affected Paths`, `Status`)
  3. Detailed Findings (one deduplicated block per incident):
     - Sanitized/redacted evidence snippet
     - Root cause & impact
     - Concrete agent remediation steps
     - Single verification command (`frugal verify <INC-id>`)
"""
from __future__ import annotations

import re
import sys
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402
import scope  # noqa: E402
from orchestrator import probe_loop  # noqa: E402
from prober.verifier import redact_secrets  # noqa: E402
from reporter import incident_ledger  # noqa: E402

_SAFE_DOMAIN_RE = re.compile(r"[^a-zA-Z0-9._-]+")


def utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sanitize_domain(target_or_domain: str | None) -> str:
    """Extract a filesystem-safe domain folder name from any URL, host, or path."""
    raw = (target_or_domain or "").strip()
    if not raw:
        return "default"
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname or parsed.netloc or raw
    else:
        host = raw.split("/", 1)[0].split(":", 1)[0]
    cleaned = _SAFE_DOMAIN_RE.sub("_", host.strip().lower()).strip("._-")
    return cleaned or "default"


def _record_domain(rec: dict[str, Any]) -> str:
    return sanitize_domain(str(rec.get("target") or rec.get("location") or ""))


def domain_report_path(target_or_domain: str | None, report_dir: Path | None = None) -> Path:
    base = report_dir if report_dir is not None else config.REPORT_DIR
    return Path(base) / sanitize_domain(target_or_domain) / "security_report.md"


def _incident_paths(rec: dict[str, Any]) -> list[str]:
    paths: list[str] = []
    raw = rec.get("affected_paths")
    if isinstance(raw, list):
        for p in raw:
            ps = str(p).strip()
            if ps:
                if "://" in ps:
                    ps = urlparse(ps).path or "/"
                if not ps.startswith("/"):
                    ps = "/" + ps
                if ps not in paths:
                    paths.append(ps)
    if not paths:
        loc = str(rec.get("location") or "").strip()
        if "://" in loc:
            paths.append(urlparse(loc).path or "/")
        elif loc:
            paths.append(loc if loc.startswith("/") else f"/{loc}")
        else:
            paths.append("/")
    return paths


def _guidance_for_finding(vuln_class: str, target_origin: str, paths: list[str], sample_rec: dict[str, Any]) -> dict[str, str]:
    """Return concrete Root Cause, Agent Remediation Spec, and single Verification Check."""
    vc = vuln_class.lower().strip()
    first_path = paths[0] if paths else "/"
    primary_ep = urljoin(target_origin.rstrip("/") + "/", first_path.lstrip("/")) if target_origin else first_path
    custom_rem = str(sample_rec.get("remediation") or "").strip()

    if "hsts" in vc or "strict-transport-security" in vc:
        return {
            "repro_cmd": f"curl -sI {primary_ep}",
            "root_cause": (
                "HTTPS responses omit the `Strict-Transport-Security` (HSTS) header. "
                "Without HSTS, browsers may allow initial plain-HTTP requests that are vulnerable "
                "to SSL-stripping / man-in-the-middle downgrade attacks."
            ),
            "remediation_spec": (
                "- Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` at the edge reverse proxy "
                "(Nginx: `add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;`, "
                "Caddy: `header Strict-Transport-Security \"max-age=31536000; includeSubDomains\"`, or app middleware).\n"
                "- Ensure HTTP (`:80`) permanently redirects (`301`/`308`) to HTTPS (`:443`) before emitting HSTS.\n"
                "- **Do NOT break:** Confirm all subdomains serve valid TLS certificates before enabling `includeSubDomains` or `preload`; "
                "never emit HSTS on plain HTTP responses."
            ),
            "verify_cmd": f"curl -sI {primary_ep} | grep -i '^strict-transport-security:'",
        }

    if "csp" in vc or "content-security-policy" in vc:
        return {
            "repro_cmd": f"curl -sI {primary_ep}",
            "root_cause": (
                "HTTP responses omit `Content-Security-Policy`, increasing exposure to XSS script injection, "
                "unauthorized third-party asset loading, and clickjacking."
            ),
            "remediation_spec": (
                "- Add a baseline `Content-Security-Policy` header at the reverse proxy or response middleware:\n"
                "  `Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self';`\n"
                "- Roll out with `Content-Security-Policy-Report-Only` first if third-party scripts/fonts/APIs are used, then enforce.\n"
                "- **Do NOT break:** Explicitly allowlist legitimate API origins (`connect-src`) and font/CDN hosts (`script-src`, `style-src`, `font-src`)."
            ),
            "verify_cmd": f"curl -sI {primary_ep} | grep -i '^content-security-policy:'",
        }

    if vc in {"exposed_env", "exposed_git_head"} or ("sensitive_endpoint_exposure" in vc and any(p in ("/.env", "/.git/HEAD") or "/.git" in p for p in paths)):
        return {
            "repro_cmd": f"curl -sSi {primary_ep} | head -n 20",
            "root_cause": (
                f"Sensitive dotfile/repository path(s) ({', '.join(paths)}) returned verified sensitive content over HTTP 2xx. "
                "Public access to `.env` or `.git/` exposes secrets, API keys, database credentials, or source history."
            ),
            "remediation_spec": (
                "- Block dotfiles at the reverse proxy BEFORE any static handler or SPA fallback:\n"
                "  - **Nginx:** `location ~ /\\.(?!well-known) { deny all; return 404; }`\n"
                "  - **Caddy:** `@dotfiles path_regexp ^/\\.(?!well-known)` + `respond @dotfiles 404`\n"
                "- Remove `.env` / `.git/` from the webroot and container image, and rotate all exposed secrets immediately.\n"
                "- **Do NOT break:** Preserve `/.well-known/*` for ACME certificate renewals and security.txt."
            ),
            "verify_cmd": f"curl -s -o /dev/null -w '%{{http_code}}\\n' {primary_ep}  # expect 403 or 404",
        }

    if vc in {"exposed_swagger", "exposed_admin", "sensitive_endpoint_exposure"}:
        return {
            "repro_cmd": f"curl -sSi {primary_ep} | head -n 20",
            "root_cause": (
                f"Sensitive administrative or API documentation endpoint(s) ({', '.join(paths)}) returned verified HTTP 2xx content without authentication."
            ),
            "remediation_spec": (
                "- Gate `/admin` behind authentication/RBAC and VPN or IP allowlisting.\n"
                "- Disable public `/swagger.json` / OpenAPI documentation endpoints in production.\n"
                "- **Do NOT break:** Keep authenticated operator access and legitimate public API routes functional."
            ),
            "verify_cmd": f"curl -s -o /dev/null -w '%{{http_code}}\\n' {primary_ep}  # expect 401, 403, or 404",
        }

    if "cors" in vc:
        return {
            "repro_cmd": f"curl -sI -H 'Origin: https://evil.example' {primary_ep}",
            "root_cause": (
                "Cross-Origin Resource Sharing (CORS) reflects arbitrary origins or pairs wildcard `*` with "
                "`Access-Control-Allow-Credentials: true`, letting untrusted sites read authenticated responses."
            ),
            "remediation_spec": (
                "- Replace wildcard/reflected `Access-Control-Allow-Origin` with an explicit allowlist of trusted origins.\n"
                "- Never emit `Access-Control-Allow-Credentials: true` unless the request `Origin` matches the allowlist.\n"
                "- **Do NOT break:** Include all legitimate production/staging web origins and keep `Vary: Origin`."
            ),
            "verify_cmd": f"curl -sI -H 'Origin: https://evil.example' {primary_ep} | grep -i '^access-control-allow-'  # expect empty",
        }

    if "x_frame" in vc or "clickjack" in vc:
        return {
            "repro_cmd": f"curl -sI {primary_ep}",
            "root_cause": "Responses omit `X-Frame-Options` and CSP `frame-ancestors`, permitting clickjacking via cross-origin iframes.",
            "remediation_spec": (
                "- Add `X-Frame-Options: DENY` (or `SAMEORIGIN`) and `Content-Security-Policy: frame-ancestors 'self'` at the edge proxy.\n"
                "- **Do NOT break:** Use `SAMEORIGIN` or explicit origin allowlists if legitimate same-site embeds exist."
            ),
            "verify_cmd": f"curl -sI {primary_ep} | grep -iE '^(x-frame-options|content-security-policy):'",
        }

    if "x_content_type" in vc or "nosniff" in vc:
        return {
            "repro_cmd": f"curl -sI {primary_ep}",
            "root_cause": "Responses omit `X-Content-Type-Options: nosniff`, allowing browsers to MIME-sniff ambiguous content.",
            "remediation_spec": (
                "- Add `X-Content-Type-Options: nosniff` globally on all HTTP responses.\n"
                "- **Do NOT break:** Ensure static assets (`.js`, `.css`, `.svg`, `.woff2`) return accurate `Content-Type` headers."
            ),
            "verify_cmd": f"curl -sI {primary_ep} | grep -i '^x-content-type-options: nosniff'",
        }

    rem_text = custom_rem or (
        f"Inspect the route/service handling `{primary_ep}` for `{vuln_class}`, apply least-privilege access controls or hardened headers, "
        "and verify no unintended status codes or debug data are exposed."
    )
    return {
        "repro_cmd": f"curl -sSi {primary_ep} | head -n 20",
        "root_cause": f"Verified check (`{sample_rec.get('tool_id', 'frugal')}`) detected `{vuln_class}` on `{primary_ep}`.",
        "remediation_spec": (
            f"- {rem_text}\n"
            "- **Do NOT break:** Keep existing authenticated user flows and health endpoints working."
        ),
        "verify_cmd": f"curl -sSi {primary_ep} | head -n 20",
    }


def generate_domain_security_report(
    target_or_domain: str | None = None,
    *,
    ledger_path: Path = config.INCIDENTS_LEDGER_FILE,
    scope_path: Path = config.SCOPE_FILE,
    probe_state_path: Path = config.PROBE_STATE_FILE,
    report_dir: Path | None = None,
    snapshot: bool = False,
    false_positives: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Generate/update `<report_dir>/<domain>/security_report.md` from live incident ledger."""
    pol = scope.load_scope(scope_path)
    st = probe_loop.load_probe_state(probe_state_path)

    resolved_target = target_or_domain or probe_loop.resolve_default_target(pol) or st.get("last_target") or ""
    domain = sanitize_domain(resolved_target)

    all_records = incident_ledger.query_incidents(ledger_path=ledger_path)
    if resolved_target:
        records = [r for r in all_records if _record_domain(r) == domain]
    else:
        records = all_records

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    open_count = 0
    mitigated_count = 0
    for r in records:
        status = str(r.get("status", "open")).lower()
        sev = str(r.get("severity", "medium")).lower()
        if status == "mitigated":
            mitigated_count += 1
        else:
            open_count += 1
            if sev in sev_counts:
                sev_counts[sev] += 1

    if sev_counts["critical"] > 0:
        overall_status = "CRITICAL — Immediate remediation required"
    elif sev_counts["high"] > 0:
        overall_status = "HIGH RISK — Prioritize patching open high-severity exposures"
    elif open_count > 0:
        overall_status = "ATTENTION — Open medium/low hardening items present"
    elif mitigated_count > 0:
        overall_status = "CLEAN — All previously detected findings verified mitigated"
    else:
        overall_status = "CLEAN — 0 confirmed incidents"

    generated_at = utc_now_iso()
    max_rps = pol.get("max_rps", scope.DEFAULT_MAX_RPS) if pol else scope.DEFAULT_MAX_RPS
    max_conc = pol.get("max_concurrency", scope.DEFAULT_MAX_CONCURRENCY) if pol else scope.DEFAULT_MAX_CONCURRENCY
    scope_desc = (
        f"hosts={pol.get('allowlisted_hosts', [])}, urls={pol.get('allowlisted_urls', [])}, "
        f"max_rps={max_rps}, max_concurrency={max_conc}"
        if pol
        else "unconfigured (fail-closed)"
    )

    lines: list[str] = [
        f"# Frugal Security Report — `{domain}`",
        "",
        "> **Agent-Ready Remediation Document:** Feed this file directly to a developer or coding agent "
        "(Claude Code, Cursor, Codex, etc.) to patch confirmed findings in priority order, then run `frugal verify <INC-id>` to confirm each fix.",
        "",
        "## 1. Executive Summary & Metadata",
        "",
        f"- **Target Domain:** `{domain}` ({resolved_target or 'unconfigured'})",
        f"- **Scan Timestamp (UTC):** `{generated_at}`",
        f"- **Overall Posture:** **{overall_status}**",
        f"- **Scope Policy:** `{scope_desc}`",
        (
            f"- **Confirmed Findings:** "
            f"`CRIT: {sev_counts['critical']}` · `HIGH: {sev_counts['high']}` · "
            f"`MED: {sev_counts['medium']}` · `LOW: {sev_counts['low']}` · "
            f"`OPEN: {open_count}` · `MITIGATED: {mitigated_count}`"
        ),
    ]
    if false_positives is not None:
        fp_paths = ", ".join(f"`{fp.get('path', '?')}`" for fp in false_positives)
        fp_note = f"`{len(false_positives)}` ({fp_paths})" if false_positives else "`0`"
        lines.append(f"- **Suppressed False Positives (soft-404 / signature mismatch):** {fp_note}")

    lines.extend([
        "",
        "## 2. Prioritized Patch Queue",
        "",
    ])

    if not records:
        lines.extend([
            "_0 confirmed incidents recorded for this domain._",
            "",
            "## 3. Detailed Findings",
            "",
            "_No open or mitigated findings to remediate._",
            "",
        ])
    else:
        lines.extend([
            "| Priority | ID | Severity | Rule | Affected Paths | Occurrences | Status |",
            "|---:|---|---|---|---|---:|---|",
        ])
        for idx, r in enumerate(records, 1):
            paths_list = _incident_paths(r)
            paths_str = ", ".join(paths_list).replace("|", "\\|")
            rule = str(r.get("vuln_class") or "unknown").replace("|", "\\|")
            sev = str(r.get("severity") or "medium").upper()
            st_lbl = str(r.get("status") or "open").upper()
            lines.append(
                f"| P{idx} | `{r['incident_id']}` | **{sev}** | `{rule}` | `{paths_str}` | "
                f"{int(r.get('occurrence_count', len(paths_list)))} | `{st_lbl}` |"
            )

        lines.extend(["", "## 3. Detailed Findings (Agent-Ready Patch Specs)", ""])

        for r in records:
            inc_id = str(r["incident_id"])
            vuln_class = str(r.get("vuln_class") or "unknown")
            status_key = str(r.get("status") or "open").upper()
            sev = str(r.get("severity") or "medium").upper()
            paths_list = _incident_paths(r)
            target_origin = str(r.get("target") or resolved_target or "")
            guidance = _guidance_for_finding(vuln_class, target_origin, paths_list, r)

            lines.append(f"### [{sev}] {inc_id} — {r.get('title') or vuln_class}")
            lines.append("")
            lines.append(f"- **Incident ID:** `{inc_id}` | **Severity:** `{sev}` | **Status:** `{status_key}` | **Rule:** `{vuln_class}`")
            lines.append(
                f"- **Affected Paths ({len(paths_list)}):** {', '.join(f'`{p}`' for p in paths_list)} "
                f"(occurrences: `{int(r.get('occurrence_count', len(paths_list)))}`)"
            )
            lines.append(
                f"- **First Seen:** `{r.get('first_seen', generated_at)}` | "
                f"**Last Seen:** `{r.get('last_seen', generated_at)}` | "
                f"**Tool:** `{r.get('tool_id', 'frugal')}`"
            )
            if r.get("mitigated_at"):
                lines.append(f"- **Mitigated At:** `{r['mitigated_at']}`")
            lines.append("")

            lines.append("#### Evidence & Reproduction (Secrets Redacted)")
            lines.append("```bash")
            lines.append(guidance["repro_cmd"])
            lines.append("```")
            ev = r.get("evidence") or {}
            snippet = ev.get("snippet", "") if isinstance(ev, dict) else str(ev)
            clean_snip = redact_secrets(" ".join(snippet.splitlines()).strip()).replace("`", "'")
            if clean_snip:
                lines.append(f"- **Captured Evidence:** `{clean_snip[:300]}`")
            lines.append("")

            lines.append("#### Root Cause & Impact")
            lines.append(guidance["root_cause"])
            lines.append("")

            lines.append("#### Agent Remediation Spec")
            lines.append(guidance["remediation_spec"])
            lines.append("")

            lines.append("#### Verification Command")
            lines.append("```bash")
            lines.append(f"frugal verify {inc_id}")
            lines.append("```")
            lines.append(f"- Manual check: `{guidance['verify_cmd']}`")
            lines.append("")

    if false_positives:
        lines.extend([
            "## 4. Suppressed False Positives (Reference Only)",
            "",
            "These sensitive-path checks were automatically downgraded because their responses matched the target's soft-404 baseline or lacked the required structural signature:",
            "",
            "| Path | Rule | Status | Verdict | Reason |",
            "|---|---|---:|---|---|",
        ])
        for fp in false_positives:
            lines.append(
                f"| `{fp.get('path', '?')}` | `{fp.get('rule_id', '?')}` | {fp.get('status_code', 0)} | "
                f"`FALSE_POSITIVE` | {str(fp.get('reason', '')).replace('|', '/')} |"
            )
        lines.append("")

    out_path = domain_report_path(domain, report_dir=report_dir)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(lines).rstrip() + "\n"
    out_path.write_text(content, encoding="utf-8")

    snap_path: Path | None = None
    if snapshot:
        snap_dir = out_path.parent / "snapshots"
        snap_dir.mkdir(parents=True, exist_ok=True)
        snap_name = f"security_report-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}.md"
        snap_path = snap_dir / snap_name
        snap_path.write_text(content, encoding="utf-8")

    return {
        "path": out_path,
        "snapshot_path": snap_path,
        "domain": domain,
        "incident_count": len(records),
        "open_count": open_count,
        "mitigated_count": mitigated_count,
        "severity_counts": sev_counts,
        "incidents": records,
    }
