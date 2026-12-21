"""Continuous, Agent-Ready Domain Markdown Security Report Generator (Frugal V1).

Produces a clean, deduplicated, patch-ready Markdown report at:
  `<report_dir>/<sanitized-domain>/security_report.md`

Structured so human engineers and coding agents (Claude Code, Cursor, Codex, etc.)
can feed the file straight into a patch workflow:
  1. Executive Summary & Metadata (domain, cycle count, scope, severity counts)
  2. Prioritized Patch Queue Table (sorted OPEN first, CRITICAL -> LOW)
  3. Detailed Findings grouped cleanly by `(vuln_class, status)` with:
     - Metadata (Incident IDs, Severity, Status, First/Last Seen, Tool, Endpoints)
     - Evidence & Reproduction (sanitized curl command + captured probe snippet)
     - Root Cause & Impact
     - Agent Remediation Spec (concrete config/code changes + Do-NOT-break guardrails)
     - Verification Check (exact curl/grep assertion + Frugal re-probe command)
"""
from __future__ import annotations

import re
import sys
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402
import scope  # noqa: E402
from orchestrator import probe_loop  # noqa: E402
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


def _guidance_for_finding(vuln_class: str, endpoints: list[str], sample_rec: dict[str, Any]) -> dict[str, str]:
    """Return concrete, actionable Root Cause, Agent Remediation Spec, and Verification Check."""
    vc = vuln_class.lower().strip()
    primary_ep = endpoints[0] if endpoints else str(sample_rec.get("target") or "https://target")
    custom_rem = str(sample_rec.get("remediation") or "").strip()

    if "hsts" in vc or "strict-transport-security" in vc:
        return {
            "repro_cmd": f"curl -sI {primary_ep}",
            "root_cause": (
                "HTTPS responses omit the `Strict-Transport-Security` (HSTS) header. "
                "Without HSTS, browsers may permit initial plain-HTTP requests that are vulnerable "
                "to SSL-stripping / man-in-the-middle downgrade attacks."
            ),
            "remediation_spec": (
                "- Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` at the edge reverse proxy "
                "(Nginx `add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;`, "
                "Caddy `header Strict-Transport-Security \"max-age=31536000; includeSubDomains\"`, or app security middleware).\n"
                "- Ensure HTTP (`:80`) permanently redirects (`301`/`308`) to HTTPS (`:443`) before emitting HSTS.\n"
                "- **Do NOT break:** Verify all subdomains serve valid TLS certificates before adding `includeSubDomains` or `preload`; "
                "do not emit HSTS on plain HTTP responses."
            ),
            "verify_cmd": f"curl -sI {primary_ep} | grep -i '^strict-transport-security:'",
        }

    if "csp" in vc or "content-security-policy" in vc:
        return {
            "repro_cmd": f"curl -sI {primary_ep}",
            "root_cause": (
                "HTTP responses omit `Content-Security-Policy`, allowing arbitrary inline scripts, third-party script loads, "
                "or cross-origin framing if an XSS or clickjacking vector is introduced."
            ),
            "remediation_spec": (
                "- Add a baseline `Content-Security-Policy` header at the reverse proxy or application response middleware, e.g.:\n"
                "  `Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self';`\n"
                "- Deploy first with `Content-Security-Policy-Report-Only` if the frontend loads third-party analytics/fonts/CDNs, then enforce.\n"
                "- **Do NOT break:** Explicitly allowlist required API origins (`connect-src`) and CDN/font hosts (`script-src`, `style-src`, `font-src`) used by the app."
            ),
            "verify_cmd": f"curl -sI {primary_ep} | grep -i '^content-security-policy:'",
        }

    if "sensitive_endpoint_exposure" in vc:
        paths = [urlparse(ep).path or "/" for ep in endpoints]
        has_env_or_git = any(p in ("/.env", "/.git/HEAD") or "/.git" in p for p in paths)
        if has_env_or_git:
            return {
                "repro_cmd": f"curl -sSi {primary_ep} | head -n 25",
                "root_cause": (
                    f"Sensitive filesystem/configuration path(s) ({', '.join(paths)}) returned HTTP 2xx. "
                    "Public access to `.env` or `.git/` exposes secrets, API tokens, database credentials, or full source history "
                    "(or an SPA catch-all fallback is returning `200 OK` HTML instead of `404`/`403` for dotfiles)."
                ),
                "remediation_spec": (
                    "- Add an explicit deny rule at the reverse proxy / web server BEFORE any SPA fallback or static file handler:\n"
                    "  - **Nginx:** `location ~ /\\.(?!well-known) { deny all; return 404; }`\n"
                    "  - **Caddy:** `@dotfiles path_regexp ^/\\.(?!well-known)` + `respond @dotfiles 404`\n"
                    "- Remove any `.env`, `.git/`, or backup files from the webroot/container image, and rotate any exposed secrets immediately if real file contents were served.\n"
                    "- **Do NOT break:** Keep `/.well-known/*` accessible for ACME/TLS certificate renewals and security.txt."
                ),
                "verify_cmd": f"curl -s -o /dev/null -w '%{{http_code}}\\n' {primary_ep}  # expect 403 or 404",
            }
        return {
            "repro_cmd": f"curl -sSi {primary_ep} | head -n 25",
            "root_cause": (
                f"Sensitive administrative or API documentation endpoint(s) ({', '.join(paths)}) responded with HTTP 2xx without an authentication gate "
                "(or an SPA catch-all returned HTTP 200 for unknown routes)."
            ),
            "remediation_spec": (
                "- Require authentication/RBAC or VPN/IP allowlisting on `/admin` and disable public `/swagger.json` / OpenAPI docs in production environments.\n"
                "- If this is an SPA catch-all returning `200 OK` on unknown paths, return HTTP `404` for unmapped sensitive/API paths so scanners and clients receive accurate status codes.\n"
                "- **Do NOT break:** Preserve authenticated operator access to admin routes and legitimate frontend client-side routes."
            ),
            "verify_cmd": f"curl -s -o /dev/null -w '%{{http_code}}\\n' {primary_ep}  # expect 401, 403, or 404",
        }

    if "cors" in vc:
        return {
            "repro_cmd": f"curl -sI -H 'Origin: https://evil.example' {primary_ep}",
            "root_cause": (
                "Cross-Origin Resource Sharing (CORS) reflects arbitrary origins or combines wildcard `*` with `Access-Control-Allow-Credentials: true`, "
                "allowing untrusted websites to read authenticated API responses."
            ),
            "remediation_spec": (
                "- Replace wildcard/reflected `Access-Control-Allow-Origin` with an explicit allowlist of trusted frontend origins.\n"
                "- Never emit `Access-Control-Allow-Credentials: true` unless the request `Origin` matches the strict allowlist.\n"
                "- **Do NOT break:** Include all legitimate production and staging web origins in the allowlist and preserve `Vary: Origin`."
            ),
            "verify_cmd": f"curl -sI -H 'Origin: https://evil.example' {primary_ep} | grep -i '^access-control-allow-'  # expect empty",
        }

    if "x_frame" in vc or "clickjack" in vc:
        return {
            "repro_cmd": f"curl -sI {primary_ep}",
            "root_cause": "Responses omit `X-Frame-Options` and CSP `frame-ancestors`, permitting clickjacking via third-party iframes.",
            "remediation_spec": (
                "- Add `X-Frame-Options: DENY` (or `SAMEORIGIN`) and `Content-Security-Policy: frame-ancestors 'none'` at the edge proxy.\n"
                "- **Do NOT break:** Use `SAMEORIGIN` or explicit origin allowlists if legitimate same-site or partner embeds exist."
            ),
            "verify_cmd": f"curl -sI {primary_ep} | grep -iE '^(x-frame-options|content-security-policy):'",
        }

    if "x_content_type" in vc or "nosniff" in vc:
        return {
            "repro_cmd": f"curl -sI {primary_ep}",
            "root_cause": "Responses omit `X-Content-Type-Options: nosniff`, allowing browsers to MIME-sniff uploaded or ambiguous content.",
            "remediation_spec": (
                "- Add `X-Content-Type-Options: nosniff` globally on all HTTP responses.\n"
                "- **Do NOT break:** Ensure static assets (`.js`, `.css`, `.svg`, `.woff2`) return accurate `Content-Type` headers."
            ),
            "verify_cmd": f"curl -sI {primary_ep} | grep -i '^x-content-type-options: nosniff'",
        }

    # Generic structured fallback using the finding's own remediation/evidence
    rem_text = custom_rem or (
        f"Inspect the route/service handling `{primary_ep}` for `{vuln_class}`, apply least-privilege access controls or hardened security headers, "
        "and confirm no unintended status codes or debug output are exposed."
    )
    return {
        "repro_cmd": f"curl -sSi {primary_ep} | head -n 25",
        "root_cause": f"Automated probe (`{sample_rec.get('tool_id', 'frugal')}`) detected `{vuln_class}` on `{primary_ep}`.",
        "remediation_spec": (
            f"- {rem_text}\n"
            "- **Do NOT break:** Keep existing authenticated user flows and health endpoints operational while tightening the exposed surface."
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
        overall_status = "CLEAN — 0 incidents recorded"

    generated_at = utc_now_iso()
    pass_count = int(st.get("pass_count", 0))
    cb_state = "OPEN" if st.get("circuit_open") else "CLOSED"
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
        "> **Agent-Ready Remediation Document:** Feed this file directly to a coding agent "
        "(Claude Code, Cursor, Codex, etc.) to patch open findings in priority order and verify each fix.",
        "",
        "## 1. Executive Summary & Metadata",
        "",
        f"- **Target Domain:** `{domain}` ({resolved_target or 'unconfigured'})",
        f"- **Last Updated (UTC):** `{generated_at}`",
        f"- **Overall Posture:** **{overall_status}**",
        f"- **Sweep / Cycle Count:** `{pass_count}` (Circuit Breaker: `{cb_state}`)",
        f"- **Scope Policy:** `{scope_desc}`",
        (
            f"- **Severity Summary:** "
            f"`CRIT: {sev_counts['critical']}` · `HIGH: {sev_counts['high']}` · "
            f"`MED: {sev_counts['medium']}` · `LOW: {sev_counts['low']}` · "
            f"`OPEN: {open_count}` · `MITIGATED: {mitigated_count}`"
        ),
        "",
        "## 2. Prioritized Patch Queue",
        "",
    ]

    if not records:
        lines.extend([
            "_0 incidents recorded for this domain._",
            "",
            "## 3. Detailed Findings",
            "",
            "_No open or mitigated findings to remediate._",
            "",
        ])
    else:
        lines.extend([
            "| Priority | Incident ID | Severity | Category | Endpoint | Occurrences | Status |",
            "|---:|---|---|---|---|---:|---|",
        ])
        for idx, r in enumerate(records, 1):
            ep = str(r.get("location") or r.get("target") or "").replace("|", "\\|")
            cat = str(r.get("vuln_class") or "unknown").replace("|", "\\|")
            sev = str(r.get("severity") or "medium").upper()
            st_lbl = str(r.get("status") or "open").upper()
            lines.append(
                f"| P{idx} | `{r['incident_id']}` | **{sev}** | `{cat}` | `{ep}` | "
                f"{int(r.get('occurrence_count', 1))} | `{st_lbl}` |"
            )

        lines.extend(["", "## 3. Detailed Findings (Agent-Ready Patch Specs)", ""])

        # Group cleanly by (vuln_class, status) so repeated findings across routes stay deduplicated & concise
        grouped: OrderedDict[tuple[str, str], list[dict[str, Any]]] = OrderedDict()
        for r in records:
            key = (str(r.get("vuln_class") or "unknown"), str(r.get("status") or "open").lower())
            grouped.setdefault(key, []).append(r)

        for (vuln_class, status_key), group_recs in grouped.items():
            lead = group_recs[0]
            inc_ids = [str(r["incident_id"]) for r in group_recs]
            endpoints = list(OrderedDict.fromkeys(str(r.get("location") or r.get("target") or "") for r in group_recs))
            tools = list(OrderedDict.fromkeys(str(r.get("tool_id") or "unknown") for r in group_recs))
            first_seen = min(str(r.get("first_seen") or generated_at) for r in group_recs)
            last_seen = max(str(r.get("last_seen") or generated_at) for r in group_recs)
            total_occ = sum(int(r.get("occurrence_count", 1)) for r in group_recs)
            top_sev = str(lead.get("severity") or "medium").upper()

            guidance = _guidance_for_finding(vuln_class, endpoints, lead)

            heading_title = lead.get("title") if len(group_recs) == 1 else f"{vuln_class} ({len(endpoints)} affected endpoint(s))"
            lines.append(f"### [{top_sev}] {heading_title}")
            lines.append("")
            lines.append(f"- **Incident ID(s):** {', '.join(f'`{i}`' for i in inc_ids)}")
            lines.append(f"- **Severity:** `{top_sev}` | **Status:** `{status_key.upper()}` | **Category:** `{vuln_class}`")
            lines.append(f"- **First Seen:** `{first_seen}` | **Last Seen:** `{last_seen}` | **Total Occurrences:** `{total_occ}`")
            lines.append(f"- **Detecting Tool(s):** {', '.join(f'`{t}`' for t in tools)}")
            lines.append(f"- **Affected Endpoint(s):** {', '.join(f'`{ep}`' for ep in endpoints)}")
            if lead.get("mitigated_at"):
                lines.append(f"- **Mitigated At:** `{lead['mitigated_at']}`")
            lines.append("")

            lines.append("#### Evidence & Reproduction")
            lines.append("```bash")
            lines.append(guidance["repro_cmd"])
            lines.append("```")
            for r in group_recs[:5]:
                ev = r.get("evidence") or {}
                snippet = ev.get("snippet", "") if isinstance(ev, dict) else str(ev)
                clean_snip = " ".join(snippet.splitlines()).strip().replace("`", "'")
                if clean_snip:
                    lines.append(f"- `{r['incident_id']}` (`{r.get('location')}`): `{clean_snip[:240]}`")
            lines.append("")

            lines.append("#### Root Cause & Impact")
            lines.append(guidance["root_cause"])
            lines.append("")

            lines.append("#### Agent Remediation Spec")
            lines.append(guidance["remediation_spec"])
            lines.append("")

            lines.append("#### Verification Check")
            lines.append("```bash")
            lines.append(guidance["verify_cmd"])
            lines.append(f"./frugal probe once --target {resolved_target or endpoints[0]}")
            lines.append("```")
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
    }
