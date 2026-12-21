"""Deduplicated, timestamped Incident Report Ledger for Frugal V1 (stdlib-only).

Persists verified target exposures in `reports/incidents.jsonl` and exports a
human-readable `reports/incidents.md` sorted by status (`open` first) and
severity (`critical` -> `info`).
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402

VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
VALID_STATUSES = ("open", "mitigated", "accepted_risk")

_SEVERITY_RANK = {sev: idx for idx, sev in enumerate(VALID_SEVERITIES)}
_STATUS_RANK = {"open": 0, "mitigated": 1, "accepted_risk": 2}
MAX_EVIDENCE_SNIPPET = 1000


def utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def compute_fingerprint(target: str, vuln_class: str, location: str, tool_id: str) -> tuple[str, str]:
    """Return (incident_id, full_sha256_fingerprint) deterministically."""
    raw = f"{target}|{vuln_class}|{location}|{tool_id}".encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    return f"INC-{digest[:12]}", digest


def _normalize_severity(raw: str | None) -> str:
    sev = (raw or "medium").strip().lower()
    return sev if sev in _SEVERITY_RANK else "medium"


def _normalize_evidence(raw: object) -> dict:
    if isinstance(raw, dict):
        snippet = str(raw.get("snippet", ""))[:MAX_EVIDENCE_SNIPPET]
        artifact = raw.get("artifact")
        return {"snippet": snippet, "artifact": str(artifact) if artifact else None}
    return {"snippet": str(raw or "")[:MAX_EVIDENCE_SNIPPET], "artifact": None}


def _load_ledger(ledger_path: Path = config.INCIDENTS_LEDGER_FILE) -> list[dict]:
    if not ledger_path.exists():
        return []
    records: list[dict] = []
    for line in ledger_path.read_text().splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            item = json.loads(stripped)
            if isinstance(item, dict) and item.get("incident_id"):
                records.append(item)
        except json.JSONDecodeError:
            continue
    return records


def _write_ledger(records: list[dict], ledger_path: Path = config.INCIDENTS_LEDGER_FILE) -> None:
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(rec, sort_keys=False) for rec in records]
    ledger_path.write_text("\n".join(lines) + ("\n" if lines else ""))


def _sort_incidents(records: list[dict]) -> list[dict]:
    return sorted(
        records,
        key=lambda r: (
            _STATUS_RANK.get(r.get("status", "open"), 99),
            _SEVERITY_RANK.get(r.get("severity", "medium"), 99),
            r.get("incident_id", ""),
        ),
    )


def record_incidents(
    target: str,
    findings: list[dict],
    *,
    ledger_path: Path = config.INCIDENTS_LEDGER_FILE,
    now: str | None = None,
) -> dict:
    """Upsert findings by deterministic fingerprint into `incidents.jsonl`."""
    ts = now or utc_now_iso()
    existing = _load_ledger(ledger_path)
    by_fp: dict[str, dict] = {r["fingerprint"]: r for r in existing if r.get("fingerprint")}
    order: list[str] = [r["fingerprint"] for r in existing if r.get("fingerprint")]

    created: list[str] = []
    updated: list[str] = []
    reopened: list[str] = []

    for finding in findings:
        vuln_class = str(finding.get("vuln_class") or "unknown").strip()
        location = str(finding.get("location") or target).strip()
        tool_id = str(finding.get("tool_id") or "unknown").strip()
        inc_id, fp = compute_fingerprint(target, vuln_class, location, tool_id)

        severity = _normalize_severity(finding.get("severity"))
        title = str(finding.get("title") or f"{vuln_class} at {location}").strip()
        angle = finding.get("angle") if isinstance(finding.get("angle"), dict) else {}
        evidence = _normalize_evidence(finding.get("evidence"))
        remediation = str(finding.get("remediation") or "").strip()

        if fp in by_fp:
            rec = by_fp[fp]
            rec["last_seen"] = ts
            rec["occurrence_count"] = int(rec.get("occurrence_count", 1)) + 1
            rec["title"] = title
            rec["severity"] = severity
            if angle:
                rec["angle"] = angle
            if evidence["snippet"] or evidence["artifact"]:
                rec["evidence"] = evidence
            if remediation:
                rec["remediation"] = remediation
            if rec.get("status") == "mitigated":
                rec["status"] = "open"
                rec["mitigated_at"] = None
                reopened.append(inc_id)
            else:
                updated.append(inc_id)
        else:
            rec = {
                "incident_id": inc_id,
                "fingerprint": fp,
                "target": target,
                "vuln_class": vuln_class,
                "title": title,
                "severity": severity,
                "location": location,
                "tool_id": tool_id,
                "angle": angle,
                "evidence": evidence,
                "remediation": remediation,
                "first_seen": ts,
                "last_seen": ts,
                "occurrence_count": 1,
                "status": "open",
                "mitigated_at": None,
            }
            by_fp[fp] = rec
            order.append(fp)
            created.append(inc_id)

    _write_ledger([by_fp[fp] for fp in order], ledger_path=ledger_path)
    return {
        "created": created,
        "updated": updated,
        "reopened": reopened,
        "total_incidents": len(order),
    }


def reconcile_mitigated(
    target: str,
    tool_id: str,
    active_fingerprints: set[str],
    *,
    ledger_path: Path = config.INCIDENTS_LEDGER_FILE,
    now: str | None = None,
) -> list[str]:
    """Mark previously open incidents for `(target, tool_id)` absent in a clean pass as mitigated."""
    ts = now or utc_now_iso()
    records = _load_ledger(ledger_path)
    mitigated_ids: list[str] = []

    for rec in records:
        if rec.get("target") != target or rec.get("tool_id") != tool_id:
            continue
        if rec.get("status") != "open":
            continue
        fp = rec.get("fingerprint", "")
        inc_id = rec.get("incident_id", "")
        if fp not in active_fingerprints and inc_id not in active_fingerprints:
            rec["status"] = "mitigated"
            rec["mitigated_at"] = ts
            mitigated_ids.append(inc_id)

    if mitigated_ids:
        _write_ledger(records, ledger_path=ledger_path)
    return mitigated_ids


def query_incidents(
    status: str | None = None,
    severity: str | None = None,
    target: str | None = None,
    *,
    ledger_path: Path = config.INCIDENTS_LEDGER_FILE,
) -> list[dict]:
    """Return filtered incidents sorted by status (`open` first) and severity."""
    records = _load_ledger(ledger_path)
    out = []
    for rec in records:
        if status and rec.get("status") != status.strip().lower():
            continue
        if severity and rec.get("severity") != severity.strip().lower():
            continue
        if target and rec.get("target") != target.strip():
            continue
        out.append(rec)
    return _sort_incidents(out)


def render_markdown(
    output_path: Path = config.INCIDENTS_MD_FILE,
    *,
    ledger_path: Path = config.INCIDENTS_LEDGER_FILE,
) -> Path:
    """Export the incident ledger to a clean, sorted Markdown report."""
    records = query_incidents(ledger_path=ledger_path)
    generated_at = utc_now_iso()

    open_count = sum(1 for r in records if r.get("status") == "open")
    mit_count = sum(1 for r in records if r.get("status") == "mitigated")
    acc_count = sum(1 for r in records if r.get("status") == "accepted_risk")

    lines = [
        "# Frugal Incident Report Ledger",
        "",
        f"- **Generated at:** {generated_at}",
        f"- **Total incidents:** {len(records)} (`open`: {open_count}, `mitigated`: {mit_count}, `accepted_risk`: {acc_count})",
        "",
    ]

    if not records:
        lines.append("_No incidents recorded yet._")
    else:
        lines.extend([
            "| ID | Status | Severity | Target | Tool | Location | Count | First Seen | Last Seen | Title |",
            "|---|---|---|---|---|---|---:|---|---|---|",
        ])
        for r in records:
            title = str(r.get("title", "")).replace("|", "\\|")
            loc = str(r.get("location", "")).replace("|", "\\|")
            lines.append(
                f"| `{r['incident_id']}` | {r['status']} | **{r['severity'].upper()}** | "
                f"`{r['target']}` | `{r['tool_id']}` | `{loc}` | {r.get('occurrence_count', 1)} | "
                f"{r.get('first_seen', '-')} | {r.get('last_seen', '-')} | {title} |"
            )

        lines.extend(["", "## Incident Details", ""])
        for r in records:
            lines.append(f"### {r['incident_id']} — {r['title']}")
            lines.append(f"- **Status:** `{r['status']}` | **Severity:** `{r['severity']}` | **Class:** `{r['vuln_class']}`")
            lines.append(f"- **Target:** `{r['target']}` | **Location:** `{r['location']}` | **Tool:** `{r['tool_id']}`")
            lines.append(f"- **Seen:** first `{r['first_seen']}`, last `{r['last_seen']}` (occurrences: {r.get('occurrence_count', 1)})")
            if r.get("mitigated_at"):
                lines.append(f"- **Mitigated at:** `{r['mitigated_at']}`")
            ev = r.get("evidence") or {}
            if ev.get("snippet"):
                lines.append(f"- **Evidence:** `{ev['snippet'][:240]}`")
            if ev.get("artifact"):
                lines.append(f"- **Artifact:** `{ev['artifact']}`")
            if r.get("remediation"):
                lines.append(f"- **Remediation:** {r['remediation']}")
            lines.append("")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines).rstrip() + "\n")
    return output_path
