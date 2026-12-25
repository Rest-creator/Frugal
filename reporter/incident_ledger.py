"""Deduplicated, timestamped Incident Report Ledger for Frugal V1 (stdlib-only).

Deduplicates findings by `(target, rule_id/vuln_class, severity)` so repeated
hits across routes (e.g., `missing_hsts` on `/`, `/api`, `/health`) collapse
into ONE incident with an `affected_paths` list and accurate `occurrence_count`.

Persists verified target exposures in `reports/incidents.jsonl` and exports a
human-readable `reports/incidents.md` sorted by status (`open` first) and
severity (`critical` -> `info`).
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402
from prober.verifier import redact_secrets  # noqa: E402

VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
VALID_STATUSES = ("open", "mitigated", "accepted_risk")

_SEVERITY_RANK = {sev: idx for idx, sev in enumerate(VALID_SEVERITIES)}
_STATUS_RANK = {"open": 0, "mitigated": 1, "accepted_risk": 2}
MAX_EVIDENCE_SNIPPET = 1000


def utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _normalize_target(target: str) -> str:
    raw = (target or "").strip()
    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    return raw.rstrip("/")


def _extract_path(location: str, target: str = "") -> str:
    loc = (location or "").strip()
    if not loc:
        return "/"
    if "://" in loc:
        parsed = urlparse(loc)
        return parsed.path or "/"
    if target and loc.startswith(target):
        rem = loc[len(target):]
        return rem if rem.startswith("/") else ("/" + rem if rem else "/")
    return loc if loc.startswith("/") else f"/{loc}"


def _normalize_severity(raw: str | None) -> str:
    sev = (raw or "medium").strip().lower()
    return sev if sev in _SEVERITY_RANK else "medium"


def compute_fingerprint(
    target: str,
    vuln_class: str,
    location: str = "",
    tool_id: str = "",
    *,
    severity: str = "medium",
) -> tuple[str, str]:
    """Return `(incident_id, full_sha256_fingerprint)` deduplicated by `(target, rule_id, severity)`.

    `location` and `tool_id` are accepted for backward compatibility with older call sites,
    while deduplication groups all affected routes for the same `(target, vuln_class, severity)`
    into a single incident record.
    """
    norm_target = _normalize_target(target)
    norm_rule = (vuln_class or "unknown").strip().lower()
    norm_sev = _normalize_severity(severity)
    raw = f"{norm_target}|{norm_rule}|{norm_sev}".encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    return f"INC-{digest[:12]}", digest


def _normalize_evidence(raw: object) -> dict:
    if isinstance(raw, dict):
        snippet = redact_secrets(str(raw.get("snippet", "")))[:MAX_EVIDENCE_SNIPPET]
        artifact = raw.get("artifact")
        return {"snippet": snippet, "artifact": str(artifact) if artifact else None}
    return {"snippet": redact_secrets(str(raw or ""))[:MAX_EVIDENCE_SNIPPET], "artifact": None}


def _merge_paths(existing: list[str] | None, incoming: list[str]) -> list[str]:
    merged: list[str] = []
    for p in list(existing or []) + list(incoming or []):
        ps = str(p).strip()
        if not ps:
            continue
        if "://" in ps:
            ps = urlparse(ps).path or "/"
        if not ps.startswith("/"):
            ps = "/" + ps
        if ps not in merged:
            merged.append(ps)
    return merged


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


_LEDGER_LOCKS_GUARD = threading.Lock()
_LEDGER_LOCKS: dict[str, threading.Lock] = {}


@contextlib.contextmanager
def _ledger_lock(ledger_path: Path):
    """Serialize read-modify-write mutations across threads and subprocesses."""
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    key = str(ledger_path.resolve())
    with _LEDGER_LOCKS_GUARD:
        tlock = _LEDGER_LOCKS.get(key)
        if tlock is None:
            tlock = threading.Lock()
            _LEDGER_LOCKS[key] = tlock
    lock_path = ledger_path.with_name(f"{ledger_path.name}.lock")
    with tlock:
        with lock_path.open("a+b") as lock_fh:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def _write_ledger(records: list[dict], ledger_path: Path = config.INCIDENTS_LEDGER_FILE) -> None:
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(rec, sort_keys=False) for rec in records]
    payload = "\n".join(lines) + ("\n" if lines else "")
    tmp_path = ledger_path.with_name(f"{ledger_path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp_path.write_text(payload, encoding="utf-8")
    os.replace(tmp_path, ledger_path)


def _sort_incidents(records: list[dict]) -> list[dict]:
    return sorted(
        records,
        key=lambda r: (
            _STATUS_RANK.get(r.get("status", "open"), 99),
            _SEVERITY_RANK.get(r.get("severity", "medium"), 99),
            r.get("incident_id", ""),
        ),
    )


def _compact_records(records: list[dict]) -> list[dict]:
    """Collapse any legacy per-route duplicate records by `(target, vuln_class, severity)`."""
    by_fp: dict[str, dict] = {}
    order: list[str] = []

    for raw in records:
        target = str(raw.get("target") or "").strip()
        vuln_class = str(raw.get("vuln_class") or "unknown").strip()
        severity = _normalize_severity(raw.get("severity"))
        inc_id, fp = compute_fingerprint(target, vuln_class, severity=severity)
        raw_paths = raw.get("affected_paths") if isinstance(raw.get("affected_paths"), list) else []
        derived_path = _extract_path(str(raw.get("location") or ""), target)
        paths = _merge_paths(raw_paths, [derived_path])

        if fp in by_fp:
            rec = by_fp[fp]
            rec["affected_paths"] = _merge_paths(rec.get("affected_paths"), paths)
            rec["occurrence_count"] = max(
                int(rec.get("occurrence_count", 1)) + int(raw.get("occurrence_count", 1)),
                len(rec["affected_paths"]),
            )
            if raw.get("first_seen") and (not rec.get("first_seen") or str(raw["first_seen"]) < str(rec["first_seen"])):
                rec["first_seen"] = raw["first_seen"]
            if raw.get("last_seen") and (not rec.get("last_seen") or str(raw["last_seen"]) > str(rec["last_seen"])):
                rec["last_seen"] = raw["last_seen"]
            if raw.get("status") == "open":
                rec["status"] = "open"
                rec["mitigated_at"] = None
            ev = _normalize_evidence(raw.get("evidence"))
            if ev["snippet"] and not (rec.get("evidence") or {}).get("snippet"):
                rec["evidence"] = ev
        else:
            rec = dict(raw)
            rec["incident_id"] = inc_id
            rec["fingerprint"] = fp
            rec["target"] = target
            rec["vuln_class"] = vuln_class
            rec["severity"] = severity
            rec["affected_paths"] = paths
            rec["evidence"] = _normalize_evidence(raw.get("evidence"))
            rec["occurrence_count"] = max(int(raw.get("occurrence_count", 1)), len(paths))
            by_fp[fp] = rec
            order.append(fp)

    return [by_fp[fp] for fp in order]


def compact_ledger(ledger_path: Path = config.INCIDENTS_LEDGER_FILE) -> int:
    """Compact legacy per-route duplicate entries in `incidents.jsonl` in place."""
    with _ledger_lock(ledger_path):
        raw = _load_ledger(ledger_path)
        compacted = _compact_records(raw)
        if len(compacted) != len(raw):
            _write_ledger(compacted, ledger_path=ledger_path)
        return len(compacted)


def record_incidents(
    target: str,
    findings: list[dict],
    *,
    ledger_path: Path = config.INCIDENTS_LEDGER_FILE,
    now: str | None = None,
) -> dict:
    """Upsert findings deduplicated by `(target, rule_id/vuln_class, severity)` into `incidents.jsonl`."""
    ts = now or utc_now_iso()
    with _ledger_lock(ledger_path):
        existing = _compact_records(_load_ledger(ledger_path))
        by_fp: dict[str, dict] = {r["fingerprint"]: r for r in existing if r.get("fingerprint")}
        order: list[str] = [r["fingerprint"] for r in existing if r.get("fingerprint")]

        created: list[str] = []
        updated: list[str] = []
        reopened: list[str] = []

        for finding in findings:
            vuln_class = str(finding.get("vuln_class") or finding.get("rule_id") or "unknown").strip()
            location = str(finding.get("location") or target).strip()
            tool_id = str(finding.get("tool_id") or "unknown").strip()
            severity = _normalize_severity(finding.get("severity"))
            inc_id, fp = compute_fingerprint(target, vuln_class, location, tool_id, severity=severity)

            raw_paths = finding.get("affected_paths") if isinstance(finding.get("affected_paths"), list) else []
            incoming_paths = _merge_paths(raw_paths, [_extract_path(location, target)] if not raw_paths else [])
            if not incoming_paths:
                incoming_paths = ["/"]

            title = str(finding.get("title") or f"{vuln_class} on {target}").strip()
            angle = finding.get("angle") if isinstance(finding.get("angle"), dict) else {}
            evidence = _normalize_evidence(finding.get("evidence"))
            remediation = str(finding.get("remediation") or "").strip()
            verdict = str(finding.get("verdict") or "CONFIRMED").strip().upper()

            if fp in by_fp:
                rec = by_fp[fp]
                rec["last_seen"] = ts
                rec["affected_paths"] = _merge_paths(rec.get("affected_paths"), incoming_paths)
                rec["occurrence_count"] = max(
                    int(rec.get("occurrence_count", 1)) + max(1, len(raw_paths) if raw_paths else 1),
                    len(rec["affected_paths"]),
                )
                rec["title"] = title
                rec["severity"] = severity
                rec["tool_id"] = tool_id
                rec["verdict"] = verdict
                if angle:
                    rec["angle"] = angle
                if evidence["snippet"] or evidence["artifact"]:
                    rec["evidence"] = evidence
                if remediation:
                    rec["remediation"] = remediation
                if rec.get("status") == "mitigated":
                    rec["status"] = "open"
                    rec["mitigated_at"] = None
                    if inc_id not in reopened:
                        reopened.append(inc_id)
                else:
                    if inc_id not in created and inc_id not in updated:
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
                    "affected_paths": incoming_paths,
                    "tool_id": tool_id,
                    "verdict": verdict,
                    "angle": angle,
                    "evidence": evidence,
                    "remediation": remediation,
                    "first_seen": ts,
                    "last_seen": ts,
                    "occurrence_count": max(1, len(incoming_paths)),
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
    tool_id: str | None,
    active_fingerprints: set[str],
    *,
    ledger_path: Path = config.INCIDENTS_LEDGER_FILE,
    now: str | None = None,
) -> list[str]:
    """Mark previously open incidents for `(target, tool_id)` absent in a clean pass as mitigated."""
    ts = now or utc_now_iso()
    with _ledger_lock(ledger_path):
        records = _compact_records(_load_ledger(ledger_path))
        norm_target = _normalize_target(target)
        mitigated_ids: list[str] = []

        for rec in records:
            if _normalize_target(str(rec.get("target") or "")) != norm_target:
                continue
            if tool_id is not None and rec.get("tool_id") != tool_id:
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


def get_incident(
    incident_id: str,
    *,
    ledger_path: Path = config.INCIDENTS_LEDGER_FILE,
) -> dict | None:
    """Look up a single incident by exact ID or unique case-insensitive prefix."""
    needle = (incident_id or "").strip().lower()
    if not needle:
        return None
    records = _compact_records(_load_ledger(ledger_path))
    for rec in records:
        if str(rec.get("incident_id", "")).lower() == needle:
            return rec
    matches = [r for r in records if str(r.get("incident_id", "")).lower().startswith(needle)]
    return matches[0] if len(matches) == 1 else None


def update_incident_verification(
    incident_id: str,
    *,
    passed: bool,
    evidence_snippet: str = "",
    affected_paths: list[str] | None = None,
    ledger_path: Path = config.INCIDENTS_LEDGER_FILE,
    now: str | None = None,
) -> dict | None:
    """Persist the result of a single-rule `frugal verify` check for one incident."""
    ts = now or utc_now_iso()
    with _ledger_lock(ledger_path):
        records = _compact_records(_load_ledger(ledger_path))
        needle = (incident_id or "").strip().lower()
        updated_rec: dict | None = None

        for rec in records:
            if str(rec.get("incident_id", "")).lower() != needle:
                continue
            rec["last_verified_at"] = ts
            if evidence_snippet:
                ev = rec.get("evidence") if isinstance(rec.get("evidence"), dict) else {"snippet": "", "artifact": None}
                ev["snippet"] = redact_secrets(evidence_snippet)[:MAX_EVIDENCE_SNIPPET]
                rec["evidence"] = ev
            if passed:
                rec["status"] = "mitigated"
                rec["mitigated_at"] = ts
            else:
                rec["status"] = "open"
                rec["mitigated_at"] = None
                rec["last_seen"] = ts
                if affected_paths:
                    rec["affected_paths"] = _merge_paths(rec.get("affected_paths"), affected_paths)
            updated_rec = rec
            break

        if updated_rec is not None:
            _write_ledger(records, ledger_path=ledger_path)
        return updated_rec


def query_incidents(
    status: str | None = None,
    severity: str | None = None,
    target: str | None = None,
    *,
    ledger_path: Path = config.INCIDENTS_LEDGER_FILE,
) -> list[dict]:
    """Return filtered incidents sorted by status (`open` first) and severity."""
    records = _compact_records(_load_ledger(ledger_path))
    norm_target = _normalize_target(target) if target else None
    out = []
    for rec in records:
        if status and rec.get("status") != status.strip().lower():
            continue
        if severity and rec.get("severity") != severity.strip().lower():
            continue
        if norm_target and _normalize_target(str(rec.get("target") or "")) != norm_target:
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
            "| ID | Status | Severity | Target | Rule | Affected Paths | Count | First Seen | Last Seen | Title |",
            "|---|---|---|---|---|---|---:|---|---|---|",
        ])
        for r in records:
            title = str(r.get("title", "")).replace("|", "\\|")
            paths_str = ", ".join(r.get("affected_paths") or [_extract_path(str(r.get("location", "")), str(r.get("target", "")))])
            paths_str = paths_str.replace("|", "\\|")
            lines.append(
                f"| `{r['incident_id']}` | {r['status']} | **{r['severity'].upper()}** | "
                f"`{r['target']}` | `{r['vuln_class']}` | `{paths_str}` | {r.get('occurrence_count', 1)} | "
                f"{r.get('first_seen', '-')} | {r.get('last_seen', '-')} | {title} |"
            )

        lines.extend(["", "## Incident Details", ""])
        for r in records:
            paths_str = ", ".join(f"`{p}`" for p in (r.get("affected_paths") or [str(r.get("location", "/"))]))
            lines.append(f"### {r['incident_id']} — {r['title']}")
            lines.append(f"- **Status:** `{r['status']}` | **Severity:** `{r['severity']}` | **Rule:** `{r['vuln_class']}`")
            lines.append(f"- **Target:** `{r['target']}` | **Affected Paths:** {paths_str} | **Tool:** `{r['tool_id']}`")
            lines.append(f"- **Seen:** first `{r['first_seen']}`, last `{r['last_seen']}` (occurrences: {r.get('occurrence_count', 1)})")
            if r.get("mitigated_at"):
                lines.append(f"- **Mitigated at:** `{r['mitigated_at']}`")
            ev = r.get("evidence") or {}
            if ev.get("snippet"):
                lines.append(f"- **Evidence:** `{redact_secrets(ev['snippet'])[:240]}`")
            if ev.get("artifact"):
                lines.append(f"- **Artifact:** `{ev['artifact']}`")
            if r.get("remediation"):
                lines.append(f"- **Remediation:** {r['remediation']}")
            lines.append("")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines).rstrip() + "\n")
    return output_path
