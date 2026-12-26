#!/usr/bin/env python3
"""Frugal Secret & Key Scanner — V1 baseline native tool (stdlib-only).

Scans a file or directory (skipping .git, node_modules, venv, __pycache__,
binary files) for leaked credentials and API keys.

Naive V1 baseline catches:
  - AWS Access Key IDs (AKIA...)
  - Anthropic API keys (sk-ant-...)
  - Hardcoded non-placeholder API_KEY / SECRET_KEY assignments

Deliberately misses (for Frugal's self-learning prober/IGM to discover):
  - GitHub Personal Access Tokens (ghp_...) and Stripe live keys (sk_live_...)

Pristine reference artifact — deploy_actor writes approved upgrades to sibling
`live.py` (ADR-008).

Usage: scan.py <file-or-dir-path> [threshold]
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", "dist", "build", "site-packages"}
MAX_FILE_BYTES = 512 * 1024

PLACEHOLDER_TOKENS = ("changeme", "your-key", "your_key", "example", "placeholder", "xxxx", "dummy", "test_key", "redacted")

PATTERNS = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("generic_secret_assign", re.compile(r"""(?i)\b(?:API_KEY|SECRET_KEY)\s*[:=]\s*["']?([A-Za-z0-9_\-/+=]{16,})["']?""")),
]


def _is_placeholder(val: str) -> bool:
    low = val.lower()
    return any(tok in low for tok in PLACEHOLDER_TOKENS)


def _iter_files(target: Path):
    if target.is_file():
        yield target
        return
    for root_dir, dirs, files in target.walk():
        # `pyvenv.cfg` marks a virtualenv whatever its directory is called
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not (root_dir / d / "pyvenv.cfg").exists()]
        for fname in sorted(files):
            p = root_dir / fname
            if p.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp", ".gif", ".pdf", ".pyc", ".woff", ".woff2", ".ico"}:
                continue
            yield p


def analyze(target_path: str, threshold: int = 1) -> list[dict]:
    target = Path(target_path)
    findings: list[dict] = []
    if not target.exists():
        return findings

    for fpath in _iter_files(target):
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                continue
            text = fpath.read_text(errors="ignore")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for rule_name, rx in PATTERNS:
                m = rx.search(line)
                if not m:
                    continue
                matched = m.group(1) if m.lastindex else m.group(0)
                if _is_placeholder(matched):
                    continue
                findings.append({
                    "rule": rule_name,
                    "file": str(fpath),
                    "line": lineno,
                    "snippet": matched[:12] + "...",
                })
    return findings


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: scan.py <file-or-dir-path> [threshold]")
        sys.exit(1)

    target_arg = sys.argv[1]
    threshold = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    hits = analyze(target_arg, threshold)

    print(f"Frugal Secret Scanner (target={target_arg})\n")
    if hits:
        for h in hits[:50]:
            print(f"  ALERT: [{h['rule']}] possible secret in {h['file']}:{h['line']} ({h['snippet']})")
        if len(hits) > 50:
            print(f"  ... and {len(hits) - 50} more finding(s)")
    else:
        print("  (none)")
