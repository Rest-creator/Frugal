#!/usr/bin/env python3
"""Frugal SAST Rule Engine — V1 baseline native tool (stdlib-only).

Scans Python source files for dangerous execution patterns using Python's
`ast` module (no third-party packages).

Naive V1 baseline catches:
  - Direct calls to `eval(...)` or `exec(...)`
  - `subprocess.*(..., shell=True)`

Deliberately misses (for Frugal's self-learning prober/IGM to discover):
  - Unsafe deserialization (`pickle.loads(...)` / `yaml.load(...)` without SafeLoader)

Pristine reference artifact — deploy_actor writes approved upgrades to sibling
`live.py` (ADR-008).

Usage: scan.py <file-or-dir-path> [threshold]
"""
from __future__ import annotations

import ast
import sys
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", "dist", "build", "site-packages"}


def _iter_py_files(target: Path):
    if target.is_file():
        yield target
        return
    for root_dir, dirs, files in target.walk():
        # `pyvenv.cfg` marks a virtualenv whatever its directory is called
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not (root_dir / d / "pyvenv.cfg").exists()]
        for fname in sorted(files):
            if fname.endswith(".py"):
                yield root_dir / fname


def _scan_file(fpath: Path) -> list[dict]:
    findings: list[dict] = []
    try:
        source = fpath.read_text(errors="ignore")
        tree = ast.parse(source, filename=str(fpath))
    except (OSError, SyntaxError):
        return findings

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        # eval(...) / exec(...)
        if isinstance(func, ast.Name) and func.id in ("eval", "exec"):
            findings.append({
                "rule": f"dangerous_{func.id}",
                "file": str(fpath),
                "line": node.lineno,
                "detail": f"direct call to {func.id}()",
            })
        # subprocess.*(..., shell=True)
        elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "subprocess":
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    findings.append({
                        "rule": "subprocess_shell_true",
                        "file": str(fpath),
                        "line": node.lineno,
                        "detail": f"subprocess.{func.attr}(..., shell=True)",
                    })
    return findings


def analyze(target_path: str, threshold: int = 1) -> list[dict]:
    target = Path(target_path)
    findings: list[dict] = []
    if not target.exists():
        return findings
    for py_file in _iter_py_files(target):
        findings.extend(_scan_file(py_file))
    return findings


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: scan.py <file-or-dir-path> [threshold]")
        sys.exit(1)

    target_arg = sys.argv[1]
    threshold = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    hits = analyze(target_arg, threshold)

    print(f"Frugal SAST Rule Engine (target={target_arg})\n")
    if hits:
        for h in hits[:50]:
            print(f"  ALERT: [{h['rule']}] {h['detail']} at {h['file']}:{h['line']}")
        if len(hits) > 50:
            print(f"  ... and {len(hits) - 50} more finding(s)")
    else:
        print("  (none)")
