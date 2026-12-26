"""Backward-compatible shim re-exporting Frugal's hardened sandbox runner.

External tool wrappers under `tools/*/` import `docker_runner`; the hardened
implementation now lives in `sandbox/runner.py`.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sandbox.runner import (  # noqa: E402,F401
    DockerRunResult,
    SmokeResult,
    build_docker_command,
    detect_python_image,
    docker_available,
    image_available,
    run_docker_tool,
    run_python_in_sandbox,
    smoke_test,
)
