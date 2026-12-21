#!/usr/bin/env python3
"""Frugal — Thin backward-compatible CLI entrypoint wrapper.

Delegates to `cli.main` so `/home/shadowe/.local/bin/frugal`, `./frugal`, and
existing tests invoking `python3 frugal_cli.py ...` continue working seamlessly.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cli.main import build_parser, main  # noqa: E402,F401

if __name__ == "__main__":
    sys.exit(main())
