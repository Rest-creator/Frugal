"""Point every Frugal runtime path at a throwaway directory.

Set before `config` is first imported, because many functions bind config paths
as default arguments and CLI subprocesses only inherit the environment.
"""
from __future__ import annotations

import atexit
import os
import shutil
import tempfile
from pathlib import Path

import pytest

_TMP = Path(tempfile.mkdtemp(prefix="frugal-tests-"))
atexit.register(shutil.rmtree, _TMP, ignore_errors=True)
os.environ["FRUGAL_CONFIG_DIR"] = str(_TMP / "config")
os.environ["FRUGAL_DATA_DIR"] = str(_TMP / "data")
os.environ["FRUGAL_REPORT_DIR"] = str(_TMP / "data" / "reports")


@pytest.fixture(autouse=True, scope="session")
def _assert_runtime_paths_isolated():
    import config

    assert config.REPORTS_DIR.is_relative_to(_TMP), "config was imported before tests/conftest.py"
    config.init_xdg_dirs()
