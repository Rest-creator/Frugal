"""Code scanners must skip third-party packages whatever the virtualenv is called."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("tool", ["sast-rules", "secret-scanner"])
def test_native_scanners_skip_oddly_named_virtualenv(tmp_path: Path, tool: str) -> None:
    spec = importlib.util.spec_from_file_location(f"scan_{tool}", ROOT / "tools" / tool / "scan.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    bad = "eval(x)\nAPI_KEY = 'abcdefghij0123456789'\n"
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text(bad)
    env = tmp_path / "services" / "cleaning_venv"
    (env / "src").mkdir(parents=True)
    (env / "pyvenv.cfg").write_text("home = /usr/bin\n")
    (env / "src" / "pkg.py").write_text(bad)

    assert {f["file"] for f in mod.analyze(str(tmp_path))} == {str(tmp_path / "app" / "main.py")}
