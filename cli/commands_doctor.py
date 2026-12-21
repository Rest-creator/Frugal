"""`frugal doctor` — Runtime environment, Docker sandbox, IEM integrity & scanner diagnostics."""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

import config
import frugal_tui as tui
import scope
from sandbox import runner as sandbox_runner

from .common import ROOT, section_header


def _check_python_and_deps() -> dict[str, Any]:
    ver = sys.version_info
    ok = ver >= (3, 11)
    extras: list[str] = []
    for mod in ("textual", "rich"):
        try:
            m = __import__(mod)
            extras.append(f"{mod} {getattr(m, '__version__', 'ok')}")
        except ImportError:
            extras.append(f"{mod}: missing")
    return {
        "name": "python_runtime",
        "required": True,
        "ok": ok,
        "detail": f"Python {ver.major}.{ver.minor}.{ver.micro} ({', '.join(extras)})",
    }


def _check_runtime_dirs(*, init: bool = False) -> dict[str, Any]:
    if init:
        config.init_xdg_dirs()
    try:
        config.FRUGAL_CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        config.FRUGAL_DATA_DIR.mkdir(parents=True, exist_ok=True)
        probe_file = config.FRUGAL_DATA_DIR / ".doctor_rw_test"
        probe_file.write_text("ok", encoding="utf-8")
        probe_file.unlink(missing_ok=True)
    except OSError as exc:
        return {
            "name": "runtime_dirs",
            "required": True,
            "ok": False,
            "detail": f"Directory not writable: {exc}",
        }
    pol = scope.load_scope(config.SCOPE_FILE)
    scope_lbl = "configured" if pol else "unconfigured (fail-closed)"
    mode = "XDG" if config.USE_XDG_RUNTIME else "repo-local"
    return {
        "name": "runtime_dirs",
        "required": True,
        "ok": True,
        "detail": f"mode={mode} · scope={config.SCOPE_FILE} ({scope_lbl}) · reports={config.REPORT_DIR}",
    }


def _check_docker_and_image() -> dict[str, Any]:
    ok, detail = sandbox_runner.docker_available()
    if not ok:
        return {"name": "docker_sandbox", "required": True, "ok": False, "detail": detail}
    img = sandbox_runner.detect_python_image()
    if not img:
        return {
            "name": "docker_sandbox",
            "required": True,
            "ok": False,
            "detail": f"{detail}, but no local Python image found ({', '.join(config.DEFAULT_SANDBOX_PYTHON_IMAGES)})",
        }
    return {"name": "docker_sandbox", "required": True, "ok": True, "detail": f"{detail} · image={img}"}


def _check_sandbox_out_permissions() -> dict[str, Any]:
    """Execute a live `--cap-drop=ALL --read-only --network=none --user uid:gid` write check."""
    with tempfile.TemporaryDirectory(prefix="frugal-doctor-") as tmp:
        tmp_dir = Path(tmp)
        script = tmp_dir / "write_check.py"
        out_dir = tmp_dir / "out"
        out_dir.mkdir(parents=True, exist_ok=True)
        script.write_text(
            "from pathlib import Path\n"
            "Path('/sandbox/out/doctor_check.txt').write_text('frugal-sandbox-ok')\n"
            "print('WRITE_OK')\n",
            encoding="utf-8",
        )
        res = sandbox_runner.run_python_in_sandbox(
            script_path=script,
            args=[],
            mounts=[(out_dir, "/sandbox/out", False)],
            timeout_s=15,
            network_target=None,
        )
        out_file = out_dir / "doctor_check.txt"
        uid_gid = f"{os.getuid()}:{os.getgid()}" if hasattr(os, "getuid") else "default"
        if res.ok and res.returncode == 0 and out_file.exists() and out_file.read_text().strip() == "frugal-sandbox-ok":
            return {
                "name": "sandbox_out_write",
                "required": True,
                "ok": True,
                "detail": f"/sandbox/out writable under --cap-drop=ALL --read-only --user {uid_gid}",
            }
        err = res.error or (res.stderr or res.stdout).strip().splitlines()[-1:] or ["unknown sandbox write error"]
        err_msg = err if isinstance(err, str) else err[0]
        return {"name": "sandbox_out_write", "required": True, "ok": False, "detail": err_msg}


def _check_iem_hashes() -> dict[str, Any]:
    if str(ROOT / "iem") not in sys.path:
        sys.path.insert(0, str(ROOT / "iem"))
    import integrity_check  # noqa: E402

    ok, problems = integrity_check.check()
    total = 0
    has_upg_safety = False
    try:
        manifest = json.loads(config.PROTECTED_MANIFEST_FILE.read_text())
        files = manifest.get("files", {})
        total = len(files)
        has_upg_safety = "UPG-SAFETY-001-scope-and-rate-policy.json" in files
    except (OSError, json.JSONDecodeError):
        pass
    if ok and has_upg_safety:
        return {
            "name": "iem_upg_safety_hashes",
            "required": True,
            "ok": True,
            "detail": f"SEALED ({total}/{total} SHA-256 hashes intact, including UPG-SAFETY-001)",
        }
    return {
        "name": "iem_upg_safety_hashes",
        "required": True,
        "ok": False,
        "detail": "; ".join(problems) if problems else "UPG-SAFETY-001 missing from protected manifest",
    }


def _check_nuclei_availability() -> dict[str, Any]:
    image = "projectdiscovery/nuclei:latest"
    ok, detail = sandbox_runner.image_available(image)
    return {
        "name": "nuclei_scanner",
        "required": False,
        "ok": ok,
        "detail": f"image ready ({detail})" if ok else f"MISSING_IMAGE — run: docker pull {image}",
    }


def _check_local_ai_agents() -> dict[str, Any]:
    from ai import detect_installed_agents, resolve_agent  # noqa: E402

    found = detect_installed_agents()
    active, detail = resolve_agent()
    if found:
        names = ", ".join(item["name"] for item in found)
        active_str = f"active={active} (config ai_agent={config.AI_AGENT})" if active else detail
        return {
            "name": "local_ai_agents",
            "required": False,
            "ok": active is not None,
            "detail": f"detected: {names} · {active_str}",
        }
    return {
        "name": "local_ai_agents",
        "required": False,
        "ok": False,
        "detail": f"optional — none found on PATH (supported: claude, agy, codex, gemini)",
    }


def run_doctor_checks(*, init: bool = False) -> dict[str, Any]:
    checks = [
        _check_python_and_deps(),
        _check_runtime_dirs(init=init),
        _check_docker_and_image(),
        _check_sandbox_out_permissions(),
        _check_iem_hashes(),
        _check_nuclei_availability(),
        _check_local_ai_agents(),
    ]
    all_required_ok = all(c["ok"] for c in checks if c["required"])
    return {"ok": all_required_ok, "checks": checks}


def cmd_doctor(args: argparse.Namespace) -> int:
    report = run_doctor_checks(init=bool(getattr(args, "init", False)))
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return 0 if report["ok"] else 1

    section_header("Frugal Doctor  ·  Runtime & Sandbox Diagnostics")
    for chk in report["checks"]:
        if chk["ok"]:
            badge = tui.badge("PASS")
        elif chk["required"]:
            badge = tui.badge("FAIL")
        else:
            badge = tui.badge("WARN")
        print(f"  {badge}  {tui.style(chk['name'].ljust(24), tui.WHITE)} {tui.style(chk['detail'], tui.DIM)}")
    print()
    if report["ok"]:
        print(f"  {tui.style('All required checks passed. Run `frugal` to launch the live console.', f'1;{tui.EMERALD}')}")
    else:
        print(f"  {tui.style('One or more required checks failed — review details above.', f'1;{tui.RED}')}")
    print()
    return 0 if report["ok"] else 1
