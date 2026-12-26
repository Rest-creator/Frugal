"""Hardened Docker sandbox runner for Frugal V1 (stdlib-only).

Enforces strict container isolation for both external scanners and untrusted
IGM-generated candidate scripts:
  - `--rm` (ephemeral containers)
  - `--cap-drop=ALL` & `--security-opt=no-new-privileges:true`
  - `--pids-limit=256`, `--cpus=1.0`, `--memory=512m`
  - `--read-only` rootfs + `--tmpfs /tmp:rw,noexec,nosuid,size=64m`
  - `--network=none` by default; container network access is ONLY permitted
    when an explicit `target` is supplied AND passes `scope.validate_target()`.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402
import scope  # noqa: E402

_CACHED_PYTHON_IMAGE: str | None = None


@dataclass(frozen=True)
class DockerRunResult:
    ok: bool
    returncode: int
    stdout: str
    stderr: str
    error: str | None = None
    timed_out: bool = False


@dataclass(frozen=True)
class SmokeResult:
    """Outcome of actually executing a tool image inside the hardened sandbox."""
    ok: bool
    detail: str
    duration_ms: int


def _coerce_text(val: str | bytes | None) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def image_available(image: str) -> tuple[bool, str]:
    """Fast local check (`docker image inspect`) so tools don't hang pulling missing images."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return False, "docker CLI not found in PATH"
    try:
        proc = subprocess.run(
            [docker_bin, "image", "inspect", image],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"docker image inspect failed for {image}: {exc}"
    if proc.returncode != 0:
        return False, f"Docker image '{image}' is not pulled locally (run `docker pull {image}`)."
    return True, image


def smoke_test(
    image: str,
    smoke_args: list[str],
    *,
    cap_add: tuple[str, ...] = (),
    env: dict[str, str] | None = None,
    timeout: int = 30,
) -> SmokeResult:
    """Prove a Docker tool actually RUNS in the hardened sandbox, not just that
    its layers are present locally.

    Runs a trivial, offline invocation (typically `--version`/`-version`) under
    the exact same contract real scans use — `--cap-drop=ALL`,
    `--security-opt=no-new-privileges`, `--read-only` rootfs, tmpfs `/tmp`,
    `--network=none` — so the readiness badge reflects "the tool executed here"
    rather than "the image file exists". This catches images that are pulled but
    broken under the sandbox (changed entrypoint, needs a writable rootfs, wrong
    arch, corrupt layers) — failures the old image-inspect check reported as
    "ready".
    """
    ok, detail = docker_available()
    if not ok:
        return SmokeResult(ok=False, detail=detail, duration_ms=0)
    img_ok, img_detail = image_available(image)
    if not img_ok:
        return SmokeResult(ok=False, detail=img_detail, duration_ms=0)
    if not smoke_args:
        return SmokeResult(ok=False, detail="no smoke command defined for this tool", duration_ms=0)

    # HOME=/tmp keeps version/help probes from tripping over the read-only rootfs
    # when a tool writes a dotfile or cache on startup; /tmp is the writable tmpfs.
    smoke_env = {"HOME": "/tmp"}
    if env:
        smoke_env.update(env)
    cmd = build_docker_command(
        image,
        list(smoke_args),
        network_mode="none",
        cap_add=cap_add,
        env=smoke_env,
    )
    start = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        dur = int((time.monotonic() - start) * 1000)
        return SmokeResult(ok=False, detail=f"sandbox smoke timed out after {timeout}s", duration_ms=dur)
    except OSError as exc:
        dur = int((time.monotonic() - start) * 1000)
        return SmokeResult(ok=False, detail=f"docker run failed: {exc}", duration_ms=dur)
    dur = int((time.monotonic() - start) * 1000)
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout).strip().splitlines()[-1:]
        why = tail[0].strip() if tail else "no output"
        return SmokeResult(ok=False, detail=f"ran but exited {proc.returncode}: {why}"[:200], duration_ms=dur)
    first = (proc.stdout or proc.stderr).strip().splitlines()[:1]
    banner = first[0].strip()[:120] if first else "ran in sandbox"
    return SmokeResult(ok=True, detail=banner, duration_ms=dur)


def docker_available() -> tuple[bool, str]:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return False, "docker CLI not found in PATH"
    try:
        proc = subprocess.run(
            [docker_bin, "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"docker daemon unreachable: {exc}"
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip().splitlines()[:1]
        return False, f"docker daemon error: {msg[0] if msg else 'unknown'}"
    return True, f"docker {proc.stdout.strip()}"


def detect_python_image(candidates: tuple[str, ...] = config.DEFAULT_SANDBOX_PYTHON_IMAGES) -> str | None:
    """Return the first locally available Python-capable container image."""
    global _CACHED_PYTHON_IMAGE
    if _CACHED_PYTHON_IMAGE is not None:
        return _CACHED_PYTHON_IMAGE

    docker_bin = shutil.which("docker")
    if not docker_bin:
        return None

    for image in candidates:
        try:
            proc = subprocess.run(
                [docker_bin, "image", "inspect", image],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if proc.returncode == 0:
                _CACHED_PYTHON_IMAGE = image
                return image
        except (OSError, subprocess.TimeoutExpired):
            continue
    return None


def _check_network_scope(
    network_mode: str,
    target: str | None,
    *,
    scope_policy: dict | None = None,
    scope_path: Path = config.SCOPE_FILE,
) -> tuple[bool, str | None]:
    if network_mode == "none":
        return True, None
    if not target:
        return (
            False,
            f"SCOPE BLOCKED: network_mode='{network_mode}' requires an explicit authorized `target`.",
        )
    allowed, reason = scope.validate_target(target, policy=scope_policy, scope_path=scope_path)
    if not allowed:
        return False, f"SCOPE BLOCKED: {reason}"
    return True, None


def build_docker_command(
    image: str,
    tool_args: list[str],
    *,
    mounts: list[tuple[Path, str, bool]] | None = None,
    mount_path: Path | None = None,
    mount_target: str = "/target",
    cache_volume: tuple[str, str] | None = None,
    network_mode: str = "none",
    env: dict[str, str] | None = None,
    cpus: str = config.DEFAULT_SANDBOX_CPUS,
    memory: str = config.DEFAULT_SANDBOX_MEMORY,
    pids_limit: int = config.DEFAULT_SANDBOX_PIDS_LIMIT,
    read_only_rootfs: bool = True,
    tmpfs_spec: str = config.DEFAULT_SANDBOX_TMPFS_SPEC,
    user: str | None = None,
    cap_add: tuple[str, ...] = (),
    container_name: str | None = None,
) -> list[str]:
    """Assemble the hardened `docker run` argument vector."""
    cmd = [
        "docker",
        "run",
        "--rm",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        f"--pids-limit={pids_limit}",
        f"--cpus={cpus}",
        f"--memory={memory}",
        f"--network={network_mode}",
    ]
    # Caps are dropped by default; a scanner may add back a narrow read-only
    # capability (e.g. DAC_READ_SEARCH so root can read 0600 files on a repo
    # mounted read-only) without regaining write or network privileges.
    for cap in cap_add:
        cmd.append(f"--cap-add={cap}")
    if container_name:
        cmd.extend(["--name", container_name])
    if user:
        cmd.extend(["--user", user])
    if read_only_rootfs:
        cmd.append("--read-only")
    if tmpfs_spec:
        cmd.extend(["--tmpfs", tmpfs_spec])

    if mount_path is not None:
        resolved = mount_path.expanduser().resolve()
        if resolved.is_file():
            dest = f"{mount_target.rstrip('/')}/{resolved.name}"
            cmd.extend(["-v", f"{resolved}:{dest}:ro"])
        else:
            cmd.extend(["-v", f"{resolved}:{mount_target}:ro"])

    if mounts:
        for host_path, container_dest, is_ro in mounts:
            resolved = host_path.expanduser().resolve()
            mode = "ro" if is_ro else "rw"
            cmd.extend(["-v", f"{resolved}:{container_dest}:{mode}"])

    if cache_volume is not None:
        vol_name, container_dir = cache_volume
        cmd.extend(["-v", f"{vol_name}:{container_dir}"])

    if env:
        for k, v in env.items():
            cmd.extend(["-e", f"{k}={v}"])

    cmd.append(image)
    cmd.extend(tool_args)
    return cmd


def run_docker_tool(
    image: str,
    tool_args: list[str],
    *,
    mount_path: Path | None = None,
    mount_target: str = "/target",
    mounts: list[tuple[Path, str, bool]] | None = None,
    cache_volume: tuple[str, str] | None = None,
    network_mode: str = "none",
    target: str | None = None,
    scope_policy: dict | None = None,
    scope_path: Path = config.SCOPE_FILE,
    env: dict[str, str] | None = None,
    timeout: int = 180,
    cpus: str = config.DEFAULT_SANDBOX_CPUS,
    memory: str = config.DEFAULT_SANDBOX_MEMORY,
    pids_limit: int = config.DEFAULT_SANDBOX_PIDS_LIMIT,
    read_only_rootfs: bool = True,
    tmpfs_spec: str = config.DEFAULT_SANDBOX_TMPFS_SPEC,
    user: str | None = None,
    cap_add: tuple[str, ...] = (),
    on_line: Callable[[str, str], None] | None = None,
) -> DockerRunResult:
    """Execute a container image with strict scope, privilege, and resource bounds.

    When `on_line` is given, stdout/stderr are streamed to it line-by-line as the
    container produces them (`on_line(stream_name, text)`, stream_name "stdout" or
    "stderr"), instead of only becoming visible once the container exits — so a
    long-running scanner's output can drive a live terminal in real time. The full
    text is still accumulated and returned in the final `DockerRunResult`, so every
    existing caller's post-hoc parsing (e.g. JSONL finding extraction) is unaffected.
    """
    scope_ok, scope_err = _check_network_scope(
        network_mode, target, scope_policy=scope_policy, scope_path=scope_path
    )
    if not scope_ok:
        return DockerRunResult(ok=False, returncode=2, stdout="", stderr="", error=scope_err)

    if mount_path is not None and not mount_path.expanduser().resolve().exists():
        return DockerRunResult(
            ok=False,
            returncode=2,
            stdout="",
            stderr="",
            error=f"target path does not exist: {mount_path}",
        )
    if mounts:
        for host_path, _dest, _ro in mounts:
            if not host_path.expanduser().resolve().exists():
                return DockerRunResult(
                    ok=False,
                    returncode=2,
                    stdout="",
                    stderr="",
                    error=f"mount path does not exist: {host_path}",
                )

    ok, detail = docker_available()
    if not ok:
        return DockerRunResult(ok=False, returncode=-1, stdout="", stderr="", error=detail)

    cname = f"frugal-sbx-{uuid.uuid4().hex[:10]}"
    cmd = build_docker_command(
        image,
        tool_args,
        mounts=mounts,
        mount_path=mount_path,
        mount_target=mount_target,
        cache_volume=cache_volume,
        network_mode=network_mode,
        env=env,
        cpus=cpus,
        memory=memory,
        pids_limit=pids_limit,
        read_only_rootfs=read_only_rootfs,
        tmpfs_spec=tmpfs_spec,
        user=user,
        cap_add=cap_add,
        container_name=cname,
    )

    if on_line is None:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            # Best-effort stop orphaned container so it does not linger after timeout
            try:
                subprocess.run(["docker", "rm", "-f", cname], capture_output=True, text=True, timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                pass
            return DockerRunResult(
                ok=False,
                returncode=124,
                stdout=_coerce_text(exc.stdout),
                stderr=_coerce_text(exc.stderr),
                error=f"docker container timed out after {timeout}s ({image})",
                timed_out=True,
            )
        except OSError as exc:
            return DockerRunResult(ok=False, returncode=-1, stdout="", stderr="", error=str(exc))

        return DockerRunResult(
            ok=True,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            error=None,
        )

    return _run_streaming(cmd, cname, image, timeout, on_line)


def _run_streaming(
    cmd: list[str],
    cname: str,
    image: str,
    timeout: int,
    on_line: Callable[[str, str], None],
) -> DockerRunResult:
    """`docker run` variant that tails stdout/stderr line-by-line as they arrive."""
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    except OSError as exc:
        return DockerRunResult(ok=False, returncode=-1, stdout="", stderr="", error=str(exc))

    out_lines: list[str] = []
    err_lines: list[str] = []

    def _pump(stream, stream_name: str, sink: list[str]) -> None:
        for line in iter(stream.readline, ""):
            sink.append(line)
            try:
                on_line(stream_name, line.rstrip("\n"))
            except Exception:
                pass
        stream.close()

    t_out = threading.Thread(target=_pump, args=(proc.stdout, "stdout", out_lines), daemon=True)
    t_err = threading.Thread(target=_pump, args=(proc.stderr, "stderr", err_lines), daemon=True)
    t_out.start()
    t_err.start()

    try:
        returncode = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        t_out.join(timeout=5)
        t_err.join(timeout=5)
        try:
            subprocess.run(["docker", "rm", "-f", cname], capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass
        return DockerRunResult(
            ok=False,
            returncode=124,
            stdout="".join(out_lines),
            stderr="".join(err_lines),
            error=f"docker container timed out after {timeout}s ({image})",
            timed_out=True,
        )

    t_out.join(timeout=5)
    t_err.join(timeout=5)

    return DockerRunResult(
        ok=True,
        returncode=returncode,
        stdout="".join(out_lines),
        stderr="".join(err_lines),
        error=None,
    )


def run_python_in_sandbox(
    script_path: Path,
    args: list[str],
    mounts: list[tuple[Path, str, bool]] | None = None,
    timeout_s: int = 30,
    network_target: str | None = None,
    *,
    image: str | None = None,
    scope_policy: dict | None = None,
    scope_path: Path = config.SCOPE_FILE,
    cpus: str = config.DEFAULT_SANDBOX_CPUS,
    memory: str = config.DEFAULT_SANDBOX_MEMORY,
    user: str | None = None,
    on_line: Callable[[str, str], None] | None = None,
) -> DockerRunResult:
    """Run an untrusted Python script inside an isolated, read-only container."""
    resolved_script = script_path.expanduser().resolve()
    if not resolved_script.exists():
        return DockerRunResult(
            ok=False,
            returncode=2,
            stdout="",
            stderr="",
            error=f"script does not exist: {resolved_script}",
        )

    network_mode = "bridge" if network_target else "none"
    scope_ok, scope_err = _check_network_scope(
        network_mode, network_target, scope_policy=scope_policy, scope_path=scope_path
    )
    if not scope_ok:
        return DockerRunResult(ok=False, returncode=2, stdout="", stderr="", error=scope_err)

    ok, detail = docker_available()
    if not ok:
        return DockerRunResult(ok=False, returncode=-1, stdout="", stderr="", error=detail)

    chosen_image = image or detect_python_image()
    if not chosen_image:
        return DockerRunResult(
            ok=False,
            returncode=-1,
            stdout="",
            stderr="",
            error=(
                "No local Python container image found for sandbox execution "
                f"(checked: {', '.join(config.DEFAULT_SANDBOX_PYTHON_IMAGES)})."
            ),
        )

    effective_user = user
    if effective_user is None and hasattr(os, "getuid") and hasattr(os, "getgid"):
        effective_user = f"{os.getuid()}:{os.getgid()}"

    container_script = "/sandbox/script.py"
    all_mounts: list[tuple[Path, str, bool]] = [(resolved_script, container_script, True)]
    if mounts:
        all_mounts.extend(mounts)

    return run_docker_tool(
        chosen_image,
        ["python3", "-B", container_script, *args],
        mounts=all_mounts,
        network_mode=network_mode,
        target=network_target,
        scope_policy=scope_policy,
        scope_path=scope_path,
        timeout=timeout_s,
        cpus=cpus,
        memory=memory,
        user=effective_user,
        on_line=on_line,
    )
