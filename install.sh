#!/usr/bin/env bash
# Frugal single-command installer (Claude-Code-style)
# Installs `frugal` globally via `uv tool install` (or `pipx`), initializes
# XDG config/data directories, and runs `frugal doctor` to verify the sandbox.
set -euo pipefail

BOLD="\033[1m"
CYAN="\033[36m"
GREEN="\033[32m"
YELLOW="\033[33m"
RED="\033[31m"
DIM="\033[2m"
RESET="\033[0m"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

info()  { printf "${CYAN}▸${RESET} %s\n" "$1"; }
ok()    { printf "${GREEN}✔${RESET} %s\n" "$1"; }
warn()  { printf "${YELLOW}!${RESET} %s\n" "$1"; }
fail()  { printf "${RED}✖${RESET} %s\n" "$1" >&2; exit 1; }

printf "\n${BOLD}${CYAN}FRUGAL V1.4${RESET} ${DIM}— Autonomous Defensive Probing & Self-Learning CLI Installer${RESET}\n\n"

# 1. Verify Python 3.11+
info "Checking Python 3.11+..."
PYTHON_BIN=""
for cand in python3 python3.13 python3.12 python3.11; do
    if command -v "$cand" >/dev/null 2>&1; then
        if "$cand" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
            PYTHON_BIN="$cand"
            break
        fi
    fi
done
[[ -n "$PYTHON_BIN" ]] || fail "Python 3.11+ is required. Install Python 3.11+ and re-run."
PY_VER="$("$PYTHON_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")')"
ok "Found $PYTHON_BIN ($PY_VER)"

# 2. Verify Docker
info "Checking Docker runtime..."
if ! command -v docker >/dev/null 2>&1; then
    fail "Docker CLI not found in PATH. Install Docker and re-run."
fi
if ! DOCKER_VER="$(docker info --format '{{.ServerVersion}}' 2>/dev/null)"; then
    fail "Docker daemon is not reachable. Start Docker (or add your user to the docker group) and re-run."
fi
ok "Docker daemon reachable (v$DOCKER_VER)"

# 3. Install globally via `uv tool install` (fallback: `pipx install`)
INSTALL_SRC="${FRUGAL_INSTALL_SOURCE:-$SCRIPT_DIR}"
EDITABLE_FLAG=()
if [[ -f "$INSTALL_SRC/pyproject.toml" && "${FRUGAL_NON_EDITABLE:-0}" != "1" ]]; then
    EDITABLE_FLAG=(-e)
fi

if command -v uv >/dev/null 2>&1; then
    info "Installing frugal globally with uv tool install..."
    uv tool install --force "${EDITABLE_FLAG[@]}" "$INSTALL_SRC"
    ok "Installed frugal via uv tool"
elif command -v pipx >/dev/null 2>&1; then
    info "Installing frugal globally with pipx..."
    pipx install --force "${EDITABLE_FLAG[@]}" "$INSTALL_SRC"
    ok "Installed frugal via pipx"
else
    fail "Neither 'uv' nor 'pipx' was found. Install uv (https://docs.astral.sh/uv/) or pipx and re-run."
fi

# Ensure ~/.local/bin is in PATH for verification
export PATH="$HOME/.local/bin:$PATH"
if ! command -v frugal >/dev/null 2>&1; then
    fail "'frugal' binary not found on PATH after install. Add \$HOME/.local/bin to your PATH."
fi

# 4. Initialize XDG directories & run `frugal doctor`
info "Initializing ~/.config/frugal and verifying sandbox with 'frugal doctor --init'..."
frugal doctor --init

printf "\n${BOLD}${GREEN}Installation complete!${RESET}\n"
printf "  Config dir : ${CYAN}%s${RESET}\n" "${XDG_CONFIG_HOME:-$HOME/.config}/frugal"
printf "  Data dir   : ${CYAN}%s${RESET}\n" "${XDG_DATA_HOME:-$HOME/.local/share}/frugal"
if [[ ":$PATH:" != *":$HOME/.local/bin:"* ]]; then
    warn "Add ~/.local/bin to your shell profile: export PATH=\"\$HOME/.local/bin:\$PATH\""
fi
printf "\n  Run ${BOLD}${CYAN}frugal${RESET} from any directory to launch the live console.\n\n"
