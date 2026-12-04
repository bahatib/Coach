#!/usr/bin/env bash
# Coach installer - Linux / macOS / WSL
#   curl -fsSL https://raw.githubusercontent.com/Rukundo-Bahati/Coach/main/install.sh | bash
#   ./install.sh                      (from a local checkout)
# Options (env): COACH_REF=<branch|tag>  COACH_SKIP_TOOLS=1  COACH_TOOLS="semgrep gitleaks"
set -euo pipefail

REPO_URL="${COACH_REPO:-https://github.com/Rukundo-Bahati/Coach.git}"
REF="${COACH_REF:-main}"
c_ok=$'\e[32m'; c_warn=$'\e[33m'; c_err=$'\e[31m'; c_off=$'\e[0m'
say()  { printf '%s\n' "$*"; }
die()  { printf '%s%s%s\n' "$c_err" "$*" "$c_off" >&2; exit 1; }

command -v git >/dev/null || die "git is required (sudo apt install git / brew install git)"
PY="$(command -v python3 || command -v python || true)"
[ -n "$PY" ] || die "Python 3.9+ is required (https://www.python.org/downloads/)"
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || die "Python 3.9+ is required"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || echo .)"
if [ -f "$SCRIPT_DIR/pyproject.toml" ]; then
  SRC="$SCRIPT_DIR"; say "Installing Coach from local checkout: $SRC"
  rm -rf "$SRC/build" "$SRC"/*.egg-info   # stale build output would install old code
else
  SRC="git+${REPO_URL}@${REF}"; say "Installing Coach from $REPO_URL ($REF)"
fi

if command -v pipx >/dev/null; then
  # reinstall cleanly: --force can keep a cached copy of the same version (pipx's uv backend)
  pipx uninstall coach-scanner >/dev/null 2>&1 || true
  UV_NO_CACHE=1 PIP_NO_CACHE_DIR=1 pipx install "$SRC"
  BIN="$(pipx environment --value PIPX_BIN_DIR 2>/dev/null || echo "$HOME/.local/bin")"
elif command -v uv >/dev/null; then
  if [ -d "$SRC" ]; then uv tool install --force --reinstall --no-cache "$SRC"; else uv tool install --force "coach-scanner @ $SRC"; fi
  BIN="$(uv tool dir --bin 2>/dev/null || echo "$HOME/.local/bin")"
else
  VENV="$HOME/.coach/venv"
  "$PY" -m venv "$VENV" || die "could not create a virtualenv (Debian/Ubuntu: sudo apt install python3-venv)"
  "$VENV/bin/pip" install -q --upgrade pip
  "$VENV/bin/pip" install -q --upgrade --force-reinstall --no-deps --no-cache-dir "$SRC"
  "$VENV/bin/pip" install -q "$SRC"
  BIN="$HOME/.local/bin"; mkdir -p "$BIN"; ln -sf "$VENV/bin/coach" "$BIN/coach"
fi

COACH="$BIN/coach"; [ -x "$COACH" ] || COACH="$(command -v coach || true)"
[ -n "$COACH" ] || die "install finished but the coach command was not found"
say "${c_ok}✓ $("$COACH" version) installed${c_off}"

if [ "${COACH_SKIP_TOOLS:-0}" != "1" ]; then
  say "Installing scanners (semgrep, gitleaks, osv-scanner, trivy, bandit, ruff)…"
  # shellcheck disable=SC2086
  "$COACH" setup --yes ${COACH_TOOLS:-} || say "${c_warn}Some scanners failed to install; run 'coach doctor' later.${c_off}"
fi

case ":$PATH:" in
  *":$BIN:"*) ;;
  *) say "${c_warn}Add $BIN to your PATH:${c_off}  echo 'export PATH=\"$BIN:\$PATH\"' >> ~/.bashrc && source ~/.bashrc" ;;
esac
say ""
say "Done. Try:  coach scan .            (scan the current folder)"
say "            coach scan https://github.com/user/repo"
say "            coach doctor           (check scanners)"
