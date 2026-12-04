"""External tool discovery and one-command installation (`coach setup`).

Binaries (gitleaks, osv-scanner, trivy) are downloaded from their official GitHub releases into
~/.coach/bin and verified against the release checksum file. Python tools (semgrep, bandit, ruff)
go into a private virtualenv at ~/.coach/tools so they never clash with the user's Python.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional

from .config import COACH_HOME

BIN_DIR = COACH_HOME / "bin"
TOOLS_VENV = COACH_HOME / "tools"
IS_WINDOWS = os.name == "nt"
VENV_BIN = TOOLS_VENV / ("Scripts" if IS_WINDOWS else "bin")


def extend_path() -> None:
    """Make tools installed by `coach setup` visible to subprocesses."""
    parts = os.environ.get("PATH", "").split(os.pathsep)
    for d in (str(VENV_BIN), str(BIN_DIR)):
        if d not in parts:
            parts.insert(0, d)
    os.environ["PATH"] = os.pathsep.join(parts)


def which(name: str) -> Optional[str]:
    extend_path()
    return shutil.which(name)


@dataclass
class Tool:
    name: str
    purpose: str
    kind: str                       # "binary" | "pip" | "manual"
    repo: str = ""                  # GitHub owner/repo for binary releases
    asset_patterns: Dict[str, str] = field(default_factory=dict)   # "linux-x86_64" -> regex
    pip_name: str = ""
    manual: str = ""                # install hint for manual tools
    version_args: List[str] = field(default_factory=lambda: ["--version"])
    core: bool = False              # installed by plain `coach setup`

    def path(self) -> Optional[str]:
        return which(self.name)

    def version(self) -> str:
        p = self.path()
        if not p:
            return ""
        try:
            out = subprocess.run([p, *self.version_args], capture_output=True, text=True, timeout=60)
            text = (out.stdout or out.stderr).strip().splitlines()
            m = re.search(r"\d+\.\d+(\.\d+)?", " ".join(text[:3]))
            return m.group(0) if m else (text[0][:40] if text else "")
        except (OSError, subprocess.SubprocessError):
            return ""

    def install_hint(self) -> str:
        if self.kind in ("binary", "pip"):
            return f"coach setup {self.name}"
        return self.manual


TOOLS: Dict[str, Tool] = {t.name: t for t in [
    Tool("semgrep", "SAST for 30+ languages", "pip", pip_name="semgrep", core=True),
    Tool("gitleaks", "leaked secrets / API keys", "binary", repo="gitleaks/gitleaks", core=True,
         version_args=["version"],
         asset_patterns={"linux-x86_64": r"linux_x64\.tar\.gz$", "linux-arm64": r"linux_arm64\.tar\.gz$",
                         "darwin-x86_64": r"darwin_x64\.tar\.gz$", "darwin-arm64": r"darwin_arm64\.tar\.gz$",
                         "windows-x86_64": r"windows_x64\.zip$"}),
    Tool("osv-scanner", "vulnerable dependencies (all ecosystems)", "binary", repo="google/osv-scanner", core=True,
         asset_patterns={"linux-x86_64": r"linux_amd64$", "linux-arm64": r"linux_arm64$",
                         "darwin-x86_64": r"darwin_amd64$", "darwin-arm64": r"darwin_arm64$",
                         "windows-x86_64": r"windows_amd64\.exe$"}),
    Tool("trivy", "IaC misconfigurations, SBOM, dependency fallback", "binary", repo="aquasecurity/trivy", core=True,
         asset_patterns={"linux-x86_64": r"Linux-64bit\.tar\.gz$", "linux-arm64": r"Linux-ARM64\.tar\.gz$",
                         "darwin-x86_64": r"macOS-64bit\.tar\.gz$", "darwin-arm64": r"macOS-ARM64\.tar\.gz$",
                         "windows-x86_64": r"windows-64bit\.zip$"}),
    Tool("bandit", "Python security checks", "pip", pip_name="bandit", core=True),
    Tool("ruff", "Python code quality", "pip", pip_name="ruff", core=True),
    Tool("gosec", "Go security checks", "manual", manual="go install github.com/securego/gosec/v2/cmd/gosec@latest",
         version_args=["-version"]),
    Tool("brakeman", "Ruby on Rails security", "manual", manual="gem install brakeman"),
    Tool("eslint", "JavaScript/TypeScript quality (uses the project's own ESLint config)", "manual",
         manual="npm install --save-dev eslint (in the project)"),
    Tool("cppcheck", "C/C++ bugs", "manual", manual="sudo apt install cppcheck  |  brew install cppcheck"),
]}


def platform_key() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "x64": "x86_64", "aarch64": "arm64"}.get(machine, machine)
    return f"{system}-{arch}"


def _http_get(url: str, timeout: int = 120) -> bytes:
    headers = {"User-Agent": "coach-installer", "Accept": "application/octet-stream, application/json"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and "api.github.com" in url:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310 - fixed https URLs only
        return resp.read()


class InstallError(Exception):
    pass


def _install_binary(tool: Tool, log: Callable[[str], None]) -> str:
    key = platform_key()
    pattern = tool.asset_patterns.get(key)
    if not pattern:
        raise InstallError(f"no prebuilt {tool.name} for {key}; see https://github.com/{tool.repo}")
    release = json.loads(_http_get(f"https://api.github.com/repos/{tool.repo}/releases/latest"))
    assets = release.get("assets", [])
    asset = next((a for a in assets if re.search(pattern, a["name"])), None)
    if not asset:
        raise InstallError(f"{tool.name} {release.get('tag_name')}: no asset matching {pattern}")
    log(f"downloading {asset['name']} ({release.get('tag_name')})")
    data = _http_get(asset["browser_download_url"], timeout=600)

    # verify against the release's checksum file when one is published
    sums = next((a for a in assets if re.search(r"(checksums|SHA256SUMS)", a["name"], re.I)
                 and not a["name"].endswith((".sig", ".pem", ".asc"))), None)
    if sums:
        expected = None
        for line in _http_get(sums["browser_download_url"]).decode().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[-1].lstrip("*").endswith(asset["name"]):
                expected = parts[0].lower()
        actual = hashlib.sha256(data).hexdigest()
        if expected and expected != actual:
            raise InstallError(f"checksum mismatch for {asset['name']} - download refused")
        log("checksum verified" if expected else "no checksum entry found (continuing)")

    exe = tool.name + (".exe" if IS_WINDOWS else "")
    if asset["name"].endswith(".tar.gz"):
        with tarfile.open(fileobj=io.BytesIO(data)) as tf:
            member = next((m for m in tf.getmembers() if m.isfile() and Path(m.name).name == exe), None)
            if not member:
                raise InstallError(f"{exe} not found inside {asset['name']}")
            payload = tf.extractfile(member).read()
    elif asset["name"].endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            name = next((n for n in zf.namelist() if Path(n).name == exe), None)
            if not name:
                raise InstallError(f"{exe} not found inside {asset['name']}")
            payload = zf.read(name)
    else:
        payload = data
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    dest = BIN_DIR / exe
    tmp = dest.with_suffix(".part")
    tmp.write_bytes(payload)
    tmp.chmod(tmp.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    tmp.replace(dest)
    return str(dest)


def _pick_python_for_tools() -> str:
    """semgrep lags behind new Python releases; prefer a supported interpreter when available."""
    if sys.version_info < (3, 14):
        return sys.executable
    for cand in ("python3.13", "python3.12", "python3.11", "python3.10"):
        p = shutil.which(cand)
        if p:
            return p
    uv = shutil.which("uv")
    if uv:
        try:
            out = subprocess.run([uv, "python", "find", "3.12"], capture_output=True, text=True, timeout=60)
            if out.returncode == 0 and out.stdout.strip():
                return out.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass
    return sys.executable


def _install_pip(tool: Tool, log: Callable[[str], None]) -> str:
    py = VENV_BIN / ("python.exe" if IS_WINDOWS else "python")
    if not py.exists():
        base = _pick_python_for_tools()
        log(f"creating tools environment {TOOLS_VENV} (python: {base})")
        r = subprocess.run([base, "-m", "venv", str(TOOLS_VENV)], capture_output=True, text=True)
        if r.returncode != 0:
            raise InstallError(f"could not create virtualenv: {r.stderr.strip()[-300:]}")
        subprocess.run([str(py), "-m", "pip", "install", "-q", "--upgrade", "pip"], capture_output=True)
    log(f"pip install {tool.pip_name}")
    r = subprocess.run([str(py), "-m", "pip", "install", "-q", "--upgrade", tool.pip_name],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise InstallError(r.stderr.strip()[-500:] or "pip failed")
    exe = VENV_BIN / (tool.name + (".exe" if IS_WINDOWS else ""))
    if not exe.exists():
        raise InstallError(f"{tool.name} installed but {exe} not found")
    return str(exe)


def install(name: str, log: Callable[[str], None] = lambda m: None) -> str:
    tool = TOOLS.get(name)
    if not tool:
        raise InstallError(f"unknown tool '{name}'. Known: {', '.join(TOOLS)}")
    if tool.kind == "binary":
        return _install_binary(tool, log)
    if tool.kind == "pip":
        return _install_pip(tool, log)
    raise InstallError(f"{name} must be installed manually: {tool.manual}")


def status() -> List[Dict]:
    rows = []
    for t in TOOLS.values():
        p = t.path()
        rows.append({"name": t.name, "purpose": t.purpose, "installed": bool(p), "path": p or "",
                     "version": t.version() if p else "", "core": t.core, "hint": t.install_hint()})
    return rows


def run_tool(cmd: List[str], cwd: Optional[str] = None, timeout: int = 900, env: Optional[Dict] = None):
    """subprocess.run wrapper with PATH extended and a safe environment."""
    extend_path()
    full_env = dict(os.environ)
    full_env.update({"SEMGREP_SEND_METRICS": "off", "NO_COLOR": "1"})
    if env:
        full_env.update(env)
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=full_env,
                          stdin=subprocess.DEVNULL)


def temp_file(suffix: str) -> str:
    fd, path = tempfile.mkstemp(prefix="coach-", suffix=suffix)
    os.close(fd)
    return path
