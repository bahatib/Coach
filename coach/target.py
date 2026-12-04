"""Resolve what to scan: a local folder, or a git URL that is cloned safely to a temp dir."""

from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlparse

SCP_LIKE = re.compile(r"^[\w.-]+@[\w.-]+:[\w./~-]+$")   # git@github.com:org/repo.git


class TargetError(Exception):
    pass


def is_remote(target: str) -> bool:
    return bool(SCP_LIKE.match(target)) or "://" in target


def validate_url(url: str, allow_http: bool = False, allowed_hosts: Optional[List[str]] = None) -> str:
    """Reject anything that is not a plain https/ssh git URL (blocks file://, ext::, option injection)."""
    url = url.strip()
    if url.startswith("-"):
        raise TargetError("invalid repository URL")
    if SCP_LIKE.match(url):
        host = url.split("@", 1)[1].split(":", 1)[0]
    else:
        p = urlparse(url)
        schemes = {"https", "ssh"} | ({"http"} if allow_http else set())
        if p.scheme not in schemes:
            raise TargetError(f"unsupported URL scheme '{p.scheme}': use https:// or ssh (git@host:org/repo)")
        if not p.hostname:
            raise TargetError("repository URL has no host")
        if p.username or p.password:
            raise TargetError("don't put credentials in the URL; use --token or GITHUB_TOKEN instead")
        host = p.hostname
    if allowed_hosts and "*" not in allowed_hosts and host.lower() not in [h.lower() for h in allowed_hosts]:
        raise TargetError(f"host '{host}' is not allowed (allowed: {', '.join(allowed_hosts)})")
    return url


def repo_name(target: str) -> str:
    t = target.rstrip("/")
    name = t.split(":")[-1].split("/")[-1] if is_remote(t) else Path(t).resolve().name
    return re.sub(r"\.git$", "", name) or "repo"


def _git(args: List[str], cwd: Optional[str] = None, timeout: int = 600, extra_config: Optional[List[str]] = None,
         isolated: bool = False):
    """Run git safely. isolated=True ignores the machine's git config and credential helpers, so a service
    scanning on behalf of others can never use the server's own git login."""
    cfg = ["-c", "protocol.file.allow=never", "-c", "protocol.ext.allow=never",
           "-c", "core.hooksPath=" + os.devnull, "-c", "advice.detachedHead=false"]
    if isolated:
        cfg += ["-c", "credential.helper=", "-c", "core.askPass="]
    for c in extra_config or []:
        cfg += ["-c", c]
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_ASKPASS="echo", GCM_INTERACTIVE="never")
    if isolated:
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        for k in ("GIT_ASKPASS", "SSH_ASKPASS"):
            env.pop(k, None)
        env["GIT_ASKPASS"] = "echo"
    return subprocess.run(["git", *cfg, *args], cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env,
                          stdin=subprocess.DEVNULL)


def _auth_header(url: str, token: str) -> List[str]:
    host = (urlparse(url).hostname or "").lower()
    user = "oauth2" if "gitlab" in host else ("x-token-auth" if "bitbucket" in host else "x-access-token")
    b64 = base64.b64encode(f"{user}:{token}".encode()).decode()
    return [f"http.extraHeader=Authorization: Basic {b64}"]


def _redact(text: str, token: Optional[str]) -> str:
    return text.replace(token, "***") if token else text


@dataclass
class Target:
    original: str
    root: Path
    name: str
    ref: str = ""
    remote: bool = False
    is_git: bool = False
    _tmp: Optional[str] = field(default=None, repr=False)

    def cleanup(self) -> None:
        if self._tmp and os.path.isdir(self._tmp):
            shutil.rmtree(self._tmp, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.cleanup()

    def changed_files(self, base: str) -> List[str]:
        """Files changed relative to `base` (committed + uncommitted + untracked)."""
        if not self.is_git:
            raise TargetError("--diff needs a git repository")
        r = _git(["rev-parse", "--verify", "--quiet", base + "^{commit}"], cwd=str(self.root))
        if r.returncode != 0 and self.remote:
            _git(["fetch", "--quiet", "--depth", "200", "origin", base], cwd=str(self.root))
            r = _git(["rev-parse", "--verify", "--quiet", "FETCH_HEAD^{commit}"], cwd=str(self.root))
            base = "FETCH_HEAD" if r.returncode == 0 else base
        r = _git(["merge-base", base, "HEAD"], cwd=str(self.root))
        point = r.stdout.strip() if r.returncode == 0 and r.stdout.strip() else base
        d = _git(["diff", "--name-only", "--diff-filter=ACMR", point], cwd=str(self.root))
        if d.returncode != 0:
            raise TargetError(f"git diff against '{base}' failed: {d.stderr.strip()[:200]}")
        files = set(x for x in d.stdout.splitlines() if x)
        u = _git(["ls-files", "--others", "--exclude-standard"], cwd=str(self.root))
        files.update(x for x in u.stdout.splitlines() if x)
        return sorted(files)


def resolve(target: str, branch: Optional[str] = None, token: Optional[str] = None, full_history: bool = False,
            allow_http: bool = False, allowed_hosts: Optional[List[str]] = None, timeout: int = 900,
            ambient_auth: bool = True) -> Target:
    """ambient_auth=False (web service): use only the given token - never env tokens, git config or
    credential helpers of the machine running Coach."""
    target = target.strip()
    if not is_remote(target):
        root = Path(target).expanduser().resolve()
        if not root.is_dir():
            raise TargetError(f"folder not found: {target}")
        if branch:
            raise TargetError("--branch only applies to repository URLs; check out the branch locally instead")
        is_git = _git(["rev-parse", "--is-inside-work-tree"], cwd=str(root)).returncode == 0
        ref = ""
        if is_git:
            ref = _git(["rev-parse", "--short", "HEAD"], cwd=str(root)).stdout.strip()
        return Target(target, root, root.name, ref=ref, remote=False, is_git=is_git)

    url = validate_url(target, allow_http=allow_http, allowed_hosts=allowed_hosts)
    if ambient_auth:
        token = token or os.environ.get("COACH_GIT_TOKEN") or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    tmp = tempfile.mkdtemp(prefix="coach-")
    dest = os.path.join(tmp, "repo")
    args = ["clone", "--quiet", "--no-recurse-submodules", "--single-branch"]
    args += ["--filter=blob:none"] if full_history else ["--depth", "1"]
    if branch:
        args += ["--branch", branch]
    args += ["--", url, dest]
    extra = _auth_header(url, token) if token and url.startswith("http") else []
    try:
        r = _git(args, timeout=timeout, extra_config=extra, isolated=not ambient_auth)
    except subprocess.TimeoutExpired:
        shutil.rmtree(tmp, ignore_errors=True)
        raise TargetError(f"cloning timed out after {timeout}s")
    if r.returncode != 0:
        shutil.rmtree(tmp, ignore_errors=True)
        err = _redact(r.stderr.strip(), token)
        if "Remote branch" in err and "not found" in err:
            raise TargetError(f"branch '{branch}' does not exist in {url}")
        if any(s in err for s in ("Authentication failed", "could not read Username", "Repository not found",
                                  "terminal prompts disabled")):
            raise TargetError("cannot access repository: it may be private or misspelled. "
                              "For private repos pass --token or set GITHUB_TOKEN.")
        raise TargetError(f"git clone failed: {err[-300:]}")
    ref = branch or _git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=dest).stdout.strip()
    sha = _git(["rev-parse", "--short", "HEAD"], cwd=dest).stdout.strip()
    return Target(target, Path(dest), repo_name(url), ref=f"{ref}@{sha}" if sha else ref,
                  remote=True, is_git=True, _tmp=tmp)
