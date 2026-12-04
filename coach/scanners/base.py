"""Scanner plumbing: project inventory (Context) and the Scanner base class."""

from __future__ import annotations

import fnmatch
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from ..config import Config
from ..models import Finding
from ..tools import TOOLS, run_tool, which

EXT_LANG = {
    ".py": "python", ".pyw": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "scala",
    ".php": "php", ".rb": "ruby", ".go": "go", ".rs": "rust", ".swift": "swift",
    ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp",
    ".cs": "csharp", ".dart": "dart", ".ex": "elixir", ".exs": "elixir",
    ".sh": "bash", ".bash": "bash", ".tf": "terraform", ".sol": "solidity",
}

LOCKFILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "requirements.txt", "Pipfile.lock",
    "poetry.lock", "uv.lock", "pdm.lock", "go.mod", "go.sum", "Cargo.lock", "Gemfile.lock", "composer.lock",
    "pom.xml", "gradle.lockfile", "build.gradle", "build.gradle.kts", "packages.lock.json", "mix.lock",
    "pubspec.lock", "conan.lock", "package.json", "pyproject.toml", "Pipfile", "Gemfile", "composer.json",
}

IAC_NAMES = {"Dockerfile", "Containerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml",
             "compose.yaml", "Chart.yaml"}
IAC_EXT = {".tf", ".tfvars", ".hcl", ".bicep"}


# manifest -> lockfiles that pin exact versions (any of them, same folder or a parent folder)
LOCK_FOR = {
    "package.json": (["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"],
                     "npm install (or yarn / pnpm install)"),
    "Pipfile": (["Pipfile.lock"], "pipenv lock"),
    "Gemfile": (["Gemfile.lock"], "bundle install"),
    "composer.json": (["composer.lock"], "composer install"),
    "Cargo.toml": (["Cargo.lock"], "cargo generate-lockfile"),
    "build.gradle": (["gradle.lockfile"], "gradle dependencies --write-locks"),
    "build.gradle.kts": (["gradle.lockfile"], "gradle dependencies --write-locks"),
}
PY_LOCKS = ["poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock", "requirements.txt"]


def dependency_coverage_notes(ctx: "Context") -> List[str]:
    """Manifests without a lockfile: their dependencies cannot be checked for known vulnerabilities."""
    present = set(ctx.files)

    def has_lock(folder: str, names: List[str]) -> bool:
        parts = folder.split("/") if folder else []
        for i in range(len(parts), -1, -1):
            base = "/".join(parts[:i])
            if any((f"{base}/{n}" if base else n) in present for n in names):
                return True
        return False

    notes = []
    for f in ctx.files:
        folder, name = f.rsplit("/", 1) if "/" in f else ("", f)
        if name in LOCK_FOR:
            locks, cmd = LOCK_FOR[name]
            if name == "package.json" and not _declares_deps(ctx, f):
                continue
            if not has_lock(folder, locks):
                notes.append(f"{f} has no lockfile, so its dependencies were NOT checked for known vulnerabilities. "
                             f"Run `{cmd}` in {folder or 'the project root'} and scan again.")
        elif name == "pyproject.toml" and _pyproject_has_deps(ctx, f) and not has_lock(folder, PY_LOCKS) \
                and not any(x.startswith((folder + "/" if folder else "") + "requirements") for x in present):
            notes.append(f"{f} declares dependencies but there is no lockfile (poetry.lock, uv.lock, ...) or "
                         "requirements.txt, so they were NOT checked for known vulnerabilities. "
                         "Run `uv lock` / `poetry lock` (or `pip freeze > requirements.txt`) and scan again.")
    return notes


def _declares_deps(ctx: "Context", rel: str) -> bool:
    try:
        data = json.loads((ctx.root / rel).read_text(errors="replace"))
    except (OSError, ValueError):
        return False
    return any(data.get(k) for k in ("dependencies", "devDependencies", "optionalDependencies"))


def _pyproject_has_deps(ctx: "Context", rel: str) -> bool:
    try:
        text = (ctx.root / rel).read_text(errors="replace")
    except OSError:
        return False
    return bool(re.search(r"^\s*dependencies\s*=\s*\[\s*\S", text, re.M) or "[tool.poetry.dependencies]" in text)


class ScannerError(Exception):
    """A scanner ran but failed; message is shown to the user."""


def path_matches(rel: str, patterns: List[str]) -> bool:
    """gitignore-ish glob match on a '/'-separated relative path or any of its parent folders."""
    rel = rel.strip("/")
    parts = rel.split("/")
    for pat in patterns:
        p = pat.strip()
        if not p:
            continue
        anchored = p.startswith("/")
        p = p.strip("/")
        if fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel, p + "/*"):
            return True
        if p.endswith("/**") and (rel == p[:-3] or rel.startswith(p[:-3] + "/")):
            return True
        if not anchored and "/" not in p:
            if any(fnmatch.fnmatch(seg, p) for seg in parts):
                return True
        elif not anchored and fnmatch.fnmatch(rel, "*/" + p):
            return True
        for i in range(1, len(parts)):
            if fnmatch.fnmatch("/".join(parts[:i]), p):
                return True
    return False


@dataclass
class Context:
    root: Path
    config: Config
    excludes: List[str]
    files: List[str] = field(default_factory=list)        # relative paths, '/' separated
    languages: Dict[str, int] = field(default_factory=dict)
    is_git: bool = False
    workdir: str = ""                                     # temp dir for tool reports

    @classmethod
    def build(cls, root: Path, config: Config, is_git: bool, workdir: str) -> "Context":
        excludes = list(config.excludes) + list(config.get("ignore", "paths", []) or [])
        ignore_file = root / ".coachignore"
        if ignore_file.is_file():
            excludes += [ln.strip() for ln in ignore_file.read_text(errors="replace").splitlines()
                         if ln.strip() and not ln.lstrip().startswith("#")]
        ctx = cls(root=root, config=config, excludes=excludes, is_git=is_git, workdir=workdir)
        langs: Dict[str, int] = {}
        for dirpath, dirnames, filenames in os.walk(root):
            rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
            rel_dir = "" if rel_dir == "." else rel_dir
            keep = []
            for d in dirnames:
                rel = f"{rel_dir}/{d}" if rel_dir else d
                if path_matches(rel, excludes):
                    continue
                if os.path.isfile(os.path.join(dirpath, d, "pyvenv.cfg")):  # any virtualenv, whatever its name
                    excludes.append(rel + "/**")
                    continue
                keep.append(d)
            dirnames[:] = keep
            for fn in filenames:
                rel = f"{rel_dir}/{fn}" if rel_dir else fn
                if path_matches(rel, excludes):
                    continue
                ctx.files.append(rel)
                lang = EXT_LANG.get(os.path.splitext(fn)[1].lower())
                if lang:
                    langs[lang] = langs.get(lang, 0) + 1
        ctx.languages = dict(sorted(langs.items(), key=lambda kv: -kv[1]))
        return ctx

    def has(self, *langs: str) -> bool:
        return any(lang in self.languages for lang in langs)

    def lockfiles(self) -> List[str]:
        return [f for f in self.files if f.rsplit("/", 1)[-1] in LOCKFILES]

    def iac_files(self) -> List[str]:
        out = []
        for f in self.files:
            name = f.rsplit("/", 1)[-1]
            if name in IAC_NAMES or name.startswith("Dockerfile") or os.path.splitext(name)[1] in IAC_EXT:
                out.append(f)
            elif name.endswith((".yaml", ".yml")) and "/templates/" in f"/{f}":
                out.append(f)
        if not out:  # plain Kubernetes manifests
            for f in self.files:
                if f.endswith((".yaml", ".yml")) and not f.startswith("."):
                    try:
                        head = (self.root / f).read_text(errors="ignore")[:2000]
                    except OSError:
                        continue
                    if "apiVersion:" in head and "kind:" in head:
                        out.append(f)
        return out

    def rel(self, path: str) -> str:
        """Normalise a tool-reported path to project-relative '/' form."""
        if not path:
            return ""
        p = str(path)
        try:
            pp = Path(p)
            if pp.is_absolute():
                p = os.path.relpath(pp.resolve(), self.root.resolve())
        except (ValueError, OSError):
            pass
        p = p.replace(os.sep, "/")
        while p.startswith("./"):
            p = p[2:]
        return p

    def line_text(self, rel: str, line: int) -> str:
        if not rel or line <= 0:
            return ""
        try:
            with open(self.root / rel, "r", errors="replace") as fh:
                for i, text in enumerate(fh, 1):
                    if i == line:
                        return text.rstrip("\n")
        except OSError:
            pass
        return ""


class Scanner:
    name = ""
    category = ""
    tool = ""                # key in tools.TOOLS (binary that must exist)
    quality = False          # True for linters (respect scan.quality = false)

    def applies(self, ctx: Context) -> Optional[str]:
        """Return None if the scanner should run, else a short reason why it was skipped."""
        return None

    def available(self) -> bool:
        return bool(which(self.tool or self.name))

    def install_hint(self) -> str:
        t = TOOLS.get(self.tool or self.name)
        return t.install_hint() if t else ""

    def version(self) -> str:
        t = TOOLS.get(self.tool or self.name)
        return t.version() if t else ""

    def run(self, ctx: Context, timeout: int) -> List[Finding]:
        raise NotImplementedError

    # helpers -----------------------------------------------------------
    def exec(self, cmd: List[str], ctx: Context, timeout: int, ok_codes=(0,), cwd: Optional[str] = None):
        r = run_tool(cmd, cwd=cwd or str(ctx.root), timeout=timeout)
        if r.returncode not in ok_codes:
            err = (r.stderr or r.stdout or "").strip()
            raise ScannerError(f"exit code {r.returncode}: {err[-400:] or 'no output'}")
        return r

    @staticmethod
    def load_json(text: str, what: str):
        try:
            return json.loads(text) if text and text.strip() else None
        except json.JSONDecodeError as e:
            raise ScannerError(f"could not parse {what} output: {e}")
