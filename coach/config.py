"""Configuration: defaults < ~/.coach/config.toml < <project>/.coach.toml < COACH_* env < CLI flags."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

try:  # Python 3.11+
    import tomllib  # type: ignore
except ModuleNotFoundError:  # pragma: no cover - older Pythons
    import tomli as tomllib  # type: ignore

COACH_HOME = Path(os.environ.get("COACH_HOME", Path.home() / ".coach"))
USER_CONFIG = COACH_HOME / "config.toml"
LEGACY_CONFIG = COACH_HOME / "config.json"
PROJECT_CONFIG_NAMES = (".coach.toml", "coach.toml")

DEFAULT_EXCLUDES = [
    ".git", "node_modules", "vendor", "venv", ".venv", "env", "virtualenv", "__pycache__",
    "dist", "build", ".next", ".nuxt", "target", "coverage", ".tox", ".mypy_cache",
    ".pytest_cache", "site-packages", "bower_components", "*.min.js", "*.map", "coach-reports",
]

DEFAULTS: Dict[str, Dict[str, Any]] = {
    "scan": {
        "fail_on": "high",          # critical|high|medium|low|info|none -> CI exit code 1
        "min_severity": "low",      # findings below this are dropped from reports
        "formats": ["console", "html", "json"],
        "output_dir": "",           # default: ~/coach_reports/<name>-<time>
        "threads": 4,
        "timeout": 900,             # seconds, per scanner
        "scanners": [],             # run only these (empty = everything that applies)
        "skip": [],                 # never run these
        "quality": True,            # run linters (ruff/eslint/cppcheck) too
        "secrets_history": False,   # also scan full git history for secrets (slower)
        "sbom": False,              # write a CycloneDX SBOM (needs trivy)
        "strict": False,            # exit 2 when a scanner is missing/failed
        "exclude": [],              # extra path globs, added to DEFAULT_EXCLUDES
    },
    "ignore": {
        "paths": [],                # globs relative to the project root
        "rules": [],                # "rule-id" or "scanner:rule-id"
    },
    "ai": {
        "enabled": False,           # ask the AI for fixes automatically
        "base_url": "",             # any OpenAI-compatible endpoint
        "model": "",
        "api_key_env": "",          # name of the env var holding the key
        "max_findings": 25,
        "send_code": True,          # include code lines (never secrets) in the prompt
        "timeout": 60,
    },
    "semgrep": {
        "configs": ["p/default"],   # registry rulesets or local rule files/dirs
        "extra_configs": [],
    },
    "git": {
        "allow_http": False,        # allow plain http:// clone URLs
        "allowed_hosts": [],        # empty = any host
    },
}

ENV_MAP = {  # env var -> (section, key, type)
    "COACH_FAIL_ON": ("scan", "fail_on", str),
    "COACH_MIN_SEVERITY": ("scan", "min_severity", str),
    "COACH_FORMATS": ("scan", "formats", list),
    "COACH_OUTPUT_DIR": ("scan", "output_dir", str),
    "COACH_THREADS": ("scan", "threads", int),
    "COACH_TIMEOUT": ("scan", "timeout", int),
    "COACH_SCANNERS": ("scan", "scanners", list),
    "COACH_SKIP": ("scan", "skip", list),
    "COACH_STRICT": ("scan", "strict", bool),
    "COACH_AI_BASE_URL": ("ai", "base_url", str),
    "COACH_AI_MODEL": ("ai", "model", str),
}


class ConfigError(Exception):
    pass


def _merge(base: Dict, extra: Dict) -> Dict:
    for k, v in extra.items():
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        else:
            base[k] = v
    return base


def _coerce(value: str, typ):
    if typ is bool:
        return value.strip().lower() in ("1", "true", "yes", "on")
    if typ is int:
        return int(value)
    if typ is list:
        return [x.strip() for x in value.split(",") if x.strip()]
    return value


def find_project_config(root: Optional[Path]) -> Optional[Path]:
    if not root:
        return None
    for name in PROJECT_CONFIG_NAMES:
        p = Path(root) / name
        if p.is_file():
            return p
    return None


class Config:
    def __init__(self, data: Dict[str, Dict[str, Any]], sources=None):
        self.data = data
        self.sources = sources or []

    @classmethod
    def load(cls, project_root: Optional[Path] = None, cli: Optional[Dict[str, Dict[str, Any]]] = None,
             use_env: bool = True, project_allow: Optional[Dict[str, set]] = None) -> "Config":
        """project_allow: if given, only these {section: {keys}} are read from the project's config."""
        data = copy.deepcopy(DEFAULTS)
        sources = ["defaults"]
        if LEGACY_CONFIG.is_file():  # Coach 1.x JSON config: keep threads/timeout
            try:
                legacy = json.loads(LEGACY_CONFIG.read_text())
                g = legacy.get("general", {})
                if str(g.get("threads", "")).isdigit():
                    data["scan"]["threads"] = int(g["threads"])
            except (OSError, ValueError):
                pass
        project_cfg = find_project_config(project_root)
        for path in (USER_CONFIG, project_cfg):
            if path and Path(path).is_file():
                try:
                    with open(path, "rb") as fh:
                        loaded = tomllib.load(fh)
                except (OSError, tomllib.TOMLDecodeError) as e:
                    raise ConfigError(f"{path}: {e}")
                if path == project_cfg and project_allow is not None:
                    loaded = {s: {k: v for k, v in (loaded.get(s) or {}).items() if k in keys}
                              for s, keys in project_allow.items() if isinstance(loaded.get(s), dict)}
                _merge(data, loaded)
                sources.append(str(path))
        if use_env:
            for env, (sec, key, typ) in ENV_MAP.items():
                if os.environ.get(env):
                    data[sec][key] = _coerce(os.environ[env], typ)
                    sources.append(env)
        if cli:
            _merge(data, {s: {k: v for k, v in kv.items() if v is not None} for s, kv in cli.items()})
            sources.append("command line")
        return cls(data, sources)

    def get(self, section: str, key: str, default=None):
        return self.data.get(section, {}).get(key, default)

    def section(self, name: str) -> Dict[str, Any]:
        return self.data.get(name, {})

    @property
    def excludes(self):
        return DEFAULT_EXCLUDES + list(self.get("scan", "exclude", []) or [])


PROJECT_TEMPLATE = """# Coach project settings. All keys are optional; delete what you don't need.
# Docs: run `coach --help`

[scan]
fail_on = "high"            # CI fails (exit 1) on findings at/above this: critical|high|medium|low|none
min_severity = "low"        # hide findings below this level
formats = ["console", "html", "json"]   # also: sarif, md, sbom
# scanners = ["semgrep", "gitleaks", "osv-scanner"]   # run only these
# skip = ["ruff"]
quality = true              # also run linters (ruff, eslint, cppcheck)
# exclude = ["docs/**", "examples/**"]

[ignore]
# paths = ["tests/fixtures/**"]
# rules = ["bandit:B101", "generic.secrets.security.detected-generic-secret"]

[ai]
# enabled = true            # get AI fix suggestions automatically
# base_url = "https://openrouter.ai/api/v1"
# model = "deepseek/deepseek-chat"
# api_key_env = "OPENROUTER_API_KEY"

[semgrep]
# configs = ["p/default", "./my-rules/"]
"""

IGNORE_TEMPLATE = """# Paths Coach should not report on (glob patterns, one per line, relative to the project root)
# tests/fixtures/**
# docs/
"""
