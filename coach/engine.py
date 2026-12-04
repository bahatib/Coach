"""The scan pipeline shared by the CLI and the web backend."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional

from . import __version__
from . import filters
from .config import Config
from .models import FAILED, MISSING, OK, SKIPPED, TIMEOUT, ScannerRun, ScanResult
from .scanners import Context, ScannerError, all_scanners, dependency_coverage_notes, trivy_sbom
from .target import Target, resolve
from .tools import extend_path

Event = Callable[[str, str, str], None]   # (scanner, status, detail)


@dataclass
class ScanOptions:
    branch: Optional[str] = None
    token: Optional[str] = None
    diff_base: Optional[str] = None
    baseline: Optional[str] = None
    allowed_hosts: Optional[List[str]] = None


def select_scanners(config: Config):
    only = [s.lower() for s in (config.get("scan", "scanners") or [])]
    skip = [s.lower() for s in (config.get("scan", "skip") or [])]
    quality = bool(config.get("scan", "quality", True))
    chosen, skipped = [], []
    for s in all_scanners():
        if only and s.name not in only:
            skipped.append((s, "not selected"))
        elif s.name in skip:
            skipped.append((s, "skipped by configuration"))
        elif s.quality and not quality and s.name not in only:
            skipped.append((s, "quality checks disabled"))
        else:
            chosen.append(s)
    return chosen, skipped


def run_scanners(ctx: Context, config: Config, on_event: Optional[Event] = None):
    on_event = on_event or (lambda *a: None)
    timeout = int(config.get("scan", "timeout", 900))
    chosen, skipped = select_scanners(config)
    runs = [ScannerRun(s.name, s.category, SKIPPED, why) for s, why in skipped]
    to_run = []
    for s in chosen:
        reason = s.applies(ctx)
        if reason:
            runs.append(ScannerRun(s.name, s.category, SKIPPED, reason))
        elif not s.available():
            runs.append(ScannerRun(s.name, s.category, MISSING, f"not installed - run: {s.install_hint()}"))
            on_event(s.name, MISSING, s.install_hint())
        else:
            to_run.append(s)

    findings = []

    def work(s):
        t0 = time.time()
        on_event(s.name, "running", "")
        try:
            res = s.run(ctx, timeout)
            return s, ScannerRun(s.name, s.category, OK, "", time.time() - t0, len(res), s.version()), res
        except subprocess.TimeoutExpired:
            return s, ScannerRun(s.name, s.category, TIMEOUT, f"timed out after {timeout}s",
                                 time.time() - t0), []
        except ScannerError as e:
            return s, ScannerRun(s.name, s.category, FAILED, str(e), time.time() - t0), []
        except Exception as e:  # a bug in a parser must never look like "no issues"
            return s, ScannerRun(s.name, s.category, FAILED, f"{type(e).__name__}: {e}", time.time() - t0), []

    threads = max(1, int(config.get("scan", "threads", 4)))
    with ThreadPoolExecutor(max_workers=threads) as pool:
        for fut in as_completed([pool.submit(work, s) for s in to_run]):
            s, run, res = fut.result()
            runs.append(run)
            findings.extend(res)
            on_event(s.name, run.status, run.detail or f"{run.findings} findings")
    order = {s.name: i for i, s in enumerate(all_scanners())}
    runs.sort(key=lambda r: order.get(r.name, 99))
    return findings, runs


def scan_target(target: Target, config: Config, opts: Optional[ScanOptions] = None,
                on_event: Optional[Event] = None) -> ScanResult:
    opts = opts or ScanOptions()
    extend_path()
    started = time.time()
    workdir = tempfile.mkdtemp(prefix="coach-work-")
    try:
        ctx = Context.build(target.root, config, target.is_git, workdir)
        result = ScanResult(target=target.original, root=str(target.root), ref=target.ref,
                            languages=ctx.languages, started_at=started, coach_version=__version__)
        if opts.diff_base:
            result.diff_base = opts.diff_base
            result.changed_files = target.changed_files(opts.diff_base)
        raw, runs = run_scanners(ctx, config, on_event)
        result.runs = runs
        dep_ran = any(r.category == "dependency" and r.status != SKIPPED for r in runs)
        if dep_ran or ctx.lockfiles():
            result.notes = dependency_coverage_notes(ctx)
        findings = filters.dedupe(raw)
        filters.enrich(findings, ctx)
        filters.apply_ignores(findings, ctx)
        if opts.baseline:
            filters.apply_baseline(findings, filters.load_baseline(opts.baseline))
        filters.apply_diff(findings, result.changed_files)
        findings = filters.apply_min_severity(findings, config.get("scan", "min_severity", "low"))
        sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        findings.sort(key=lambda f: (bool(f.suppressed), sev_rank.get(f.severity, 9), f.file, f.line))
        result.findings = findings
        if config.get("scan", "sbom"):
            try:
                result.sbom = trivy_sbom(str(target.root), int(config.get("scan", "timeout", 900)))
                if result.sbom is None:
                    runs.append(ScannerRun("sbom", "dependency", MISSING, "needs trivy - run: coach setup trivy"))
            except (ScannerError, subprocess.TimeoutExpired) as e:
                runs.append(ScannerRun("sbom", "dependency", FAILED, str(e)))
        result.duration = time.time() - started
        return result
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def scan(target: str, overrides: Optional[dict] = None, opts: Optional[ScanOptions] = None,
         on_event: Optional[Event] = None, trusted: bool = True) -> ScanResult:
    """Resolve (clone if needed), scan, clean up.

    The target's own .coach.toml is honoured. With trusted=False (web service scanning strangers'
    repos) only harmless project settings are accepted - never AI endpoints, git or rule paths.
    """
    opts = opts or ScanOptions()
    pre = Config.load(cli=overrides)
    git_cfg = pre.section("git")
    t = resolve(target, branch=opts.branch, token=opts.token,
                full_history=bool(opts.diff_base) or bool(pre.get("scan", "secrets_history")),
                allow_http=bool(git_cfg.get("allow_http")),
                allowed_hosts=opts.allowed_hosts or git_cfg.get("allowed_hosts") or None,
                timeout=int(pre.get("scan", "timeout", 900)), ambient_auth=trusted)
    with t:
        cfg = Config.load(project_root=Path(t.root), cli=overrides,
                          project_allow=None if trusted else UNTRUSTED_PROJECT_KEYS)
        return scan_target(t, cfg, opts, on_event)


UNTRUSTED_PROJECT_KEYS = {
    "scan": {"min_severity", "exclude", "skip", "quality"},
    "ignore": {"paths", "rules"},
}
