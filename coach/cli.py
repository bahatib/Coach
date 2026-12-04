"""Command line interface.

  coach scan [TARGET] [options]     scan a folder (default: current dir) or a git URL
  coach doctor                      show which scanners are installed
  coach setup [TOOL ...]            install scanners automatically
  coach init [DIR]                  create .coach.toml and .coachignore
  coach <url> [branch]              Coach 1.x style, still supported
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path
from typing import List, Optional

from rich.console import Console

from . import TOOL_NAME, __version__, filters, reports, tools
from .ai import AIError, resolve_provider, suggest_fixes
from .config import IGNORE_TEMPLATE, PROJECT_TEMPLATE, Config, ConfigError
from .engine import ScanOptions, scan
from .models import SEVERITIES, SEVERITY_RANK, at_least
from .scanners import SCANNER_NAMES
from .target import TargetError, repo_name

EXIT_OK, EXIT_FINDINGS, EXIT_INCOMPLETE, EXIT_ERROR = 0, 1, 2, 3
SUBCOMMANDS = {"scan", "doctor", "setup", "init", "version", "help"}
IN_CI = bool(os.environ.get("CI"))


def _csv(value: Optional[str]) -> Optional[List[str]]:
    if value is None:
        return None
    return [x.strip().lower() for x in value.split(",") if x.strip()]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="coach", description=f"{TOOL_NAME} {__version__} - code security & quality "
                                "scanner (SAST, secrets, dependencies, IaC, quality).")
    p.add_argument("--version", action="version", version=f"coach {__version__}")
    sub = p.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="scan a folder or git repository",
                       formatter_class=argparse.RawDescriptionHelpFormatter,
                       epilog="exit codes: 0 ok, 1 findings at/above --fail-on, 2 incomplete scan (--strict), 3 error")
    s.add_argument("target", nargs="?", default=".", help="folder or git URL (default: current folder)")
    s.add_argument("branch_pos", nargs="?", help=argparse.SUPPRESS)
    s.add_argument("-b", "--branch", help="branch/tag to clone (URL targets; default: repo default branch)")
    s.add_argument("-f", "--format", help="comma list: console,html,json,sarif,md,sbom (default from config)")
    s.add_argument("-o", "--output-dir", help="where to write report files")
    s.add_argument("--fail-on", choices=[x.lower() for x in SEVERITIES] + ["none"],
                   help="exit 1 if findings at/above this severity (default: high)")
    s.add_argument("--min-severity", choices=[x.lower() for x in SEVERITIES], help="hide findings below this")
    s.add_argument("--only", help=f"run only these scanners: {','.join(SCANNER_NAMES)}")
    s.add_argument("--skip", help="never run these scanners")
    s.add_argument("--no-quality", action="store_true", help="security checks only (skip linters)")
    s.add_argument("--diff", metavar="BASE", help="only report issues in files changed since BASE (e.g. origin/main)")
    s.add_argument("--baseline", metavar="FILE", help="hide findings already recorded in FILE")
    s.add_argument("--write-baseline", metavar="FILE", help="record current findings as accepted, to FILE")
    s.add_argument("--history", action="store_true", help="also search the full git history for secrets")
    s.add_argument("--sbom", action="store_true", help="also write a CycloneDX SBOM (needs trivy)")
    s.add_argument("--ai", action="store_true", help="ask an AI for fix suggestions")
    s.add_argument("--no-ai", action="store_true", help="never ask about AI suggestions")
    s.add_argument("--token", help="access token for private repos (or set GITHUB_TOKEN)")
    s.add_argument("--timeout", type=int, help="per-scanner timeout in seconds")
    s.add_argument("--threads", type=int, help="scanners to run in parallel")
    s.add_argument("--strict", action="store_true", help="exit 2 if any scanner is missing or failed")
    s.add_argument("-q", "--quiet", action="store_true", help="less console output")

    sub.add_parser("doctor", help="show installed scanners and AI setup")
    st = sub.add_parser("setup", help="install scanners (default: all core scanners)")
    st.add_argument("tools", nargs="*", help=f"tools to install: {', '.join(tools.TOOLS)}")
    st.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation")
    st.add_argument("--force", action="store_true", help="reinstall even if already installed")
    i = sub.add_parser("init", help="create .coach.toml and .coachignore in a project")
    i.add_argument("dir", nargs="?", default=".")
    sub.add_parser("version", help="print version")
    return p


def _normalise_argv(argv: List[str]) -> List[str]:
    """Accept Coach 1.x usage: `coach <url> [branch]`, and `coach` with no args = scan current folder."""
    if not argv:
        return ["scan"]
    if argv[0] in SUBCOMMANDS or argv[0] in ("-h", "--help", "--version"):
        return argv
    return ["scan", *argv]


# ---------------------------------------------------------------- commands
def cmd_doctor(console: Console) -> int:
    from rich.table import Table
    t = Table(title=f"{TOOL_NAME} {__version__} - scanners")
    for col in ("Tool", "Checks", "Status", "Install"):
        t.add_column(col, overflow="fold")
    missing_core = 0
    for row in tools.status():
        if row["installed"]:
            stat = f"[green]✓ {row['version'] or 'installed'}[/]"
        else:
            stat = "[yellow]missing[/]" if row["core"] else "[dim]optional[/]"
            missing_core += row["core"]
        t.add_row(row["name"], row["purpose"], stat, "" if row["installed"] else row["hint"])
    console.print(t)
    prov = resolve_provider(Config.load().section("ai"))
    console.print(f"AI fixes: {'[green]' + prov.describe() + '[/]' if prov else '[yellow]not configured[/] (set OPENROUTER_API_KEY, DEEPSEEK_API_KEY or OPENAI_API_KEY)'}")
    import shutil as _sh
    if not _sh.which("git"):
        console.print("[red]git is not installed - needed to scan repository URLs[/]")
    if missing_core:
        console.print(f"\n[yellow]{missing_core} core scanner(s) missing.[/] Run [bold]coach setup[/] to install them.")
    else:
        console.print("\n[green]All core scanners installed.[/]")
    return EXIT_OK


def cmd_setup(args, console: Console) -> int:
    names = args.tools or [t.name for t in tools.TOOLS.values() if t.core]
    unknown = [n for n in names if n not in tools.TOOLS]
    if unknown:
        console.print(f"[red]Unknown tool(s): {', '.join(unknown)}[/]. Known: {', '.join(tools.TOOLS)}")
        return EXIT_ERROR
    todo = [n for n in names if args.force or not tools.TOOLS[n].path()]
    if not todo:
        console.print("[green]Everything requested is already installed.[/]")
        return EXIT_OK
    console.print(f"Will install: [bold]{', '.join(todo)}[/] into {tools.COACH_HOME}")
    if not args.yes and sys.stdin.isatty():
        if input("Continue? [Y/n] ").strip().lower() not in ("", "y", "yes"):
            return EXIT_ERROR
    failed = 0
    for n in todo:
        t = tools.TOOLS[n]
        if t.kind == "manual":
            console.print(f"[yellow]•[/] {n}: install manually -> [bold]{t.manual}[/]")
            continue
        with console.status(f"Installing {n}…"):
            try:
                path = tools.install(n, log=lambda m, n=n: console.print(f"  [dim]{n}: {m}[/]"))
                console.print(f"[green]✓[/] {n} -> {path}")
            except Exception as e:  # network errors, pip errors, ...
                failed += 1
                console.print(f"[red]✗ {n}: {e}[/]")
    if failed:
        console.print(f"[yellow]{failed} tool(s) failed. Coach still works; those checks will be reported as missing.[/]")
    return EXIT_ERROR if failed == len(todo) else EXIT_OK


def cmd_init(args, console: Console) -> int:
    d = Path(args.dir).resolve()
    if not d.is_dir():
        console.print(f"[red]Not a folder: {d}[/]")
        return EXIT_ERROR
    for name, body in ((".coach.toml", PROJECT_TEMPLATE), (".coachignore", IGNORE_TEMPLATE)):
        p = d / name
        if p.exists():
            console.print(f"[yellow]exists, left unchanged:[/] {p}")
        else:
            p.write_text(body)
            console.print(f"[green]created[/] {p}")
    return EXIT_OK


def _overrides(args) -> dict:
    scan_o = {
        "fail_on": args.fail_on, "min_severity": args.min_severity, "formats": _csv(args.format),
        "output_dir": args.output_dir, "scanners": _csv(args.only), "skip": _csv(args.skip),
        "timeout": args.timeout, "threads": args.threads,
        "quality": False if args.no_quality else None, "secrets_history": True if args.history else None,
        "sbom": True if args.sbom else None, "strict": True if args.strict else None,
    }
    return {"scan": scan_o, "ai": {"enabled": True if args.ai else None}}


def cmd_scan(args, console: Console) -> int:
    overrides = _overrides(args)
    branch = args.branch or args.branch_pos
    try:
        pre = Config.load(cli=overrides)  # without project config, just for early validation
    except ConfigError as e:
        console.print(f"[red]Config error:[/] {e}")
        return EXIT_ERROR
    bad = [s for s in (pre.get("scan", "scanners") or []) + (pre.get("scan", "skip") or []) if s not in SCANNER_NAMES]
    if bad:
        console.print(f"[red]Unknown scanner(s): {', '.join(bad)}[/]. Known: {', '.join(SCANNER_NAMES)}")
        return EXIT_ERROR

    if not args.quiet:
        console.print(f"[bold blue]{TOOL_NAME} {__version__}[/] - scanning [bold]{args.target}[/]"
                      + (f" (branch {branch})" if branch else ""))
    statuses = {}

    def on_event(name, status, detail):
        statuses[name] = status
        if args.quiet:
            return
        if status == "running":
            console.print(f"  [dim]… {name} started[/]")
        elif status == "ok":
            console.print(f"  [green]✓[/] {name}: {detail}")
        elif status == "missing":
            console.print(f"  [yellow]! {name} not installed[/] [dim]({detail})[/]")
        else:
            console.print(f"  [red]✗ {name} {status}:[/] {detail[:200]}")

    opts = ScanOptions(branch=branch, token=args.token, diff_base=args.diff,
                       baseline=args.baseline if args.baseline and Path(args.baseline).exists() else None)
    try:
        result = scan(args.target, overrides=overrides, opts=opts, on_event=on_event)
    except (TargetError, ConfigError) as e:
        console.print(f"[red]Error:[/] {e}")
        return EXIT_ERROR
    except KeyboardInterrupt:
        console.print("[yellow]Cancelled.[/]")
        return EXIT_ERROR

    cfg = Config.load(project_root=Path(result.root) if os.path.isdir(result.root) else None, cli=overrides)
    ai_cfg = cfg.section("ai")
    want_ai = (args.ai or ai_cfg.get("enabled")) and not args.no_ai
    if result.active and not want_ai and not args.no_ai and sys.stdin.isatty() and not IN_CI and not args.quiet:
        prov = resolve_provider(ai_cfg)
        if prov:
            ans = input(f"Get AI fix suggestions for the top findings using {prov.describe()}? [y/N] ")
            want_ai = ans.strip().lower() in ("y", "yes")
    if want_ai and result.active:
        try:
            with console.status("Asking the AI for fixes…"):
                prov = suggest_fixes(result.findings, ai_cfg)
            console.print(f"[magenta]AI suggestions added[/] ({prov.describe()})")
        except AIError as e:
            console.print(f"[yellow]AI suggestions unavailable:[/] {e}")

    formats = [f.lower() for f in (cfg.get("scan", "formats") or ["console"])]
    if cfg.get("scan", "sbom") and "sbom" not in formats:
        formats.append("sbom")
    if "console" in formats:
        reports.print_console(result, console)
    file_formats = [f for f in formats if f in reports.FILE_FORMATS]
    if file_formats:
        out = cfg.get("scan", "output_dir") or str(
            Path.home() / "coach_reports" / f"{repo_name(args.target)}-{time.strftime('%Y%m%d-%H%M%S')}")
        written = reports.write_reports(result, file_formats, Path(out))
        for fmt, path in written.items():
            console.print(f"[green]{fmt.upper()} report:[/] {path}")

    if args.write_baseline:
        n = filters.write_baseline(args.write_baseline, result.findings)
        console.print(f"[green]Baseline with {n} finding(s) written to {args.write_baseline}[/]")
    elif args.baseline and not Path(args.baseline).exists():
        console.print(f"[yellow]Baseline file {args.baseline} not found - nothing was hidden.[/]")

    if IN_CI and os.environ.get("GITHUB_STEP_SUMMARY"):
        try:
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
                fh.write(reports.to_markdown(result))
        except OSError:
            pass

    fail_on = str(cfg.get("scan", "fail_on", "high")).upper()
    if fail_on != "NONE" and fail_on in SEVERITY_RANK and any(at_least(f.severity, fail_on) for f in result.active):
        if not args.quiet:
            console.print(f"[red]Failing: findings at or above {fail_on}.[/]")
        return EXIT_FINDINGS
    if result.incomplete and (cfg.get("scan", "strict") or args.strict):
        console.print("[yellow]Failing (--strict): some scanners did not run.[/]")
        return EXIT_INCOMPLETE
    return EXIT_OK


def main(argv: Optional[List[str]] = None) -> int:
    argv = _normalise_argv(list(sys.argv[1:] if argv is None else argv))
    args = build_parser().parse_args(argv)
    console = Console(stderr=False, highlight=False, soft_wrap=False)
    tools.extend_path()
    if args.command in (None, "help"):
        build_parser().print_help()
        return EXIT_OK
    if args.command == "version":
        print(f"coach {__version__}")
        return EXIT_OK
    if args.command == "doctor":
        return cmd_doctor(console)
    if args.command == "setup":
        return cmd_setup(args, console)
    if args.command == "init":
        return cmd_init(args, console)
    return cmd_scan(args, console)

