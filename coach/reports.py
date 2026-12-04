"""Report writers: console (rich), JSON, HTML, SARIF 2.1.0, Markdown, CycloneDX SBOM."""

from __future__ import annotations

import html
import json
import time
from pathlib import Path
from typing import Dict, List

from . import TOOL_NAME, __version__
from .models import FAILED, MISSING, OK, SEVERITIES, SKIPPED, TIMEOUT, Finding, ScanResult

FILE_FORMATS = {"json": "json", "html": "html", "sarif": "sarif", "md": "md", "sbom": "cdx.json"}
SEV_STYLE = {"CRITICAL": "bold white on red", "HIGH": "bold red", "MEDIUM": "yellow", "LOW": "cyan", "INFO": "dim"}
STATUS_ICON = {OK: "✓", FAILED: "✗", MISSING: "!", TIMEOUT: "⏱", SKIPPED: "–"}


# ---------------------------------------------------------------- console
def print_console(result: ScanResult, console, limit: int = 60) -> None:
    from rich import box
    from rich.panel import Panel
    from rich.table import Table

    st = Table(title="Scanners", box=box.SIMPLE_HEAD, title_justify="left")
    st.add_column("", width=2)
    st.add_column("Scanner")
    st.add_column("Checks")
    st.add_column("Result", overflow="fold")
    colors = {OK: "green", FAILED: "red", MISSING: "yellow", TIMEOUT: "red", SKIPPED: "dim"}
    for r in result.runs:
        detail = f"{r.findings} finding(s) in {r.duration:.0f}s" if r.status == OK else r.detail
        st.add_row(f"[{colors[r.status]}]{STATUS_ICON[r.status]}[/]", r.name, r.category,
                   f"[{colors[r.status]}]{detail}[/]")
    console.print(st)

    active = result.active
    if active:
        t = Table(title=f"Findings ({len(active)})", box=box.SIMPLE_HEAD, title_justify="left", show_lines=False)
        t.add_column("Severity", no_wrap=True)
        t.add_column("Type", no_wrap=True)
        t.add_column("Where", overflow="fold", max_width=40)
        t.add_column("Problem", overflow="fold")
        for f in active[:limit]:
            where = f"{f.file}:{f.line}" if f.line else (f.file or "-")
            problem = f.title
            if f.fixed_version:
                problem += f"  [green](fix: upgrade to {f.fixed_version})[/]"
            if f.ai_fix:
                problem += f"\n[magenta]AI fix:[/] {f.ai_fix}"
            t.add_row(f"[{SEV_STYLE[f.severity]}]{f.severity}[/]", f.category, where, problem)
        console.print(t)
        if len(active) > limit:
            console.print(f"[dim]… {len(active) - limit} more in the HTML/JSON report[/]")

    c = result.counts()
    summary = "  ".join(f"[{SEV_STYLE[s]}]{s.title()}: {c[s]}[/]" for s in SEVERITIES if s != "INFO")
    suppressed = len(result.findings) - len(active)
    lines = [f"Target: [bold]{result.target}[/] {('(' + result.ref + ')') if result.ref else ''}",
             f"Languages: {', '.join(result.languages) or 'none detected'}",
             f"Security score: [bold]{result.score()}[/]/100    {summary}"]
    if suppressed:
        lines.append(f"[dim]{suppressed} finding(s) hidden by baseline/ignore rules/diff mode[/]")
    if result.changed_files is not None:
        lines.append(f"Diff mode: {len(result.changed_files)} changed file(s) vs {result.diff_base}")
    for note in result.notes:
        lines.append(f"[yellow]⚠ {note}[/]")
    problems = [r for r in result.runs if r.problem]
    if problems:
        lines.append(f"[bold yellow]⚠ Incomplete scan: {', '.join(r.name for r in problems)} did not run - "
                     f"results above do NOT cover those checks.[/]")
    console.print(Panel("\n".join(lines), title=f"{TOOL_NAME} {__version__}", border_style="blue"))


# ---------------------------------------------------------------- json
def to_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, default=str)


# ---------------------------------------------------------------- sarif
SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
SARIF_SCORE = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0", "INFO": "0.0"}


def to_sarif(result: ScanResult) -> str:
    rules: Dict[str, Dict] = {}
    results = []
    for f in result.findings:
        if f.suppressed == "unchanged":
            continue  # diff mode: not part of this change
        rid = f"{f.scanner}/{f.rule_id}" if f.rule_id else f.scanner
        if rid not in rules:
            tags = ["security"] if f.category != "quality" else ["quality"]
            tags += [f"external/cwe/{c.lower()}" for c in f.cwe]
            rules[rid] = {
                "id": rid, "name": f.rule_id or f.scanner,
                "shortDescription": {"text": f.title[:200] or rid},
                "fullDescription": {"text": (f.message or f.title)[:1000]},
                "helpUri": f.references[0] if f.references else "https://github.com/Rukundo-Bahati/Coach",
                "help": {"text": (f.message or f.title)[:1000]},
                "properties": {"tags": tags, "security-severity": SARIF_SCORE[f.severity], "category": f.category},
            }
        res = {
            "ruleId": rid, "level": SARIF_LEVEL[f.severity],
            "message": {"text": f.title + (f"\n\nAI fix: {f.ai_fix}" if f.ai_fix else "")},
            "partialFingerprints": {"coachFingerprint/v1": f.fingerprint},
            "properties": {"severity": f.severity, "category": f.category, "tools": f.tools or [f.scanner]},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.file or ".", "uriBaseId": "%SRCROOT%"},
                "region": {"startLine": max(1, f.line or 1), **({"endLine": f.end_line} if f.end_line >= f.line > 0 else {})},
            }}],
        }
        if f.suppressed:
            res["suppressions"] = [{"kind": "inSource" if f.suppressed == "inline" else "external",
                                    "justification": f.suppressed}]
        results.append(res)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": TOOL_NAME, "version": __version__, "semanticVersion": __version__,
                                "informationUri": "https://github.com/Rukundo-Bahati/Coach",
                                "rules": list(rules.values())}},
            "results": results,
            "invocations": [{"executionSuccessful": not result.incomplete, "toolExecutionNotifications": [
                {"level": "warning" if r.status == MISSING else "error",
                 "message": {"text": f"{r.name}: {r.status} - {r.detail}"}}
                for r in result.runs if r.problem] + [
                {"level": "note", "message": {"text": n}} for n in result.notes]}],
        }],
    }
    return json.dumps(sarif, indent=2)


# ---------------------------------------------------------------- markdown
def to_markdown(result: ScanResult, limit: int = 30) -> str:
    c = result.counts()
    icon = {"CRITICAL": "🟥", "HIGH": "🟧", "MEDIUM": "🟨", "LOW": "🟦", "INFO": "⬜"}
    out = [f"## {TOOL_NAME} security report", "",
           f"**Target:** `{result.target}` {('(' + result.ref + ')') if result.ref else ''}  ",
           f"**Security score:** {result.score()}/100", "",
           "| " + " | ".join(f"{icon[s]} {s.title()}" for s in SEVERITIES) + " |",
           "|" + "---|" * len(SEVERITIES), "| " + " | ".join(str(c[s]) for s in SEVERITIES) + " |", ""]
    problems = [r for r in result.runs if r.problem]
    if problems:
        out += ["> [!WARNING]", "> Incomplete scan - these checks did not run: " +
                ", ".join(f"`{r.name}` ({r.status})" for r in problems), ""]
    if result.notes:
        out += ["> [!NOTE]"] + [f"> {n}  " for n in result.notes] + [""]
    active = result.active
    if active:
        out += ["| Severity | Type | Location | Problem |", "|---|---|---|---|"]
        for f in active[:limit]:
            loc = f"`{f.file}:{f.line}`" if f.line else (f"`{f.file}`" if f.file else "-")
            prob = f.title.replace("|", "\\|").replace("\n", " ")
            if f.fixed_version:
                prob += f" — upgrade to `{f.fixed_version}`"
            out.append(f"| {icon[f.severity]} {f.severity} | {f.category} | {loc} | {prob} |")
        if len(active) > limit:
            out.append(f"\n_…and {len(active) - limit} more (see the full report artifact)._")
    else:
        out.append("✅ No findings.")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- html
def _e(x) -> str:
    return html.escape(str(x if x is not None else ""), quote=True)


def to_html(result: ScanResult) -> str:
    c = result.counts()
    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(result.started_at or time.time()))
    rows = []
    for f in result.findings:
        extra = ""
        if f.fixed_version:
            extra += f'<div class="fix">Upgrade to <b>{_e(f.fixed_version)}</b></div>'
        if f.ai_fix:
            extra += f'<div class="ai"><b>AI fix:</b> {_e(f.ai_fix)}</div>'
        if f.snippet and f.category != "secret":
            extra += f"<pre>{_e(f.snippet)}</pre>"
        if f.message and f.message != f.title:
            extra += f'<div class="msg">{_e(f.message[:800])}</div>'
        refs = " ".join(f'<a href="{_e(r)}" target="_blank" rel="noopener">ref</a>'
                        for r in f.references[:3] if str(r).startswith("http"))
        rows.append(
            f'<tr data-sev="{f.severity}" data-cat="{_e(f.category)}" class="{"supp" if f.suppressed else ""}">'
            f'<td><span class="sev s-{f.severity}">{f.severity}</span></td><td>{_e(f.category)}</td>'
            f'<td class="loc">{_e(f.file)}{":" + str(f.line) if f.line else ""}</td>'
            f'<td><div class="title">{_e(f.title)}</div>{extra}'
            f'<div class="meta">{_e(", ".join(f.tools or [f.scanner]))} · {_e(f.rule_id)} '
            f'{_e(" ".join(f.cwe))} {refs}{" · suppressed: " + _e(f.suppressed) if f.suppressed else ""}</div></td></tr>')
    scanner_rows = "".join(
        f'<tr><td class="st-{r.status}">{STATUS_ICON[r.status]} {_e(r.status)}</td><td>{_e(r.name)}</td>'
        f'<td>{_e(r.category)}</td><td>{_e(r.detail if r.status != OK else str(r.findings) + " findings")}</td></tr>'
        for r in result.runs)
    warn = ""
    problems = [r for r in result.runs if r.problem]
    if problems:
        warn = ('<div class="warn">⚠ Incomplete scan: ' + _e(", ".join(r.name for r in problems)) +
                " did not run, so these results do not cover those checks.</div>")
    warn += "".join(f'<div class="warn">⚠ {_e(n)}</div>' for n in result.notes)
    cards = "".join(f'<div class="card s-{s}"><b>{c[s]}</b><span>{s.title()}</span></div>' for s in SEVERITIES)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Coach report – {_e(result.target)}</title>
<style>
:root{{--bg:#f7f8fa;--fg:#1d2330;--card:#fff;--mut:#667085;--bd:#e4e7ec;--crit:#b42318;--high:#d92d20;--med:#b54708;--low:#175cd3;--info:#667085}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0f1117;--fg:#e6e8ee;--card:#171a23;--mut:#98a2b3;--bd:#2a2f3c}}}}
body{{margin:0;font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg)}}
main{{max-width:1200px;margin:0 auto;padding:24px 16px}} h1{{margin:0 0 4px;font-size:22px}} .sub{{color:var(--mut)}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:10px;margin:18px 0}}
.card{{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:12px;text-align:center}}
.card b{{display:block;font-size:24px}} .card span{{color:var(--mut)}}
.score{{font-size:30px;font-weight:700}} .warn{{background:#fef0c7;color:#7a2e0e;border-radius:8px;padding:10px 12px;margin:12px 0}}
table{{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--bd);border-radius:10px;overflow:hidden}}
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid var(--bd);vertical-align:top}} th{{font-weight:600;color:var(--mut)}}
.sev{{font-weight:700;font-size:12px;padding:2px 6px;border-radius:5px;color:#fff}}
.s-CRITICAL{{--c:var(--crit)}} .s-HIGH{{--c:var(--high)}} .s-MEDIUM{{--c:var(--med)}} .s-LOW{{--c:var(--low)}} .s-INFO{{--c:var(--info)}}
span.sev{{background:var(--c)}} .card b{{color:var(--c)}}
.loc{{font-family:ui-monospace,monospace;font-size:12px;word-break:break-all}} .title{{font-weight:600}}
.meta,.msg{{color:var(--mut);font-size:12px;margin-top:4px}} .fix{{color:#067647;margin-top:4px}} .ai{{margin-top:6px;border-left:3px solid #7f56d9;padding-left:8px}}
pre{{background:var(--bg);border:1px solid var(--bd);border-radius:6px;padding:6px 8px;overflow:auto;font-size:12px;margin:6px 0 0;white-space:pre-wrap}}
.filters{{display:flex;gap:8px;flex-wrap:wrap;margin:16px 0 10px}} .filters label{{background:var(--card);border:1px solid var(--bd);border-radius:999px;padding:3px 10px;cursor:pointer}}
tr.supp{{opacity:.5}} .st-ok{{color:#067647}} .st-failed,.st-timeout{{color:var(--high)}} .st-missing{{color:var(--med)}} .st-skipped{{color:var(--mut)}}
h2{{margin:26px 0 10px;font-size:17px}} a{{color:var(--low)}}
</style></head><body><main>
<h1>Coach security report</h1>
<div class="sub">{_e(result.target)} {_e(result.ref)} · {when} · {result.duration:.0f}s · languages: {_e(", ".join(result.languages) or "none")}</div>
<div class="cards"><div class="card"><b class="score">{result.score()}</b><span>Score /100</span></div>{cards}</div>
{warn}
<div class="filters" id="f">{"".join(f'<label><input type="checkbox" value="{s}" checked> {s.title()}</label>' for s in SEVERITIES)}
<label><input type="checkbox" id="supp"> show suppressed</label></div>
<table><thead><tr><th>Severity</th><th>Type</th><th>Location</th><th>Problem</th></tr></thead><tbody id="rows">
{"".join(rows) or '<tr><td colspan="4">No findings 🎉</td></tr>'}
</tbody></table>
<h2>Scanners</h2>
<table><thead><tr><th>Status</th><th>Scanner</th><th>Checks</th><th>Details</th></tr></thead><tbody>{scanner_rows}</tbody></table>
<p class="sub">Generated by Coach {__version__}</p>
</main><script>
(function(){{var boxes=document.querySelectorAll('#f input[value]'),s=document.getElementById('supp');
function upd(){{var on={{}};boxes.forEach(function(b){{on[b.value]=b.checked}});
document.querySelectorAll('#rows tr[data-sev]').forEach(function(r){{r.style.display=(on[r.dataset.sev]&&(s.checked||!r.classList.contains('supp')))?'':'none'}})}}
boxes.forEach(function(b){{b.addEventListener('change',upd)}});s.addEventListener('change',upd);upd();}})();
</script></body></html>"""


# ---------------------------------------------------------------- writer
def write_reports(result: ScanResult, formats: List[str], out_dir: Path) -> Dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = {}
    makers = {"json": to_json, "html": to_html, "sarif": to_sarif, "md": to_markdown}
    for fmt in formats:
        if fmt == "sbom":
            if result.sbom:
                p = out_dir / "coach-sbom.cdx.json"
                p.write_text(json.dumps(result.sbom, indent=2))
                written[fmt] = str(p)
            continue
        if fmt in makers:
            p = out_dir / f"coach-report.{FILE_FORMATS[fmt]}"
            p.write_text(makers[fmt](result), encoding="utf-8")
            written[fmt] = str(p)
    return written


def finding_summary(f: Finding) -> str:
    return f"{f.severity:8} {f.category:10} {f.file}:{f.line}  {f.title}"
