"""Post-processing: dedupe across tools, inline/rule/path ignores, baseline, diff-only, min severity."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable, List, Optional, Set

from .models import DEPENDENCY, IAC, SECRET, SEVERITY_RANK, Finding, at_least
from .scanners.base import LOCKFILES, Context, path_matches

INLINE_RE = re.compile(r"(coach|nosec|nosemgrep|gitleaks)\s*:\s*(ignore|allow)|coach-ignore", re.I)


FAMILIES = [  # tools tag the same bug with different CWEs, so also group by kind of problem
    ("sql", re.compile(r"\bsql|B608", re.I)),
    ("deserialization", re.compile(r"pickle|deserializ|yaml\.load|marshal|B30[12]|B506", re.I)),
    ("xss", re.compile(r"xss|innerhtml|cross-site|dangerouslysetinnerhtml|mark_safe", re.I)),
    ("command", re.compile(r"command|shell|subprocess|os\.system|child_process|B60[2-7]", re.I)),
    ("eval", re.compile(r"\beval\b|code injection|B307", re.I)),
    ("path", re.compile(r"path traversal|directory traversal", re.I)),
    ("ssrf", re.compile(r"ssrf|server-side request", re.I)),
    ("tls", re.compile(r"verify\s*=\s*false|certificate|ssl|tls", re.I)),
    ("weak-crypto", re.compile(r"\bmd5\b|\bsha1\b|weak (hash|crypto|cipher)|B30[34]|B324", re.I)),
    ("root-user", re.compile(r"\broot\b|missing[- ]user|\buser\b", re.I)),
]


def family(f: Finding) -> str:
    text = f"{f.rule_id} {f.title}"
    for name, rx in FAMILIES:
        if rx.search(text):
            return name
    return f.cwe[0] if f.cwe else f.rule_id


def dedupe(findings: List[Finding]) -> List[Finding]:
    """Merge the same problem reported by several tools; keep the highest severity."""
    merged: List[Finding] = []
    index = {}
    order = ["semgrep", "gitleaks", "osv-scanner", "trivy-iac", "trivy-deps", "bandit", "gosec", "brakeman"]
    findings = sorted(findings, key=lambda f: (order.index(f.scanner) if f.scanner in order else 99,
                                               f.file, f.line, f.rule_id))
    for f in findings:
        if f.category == DEPENDENCY:
            keys = [("dep", f.package.lower(), f.version, vid.upper()) for vid in (f.vuln_ids or [f.rule_id])]
        elif f.category == SECRET:
            keys = [("secret", f.file, f.line)]
        elif f.category == IAC:
            keys = [("iac", f.file, family(f))]
        else:
            keys = [("code", f.category, f.file, f.line, family(f))]
            keys += [("code", f.category, f.file, f.line, c) for c in f.cwe]
        hit = next((index[k] for k in keys if k in index), None)
        if hit is None:
            f.tools = [f.scanner]
            merged.append(f)
            for k in keys:
                index[k] = f
            continue
        if f.scanner not in hit.tools:
            hit.tools.append(f.scanner)
        if SEVERITY_RANK[f.severity] > SEVERITY_RANK[hit.severity]:
            hit.severity = f.severity
        if not hit.line and f.line:
            hit.line, hit.end_line = f.line, f.end_line
        for c in f.cwe:
            if c not in hit.cwe:
                hit.cwe.append(c)
        for vid in f.vuln_ids:
            if vid not in hit.vuln_ids:
                hit.vuln_ids.append(vid)
        hit.fixed_version = hit.fixed_version or f.fixed_version
        hit.references = list(dict.fromkeys(hit.references + f.references))[:6]
        for k in keys:
            index.setdefault(k, hit)
    return merged


def enrich(findings: Iterable[Finding], ctx: Context) -> None:
    for f in findings:
        text = ctx.line_text(f.file, f.line)
        if text and not f.snippet and f.category != SECRET:
            f.snippet = text.strip()[:300]
        f.compute_fingerprint(text, kind="secret" if f.category == SECRET else family(f))


def apply_ignores(findings: List[Finding], ctx: Context) -> None:
    rules = [str(r).strip() for r in (ctx.config.get("ignore", "rules", []) or [])]
    for f in findings:
        if f.suppressed:
            continue
        if f.file and path_matches(f.file, ctx.excludes):
            f.suppressed = "ignore"
        elif any(r in (f.rule_id, f"{f.scanner}:{f.rule_id}") or (r.endswith("*") and f.rule_id.startswith(r[:-1]))
                 or r in f.vuln_ids for r in rules):
            f.suppressed = "ignore"
        elif f.file and f.line and f.category != DEPENDENCY:
            line = ctx.line_text(f.file, f.line)
            prev = ctx.line_text(f.file, f.line - 1) if f.line > 1 else ""
            if INLINE_RE.search(line) or re.search(r"coach\s*:\s*ignore-next-line", prev, re.I):
                f.suppressed = "inline"


def load_baseline(path: str) -> Set[str]:
    p = Path(path)
    if not p.is_file():
        return set()
    data = json.loads(p.read_text())
    return set(data.get("fingerprints", [])) if isinstance(data, dict) else set(data)


def write_baseline(path: str, findings: List[Finding]) -> int:
    fps = sorted({f.fingerprint for f in findings if f.suppressed in ("", "baseline")})
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps({"version": 1, "tool": "coach", "fingerprints": fps}, indent=2) + "\n")
    return len(fps)


def apply_baseline(findings: List[Finding], baseline: Set[str]) -> None:
    for f in findings:
        if not f.suppressed and f.fingerprint in baseline:
            f.suppressed = "baseline"


def apply_diff(findings: List[Finding], changed: Optional[List[str]]) -> None:
    """Keep only findings in changed files (dependency findings: when their manifest changed)."""
    if changed is None:
        return
    changed_set = set(changed)
    lock_changed = any(c.rsplit("/", 1)[-1] in LOCKFILES for c in changed)
    for f in findings:
        if f.suppressed:
            continue
        if f.category == DEPENDENCY:
            if not (f.file in changed_set or (not f.file and lock_changed)):
                f.suppressed = "unchanged"
        elif f.file not in changed_set:
            f.suppressed = "unchanged"


def apply_min_severity(findings: List[Finding], minimum: str) -> List[Finding]:
    minimum = (minimum or "info").upper()
    if minimum not in SEVERITY_RANK:
        return findings
    return [f for f in findings if at_least(f.severity, minimum)]
