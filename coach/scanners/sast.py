"""Static analysis (SAST): Semgrep for every language, plus language specialists."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import List, Optional

from ..models import IAC, QUALITY, SECRET, SECURITY, Finding, normalize_severity
from .base import Context, Scanner, ScannerError

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
CWE_RE = re.compile(r"CWE-\d+", re.I)
PLACEHOLDERS = {"password", "changeme", "change_me", "example", "xxxxxxxx", "your_password", "secret_key",
                "placeholder", "redacted", "token", "dummy"}


def short_title(text: str, limit: int = 140) -> str:
    """First sentence of a long tool message, cut at a word boundary."""
    text = " ".join(str(text).split())
    first = re.split(r"(?<=[.!?])\s", text, maxsplit=1)[0]
    if len(first) <= limit:
        return first
    return first[:limit].rsplit(" ", 1)[0].rstrip(",;:") + "..."


def _cwes(value) -> List[str]:
    items = value if isinstance(value, list) else [value] if value else []
    out = []
    for item in items:
        if isinstance(item, dict):
            item = item.get("id") or item.get("cwe") or ""
        if isinstance(item, int):
            item = f"CWE-{item}"
        for m in CWE_RE.findall(str(item)):
            m = m.upper()
            if m not in out:
                out.append(m)
        if str(item).isdigit():
            out.append(f"CWE-{item}")
    return out


def _simple_dir_names(excludes: List[str]) -> List[str]:
    return [e.strip("/").rstrip("/**") for e in excludes if "*" not in e.strip("/").rstrip("/**")]


class Semgrep(Scanner):
    name, category, tool = "semgrep", SECURITY, "semgrep"

    def applies(self, ctx: Context) -> Optional[str]:
        return None if ctx.languages or ctx.iac_files() else "no source files"

    def run(self, ctx: Context, timeout: int) -> List[Finding]:
        sem = ctx.config.section("semgrep")
        configs = list(sem.get("configs") or ["p/default"]) + list(sem.get("extra_configs") or [])
        if RULES_DIR.is_dir():
            configs.append(str(RULES_DIR))
        cmd = ["semgrep", "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check",
               "--timeout", "30", "--max-target-bytes", "2000000"]
        for c in configs:
            cmd += ["--config", c]
        for e in ctx.excludes:
            cmd += ["--exclude", e.strip("/")]
        cmd.append(str(ctx.root))
        r = self.exec(cmd, ctx, timeout, ok_codes=(0, 1))
        data = self.load_json(r.stdout, "semgrep") or {}
        fatal = [e for e in data.get("errors", []) if e.get("level") == "error" and not e.get("path")]
        if fatal and not data.get("results"):
            msg = fatal[0].get("message") or fatal[0].get("type") or "unknown error"
            raise ScannerError(f"semgrep could not run its rules: {str(msg)[:300]}")
        findings = []
        for res in data.get("results", []):
            extra = res.get("extra", {})
            meta = extra.get("metadata", {}) or {}
            rule = res.get("check_id", "semgrep")
            cat = SECURITY if (str(meta.get("category", "security")).lower() == "security"
                               or meta.get("cwe")) else QUALITY
            if ".secrets." in f".{rule}." or rule.startswith("generic.secrets"):
                cat = SECRET
            elif rule.split(".")[0] in ("dockerfile", "terraform", "kubernetes", "docker-compose") \
                    or rule.startswith("yaml.kubernetes") or rule.startswith("yaml.docker-compose"):
                cat = IAC
            sev = normalize_severity(meta.get("impact") if meta.get("impact") in ("HIGH", "MEDIUM", "LOW")
                                     else extra.get("severity"))
            refs = meta.get("references") or []
            if meta.get("source"):
                refs = [meta["source"], *refs]
            findings.append(Finding(
                scanner=self.name, rule_id=rule, category=cat, severity=sev,
                title=short_title(extra.get("message") or rule),
                message=(extra.get("message") or "").strip(),
                file=ctx.rel(res.get("path", "")), line=res.get("start", {}).get("line", 0),
                end_line=res.get("end", {}).get("line", 0),
                cwe=_cwes(meta.get("cwe")), references=[str(x) for x in refs][:5],
            ))
        return findings


class Bandit(Scanner):
    name, category, tool = "bandit", SECURITY, "bandit"

    def applies(self, ctx: Context) -> Optional[str]:
        return None if ctx.has("python") else "no Python code"

    def run(self, ctx: Context, timeout: int) -> List[Finding]:
        excl = ",".join(f"*/{d}/*" for d in _simple_dir_names(ctx.excludes))
        cmd = ["bandit", "-r", str(ctx.root), "-f", "json", "-q"]
        if excl:
            cmd += ["-x", excl]
        r = self.exec(cmd, ctx, timeout, ok_codes=(0, 1))
        data = self.load_json(r.stdout, "bandit") or {}
        out = []
        for i in data.get("results", []):
            sev = normalize_severity(i.get("issue_severity"))
            if str(i.get("issue_confidence", "")).upper() == "LOW" and sev != "LOW":
                sev = {"CRITICAL": "HIGH", "HIGH": "MEDIUM", "MEDIUM": "LOW"}.get(sev, sev)
            test_id = str(i.get("test_id", ""))
            is_secret = test_id in ("B105", "B106", "B107")   # hardcoded password checks
            if is_secret:
                m = re.search(r"'(.*)'", i.get("issue_text", ""))
                value = m.group(1) if m else ""
                if len(value) < 8 or value.lower() in PLACEHOLDERS or re.fullmatch(r"[a-z_]+", value):
                    continue   # constants like SECRET = "secret", "changeme", empty strings
            out.append(Finding(
                scanner=self.name, rule_id=test_id, category=SECRET if is_secret else SECURITY,
                severity="MEDIUM" if is_secret else sev,
                title=f"{i.get('test_name', '')}: {i.get('issue_text', '')}".strip(": ")[:200],
                message=i.get("issue_text", ""), file=ctx.rel(i.get("filename", "")),
                line=i.get("line_number", 0), cwe=_cwes((i.get("issue_cwe") or {}).get("id")),
                references=[i["more_info"]] if i.get("more_info") else [],
            ))
        return out


class Gosec(Scanner):
    name, category, tool = "gosec", SECURITY, "gosec"

    def applies(self, ctx: Context) -> Optional[str]:
        return None if ctx.has("go") else "no Go code"

    def run(self, ctx: Context, timeout: int) -> List[Finding]:
        r = self.exec(["gosec", "-fmt=json", "-quiet", "-no-fail", "./..."], ctx, timeout, ok_codes=(0, 1))
        data = self.load_json(r.stdout, "gosec") or {}
        out = []
        for i in data.get("Issues") or []:
            line = str(i.get("line", "0")).split("-")[0]
            out.append(Finding(
                scanner=self.name, rule_id=i.get("rule_id", ""), category=SECURITY,
                severity=normalize_severity(i.get("severity")), title=i.get("details", "")[:200],
                message=i.get("details", ""), file=ctx.rel(i.get("file", "")),
                line=int(line) if line.isdigit() else 0, cwe=_cwes((i.get("cwe") or {}).get("id")),
            ))
        return out


class Brakeman(Scanner):
    name, category, tool = "brakeman", SECURITY, "brakeman"

    def applies(self, ctx: Context) -> Optional[str]:
        return None if (ctx.root / "config" / "application.rb").is_file() else "not a Rails app"

    def run(self, ctx: Context, timeout: int) -> List[Finding]:
        r = self.exec(["brakeman", "-f", "json", "-q", "--no-pager", "--no-exit-on-warn", "--no-exit-on-error",
                       "-p", str(ctx.root)], ctx, timeout, ok_codes=(0, 3, 4))
        data = self.load_json(r.stdout, "brakeman") or {}
        conf = {"High": "HIGH", "Medium": "MEDIUM", "Weak": "LOW"}
        return [Finding(
            scanner=self.name, rule_id=w.get("check_name", ""), category=SECURITY,
            severity=conf.get(w.get("confidence"), "MEDIUM"),
            title=f"{w.get('warning_type', '')}: {w.get('message', '')}"[:200], message=w.get("message", ""),
            file=ctx.rel(w.get("file", "")), line=w.get("line") or 0, cwe=_cwes(w.get("cwe_id")),
            references=[w["link"]] if w.get("link") else [],
        ) for w in data.get("warnings", [])]


class Ruff(Scanner):
    name, category, tool, quality = "ruff", QUALITY, "ruff", True
    SERIOUS = re.compile(r"^(F82\d|F63\d|F7\d\d|E9\d\d|F811|PLE)")

    def applies(self, ctx: Context) -> Optional[str]:
        return None if ctx.has("python") else "no Python code"

    def run(self, ctx: Context, timeout: int) -> List[Finding]:
        cmd = ["ruff", "check", "--output-format", "json", "--exit-zero", "--no-cache"]
        for e in ctx.excludes:
            cmd += ["--extend-exclude", e.strip("/")]
        cmd.append(str(ctx.root))
        r = self.exec(cmd, ctx, timeout, ok_codes=(0,))
        out = []
        for i in self.load_json(r.stdout, "ruff") or []:
            code = i.get("code") or "syntax-error"
            out.append(Finding(
                scanner=self.name, rule_id=code, category=QUALITY,
                severity="MEDIUM" if self.SERIOUS.match(code) or code == "syntax-error" else "LOW",
                title=f"{code}: {i.get('message', '')}"[:200], message=i.get("message", ""),
                file=ctx.rel(i.get("filename", "")), line=(i.get("location") or {}).get("row", 0),
                references=[i["url"]] if i.get("url") else [],
            ))
        return out


class Eslint(Scanner):
    name, category, tool, quality = "eslint", QUALITY, "eslint", True
    CONFIGS = ("eslint.config.js", "eslint.config.mjs", "eslint.config.cjs", "eslint.config.ts",
               ".eslintrc", ".eslintrc.js", ".eslintrc.cjs", ".eslintrc.json", ".eslintrc.yml", ".eslintrc.yaml")

    def _binary(self, ctx: Context) -> Optional[str]:
        local = ctx.root / "node_modules" / ".bin" / ("eslint.cmd" if os.name == "nt" else "eslint")
        if local.exists():
            return str(local)
        from ..tools import which
        return which("eslint")

    def available(self) -> bool:
        return True  # checked per project in applies()

    def applies(self, ctx: Context) -> Optional[str]:
        if not ctx.has("javascript", "typescript"):
            return "no JavaScript/TypeScript code"
        if not any((ctx.root / c).is_file() for c in self.CONFIGS):
            return "project has no ESLint config"
        if not self._binary(ctx):
            return "ESLint not installed in the project (npm install)"
        return None

    def run(self, ctx: Context, timeout: int) -> List[Finding]:
        r = self.exec([self._binary(ctx), "-f", "json", "."], ctx, timeout, ok_codes=(0, 1))
        out = []
        for f in self.load_json(r.stdout, "eslint") or []:
            for m in f.get("messages", []):
                rule = m.get("ruleId") or "parse-error"
                out.append(Finding(
                    scanner=self.name, rule_id=rule, category=QUALITY,
                    severity="MEDIUM" if m.get("severity") == 2 else "LOW",
                    title=f"{rule}: {m.get('message', '')}"[:200], message=m.get("message", ""),
                    file=ctx.rel(f.get("filePath", "")), line=m.get("line") or 0,
                ))
        return out


class Cppcheck(Scanner):
    name, category, tool, quality = "cppcheck", QUALITY, "cppcheck", True

    def applies(self, ctx: Context) -> Optional[str]:
        return None if ctx.has("c", "cpp") else "no C/C++ code"

    def run(self, ctx: Context, timeout: int) -> List[Finding]:
        import xml.etree.ElementTree as ET
        cmd = ["cppcheck", "--enable=warning,performance,portability", "--inline-suppr", "--xml",
               "--xml-version=2", "-q", "--error-exitcode=0"]
        for d in _simple_dir_names(ctx.excludes):
            cmd += ["-i", d]
        cmd.append(str(ctx.root))
        r = self.exec(cmd, ctx, timeout, ok_codes=(0,))
        xml = r.stderr or "<results/>"
        if "<!DOCTYPE" in xml or "<!ENTITY" in xml:   # never expand entities from tool output
            raise ScannerError("unexpected DTD in cppcheck output")
        try:
            tree = ET.fromstring(xml)  # nosec B314 - DTD/entities rejected above
        except ET.ParseError as e:
            raise ScannerError(f"could not parse cppcheck XML: {e}")
        sev = {"error": "MEDIUM", "warning": "LOW", "performance": "LOW", "portability": "LOW"}
        out = []
        for err in tree.iter("error"):
            if err.get("id") in ("missingInclude", "missingIncludeSystem", "unmatchedSuppression"):
                continue
            loc = err.find("location")
            out.append(Finding(
                scanner=self.name, rule_id=err.get("id", ""), category=QUALITY,
                severity=sev.get(err.get("severity", ""), "INFO"), title=err.get("msg", "")[:200],
                message=err.get("verbose", ""), file=ctx.rel(loc.get("file", "")) if loc is not None else "",
                line=int(loc.get("line", 0)) if loc is not None else 0,
                cwe=_cwes(err.get("cwe")),
            ))
        return out
