"""Secrets (gitleaks), vulnerable dependencies (osv-scanner, trivy fallback), IaC (trivy config)."""

from __future__ import annotations

import os
import re
from typing import Dict, List, Optional

from ..models import DEPENDENCY, IAC, SECRET, Finding, normalize_severity, severity_from_cvss
from ..tools import temp_file, which
from .base import Context, Scanner, ScannerError, path_matches

SECRET_RULE_SEVERITY = {  # well-known high-impact credential types
    "aws-access-token": "CRITICAL", "aws-secret-access-key": "CRITICAL", "gcp-service-account": "CRITICAL",
    "private-key": "CRITICAL", "github-pat": "HIGH", "github-fine-grained-pat": "HIGH", "stripe-access-token": "CRITICAL",
}


class Gitleaks(Scanner):
    name, category, tool = "gitleaks", SECRET, "gitleaks"

    def applies(self, ctx: Context) -> Optional[str]:
        return None if ctx.files else "no files"

    def run(self, ctx: Context, timeout: int) -> List[Finding]:
        report = temp_file(".json")
        try:
            history = bool(ctx.config.get("scan", "secrets_history")) and ctx.is_git
            mode = ["git"] if history else ["dir"]
            cmd = ["gitleaks", *mode, str(ctx.root), "--report-format", "json", "--report-path", report,
                   "--no-banner", "--exit-code", "0", "--redact", "--log-level", "error"]
            self.exec(cmd, ctx, timeout, ok_codes=(0,))
            with open(report, errors="replace") as fh:
                data = self.load_json(fh.read(), "gitleaks") or []
        finally:
            os.unlink(report)
        out = []
        for leak in data:
            rel = ctx.rel(leak.get("File", ""))
            if path_matches(rel, ctx.excludes):
                continue
            rule = leak.get("RuleID", "secret")
            where = f" (commit {leak['Commit'][:8]})" if leak.get("Commit") else ""
            out.append(Finding(
                scanner=self.name, rule_id=rule, category=SECRET,
                severity=SECRET_RULE_SEVERITY.get(rule, "HIGH"),
                title=f"Hard-coded secret: {leak.get('Description') or rule}{where}"[:200],
                message="A credential appears to be committed in the code. Revoke/rotate it, then remove it "
                        "and load it from an environment variable or secret manager.",
                file=rel, line=leak.get("StartLine", 0), end_line=leak.get("EndLine", 0),
                cwe=["CWE-798"], snippet="(secret redacted)",
            ))
        return out


def _line_of(ctx: Context, rel: str, needle: str) -> int:
    if not rel or not needle:
        return 0
    try:
        with open(ctx.root / rel, errors="replace") as fh:
            for i, text in enumerate(fh, 1):
                if needle in text:
                    return i
    except OSError:
        pass
    return 0


def _osv_fixed(vulns: List[Dict], pkg_name: str) -> str:
    fixed = []
    for v in vulns:
        for aff in v.get("affected", []):
            if (aff.get("package") or {}).get("name", "").lower() != pkg_name.lower():
                continue
            for rng in aff.get("ranges", []):
                for ev in rng.get("events", []):
                    v_fixed = ev.get("fixed")
                    if not v_fixed or re.fullmatch(r"[0-9a-f]{40}", v_fixed):  # skip git commit ids
                        continue
                    if v_fixed not in fixed:
                        fixed.append(ev["fixed"])
    return ", ".join(fixed[:3])


class OsvScanner(Scanner):
    name, category, tool = "osv-scanner", DEPENDENCY, "osv-scanner"

    def applies(self, ctx: Context) -> Optional[str]:
        return None if ctx.lockfiles() else "no dependency manifests/lockfiles"

    def run(self, ctx: Context, timeout: int) -> List[Finding]:
        v2 = not self.version().startswith("1.")
        cmd = ["osv-scanner", "scan", "source"] if v2 else ["osv-scanner"]
        cmd += ["--format", "json", "-r", str(ctx.root)]
        r = self.exec(cmd, ctx, timeout, ok_codes=(0, 1, 128))
        if r.returncode == 128:
            return []  # no supported packages found
        data = self.load_json(r.stdout, "osv-scanner") or {}
        out = []
        for res in data.get("results", []):
            rel = ctx.rel((res.get("source") or {}).get("path", ""))
            if path_matches(rel, ctx.excludes):
                continue
            for p in res.get("packages", []):
                pkg = p.get("package", {})
                name, version, eco = pkg.get("name", ""), pkg.get("version", ""), pkg.get("ecosystem", "")
                vulns = {v.get("id"): v for v in p.get("vulnerabilities", [])}
                groups = p.get("groups") or [{"ids": [i]} for i in vulns]
                line = _line_of(ctx, rel, f'"{name}"') or _line_of(ctx, rel, name)
                for g in groups:
                    ids = list(dict.fromkeys(list(g.get("ids", [])) + list(g.get("aliases", []))))
                    vs = [vulns[i] for i in g.get("ids", []) if i in vulns]
                    sev = severity_from_cvss(g["max_severity"]) if g.get("max_severity") else \
                        normalize_severity(next(((v.get("database_specific") or {}).get("severity")
                                                 for v in vs if (v.get("database_specific") or {}).get("severity")),
                                                None))
                    summary = next((v.get("summary") for v in vs if v.get("summary")), "") or "known vulnerability"
                    primary = next((i for i in ids if i.startswith("CVE-")), ids[0] if ids else "OSV")
                    fixed = _osv_fixed(vs, name)
                    out.append(Finding(
                        scanner=self.name, rule_id=primary, category=DEPENDENCY, severity=sev,
                        title=f"{name} {version}: {summary}"[:200],
                        message=f"{eco} package {name} {version} is affected by {', '.join(ids[:4])}."
                                + (f" Upgrade to {fixed}." if fixed else " No fixed version published yet."),
                        file=rel, line=line, package=name, version=version, fixed_version=fixed, vuln_ids=ids,
                        references=[f"https://osv.dev/vulnerability/{g.get('ids', [primary])[0]}"],
                    ))
        return out


def _trivy_skip_dirs(ctx: Context) -> List[str]:
    out = []
    for e in ctx.excludes:
        e = e.strip("/")
        if "*" not in e:
            out += ["--skip-dirs", f"**/{e}"]
    return out


class TrivyDeps(Scanner):
    """Fallback dependency scanner, used only when osv-scanner is not installed."""
    name, category, tool = "trivy-deps", DEPENDENCY, "trivy"

    def applies(self, ctx: Context) -> Optional[str]:
        if not ctx.lockfiles():
            return "no dependency manifests/lockfiles"
        if which("osv-scanner"):
            return "covered by osv-scanner"
        return None

    def run(self, ctx: Context, timeout: int) -> List[Finding]:
        cmd = ["trivy", "fs", "--scanners", "vuln", "--format", "json", "--quiet", "--exit-code", "0",
               *_trivy_skip_dirs(ctx), str(ctx.root)]
        r = self.exec(cmd, ctx, timeout)
        data = self.load_json(r.stdout, "trivy") or {}
        out = []
        for res in data.get("Results") or []:
            rel = ctx.rel(res.get("Target", ""))
            for v in res.get("Vulnerabilities") or []:
                name, ver = v.get("PkgName", ""), v.get("InstalledVersion", "")
                fixed = v.get("FixedVersion", "")
                out.append(Finding(
                    scanner=self.name, rule_id=v.get("VulnerabilityID", ""), category=DEPENDENCY,
                    severity=normalize_severity(v.get("Severity")),
                    title=f"{name} {ver}: {v.get('Title') or v.get('VulnerabilityID')}"[:200],
                    message=(v.get("Description") or "")[:600] + (f" Upgrade to {fixed}." if fixed else ""),
                    file=rel, line=_line_of(ctx, rel, name), package=name, version=ver, fixed_version=fixed,
                    vuln_ids=[v.get("VulnerabilityID", "")], cwe=list(v.get("CweIDs") or []),
                    references=[v["PrimaryURL"]] if v.get("PrimaryURL") else [],
                ))
        return out


class TrivyIac(Scanner):
    name, category, tool = "trivy-iac", IAC, "trivy"

    def applies(self, ctx: Context) -> Optional[str]:
        return None if ctx.iac_files() else "no Dockerfile/Terraform/Kubernetes files"

    def run(self, ctx: Context, timeout: int) -> List[Finding]:
        cmd = ["trivy", "config", "--format", "json", "--quiet", "--exit-code", "0",
               *_trivy_skip_dirs(ctx), str(ctx.root)]
        r = self.exec(cmd, ctx, timeout)
        data = self.load_json(r.stdout, "trivy") or {}
        out = []
        for res in data.get("Results") or []:
            rel = ctx.rel(res.get("Target", ""))
            for m in res.get("Misconfigurations") or []:
                if m.get("Status") and m.get("Status") != "FAIL":
                    continue
                cause = m.get("CauseMetadata") or {}
                msg = m.get("Message") or m.get("Description") or ""
                if m.get("Resolution"):
                    msg += f" Fix: {m['Resolution']}"
                out.append(Finding(
                    scanner=self.name, rule_id=m.get("AVDID") or m.get("ID", ""), category=IAC,
                    severity=normalize_severity(m.get("Severity")), title=(m.get("Title") or m.get("ID", ""))[:200],
                    message=msg, file=rel, line=cause.get("StartLine") or 0, end_line=cause.get("EndLine") or 0,
                    references=[m["PrimaryURL"]] if m.get("PrimaryURL") else [],
                ))
        return out


def trivy_sbom(root: str, timeout: int = 900) -> Optional[Dict]:
    """CycloneDX SBOM of the project's dependencies (None if trivy is missing or fails)."""
    import json
    from ..tools import run_tool
    if not which("trivy"):
        return None
    out = temp_file(".cdx.json")
    try:
        r = run_tool(["trivy", "fs", "--format", "cyclonedx", "--quiet", "--output", out, root], timeout=timeout)
        if r.returncode != 0:
            raise ScannerError((r.stderr or "")[-300:])
        with open(out) as fh:
            return json.load(fh)
    finally:
        if os.path.exists(out):
            os.unlink(out)

