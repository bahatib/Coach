"""Core data types shared by scanners, the engine, reports and the web backend."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEVERITY_RANK = {s: len(SEVERITIES) - i for i, s in enumerate(SEVERITIES)}  # CRITICAL=5 ... INFO=1

# Finding categories
SECURITY = "security"        # SAST findings (injection, XSS, ...)
SECRET = "secret"            # leaked credentials
DEPENDENCY = "dependency"    # vulnerable third-party packages
IAC = "iac"                  # Dockerfile / Terraform / Kubernetes misconfigurations
QUALITY = "quality"          # lint / code-quality issues
CATEGORIES = [SECURITY, SECRET, DEPENDENCY, IAC, QUALITY]


def normalize_severity(value: Optional[str], default: str = "MEDIUM") -> str:
    """Map the many severity spellings used by tools onto Coach's 5 levels."""
    if value is None:
        return default
    v = str(value).strip().upper()
    aliases = {
        "ERROR": "HIGH", "WARNING": "MEDIUM", "WARN": "MEDIUM", "NOTE": "LOW",
        "MODERATE": "MEDIUM", "UNKNOWN": "LOW", "NEGLIGIBLE": "INFO", "NONE": "INFO",
        "STYLE": "INFO", "INFORMATION": "INFO", "INFORMATIONAL": "INFO",
        "WEAK": "LOW", "IMPORTANT": "HIGH", "SEVERE": "HIGH",
    }
    v = aliases.get(v, v)
    return v if v in SEVERITY_RANK else default


def severity_from_cvss(score) -> str:
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "MEDIUM"
    if s >= 9.0:
        return "CRITICAL"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    if s > 0:
        return "LOW"
    return "INFO"


def at_least(severity: str, threshold: str) -> bool:
    return SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK.get(threshold, 0)


@dataclass
class Finding:
    scanner: str
    rule_id: str
    category: str
    severity: str
    title: str
    file: str = ""                     # path relative to the scanned root, "/" separators
    line: int = 0
    end_line: int = 0
    message: str = ""
    snippet: str = ""
    cwe: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    # dependency findings
    package: str = ""
    version: str = ""
    fixed_version: str = ""
    vuln_ids: List[str] = field(default_factory=list)   # CVE / GHSA / OSV ids
    # filled by the engine
    fingerprint: str = ""
    tools: List[str] = field(default_factory=list)      # all scanners that reported it (after dedupe)
    suppressed: str = ""                                # "", "baseline", "ignore", "inline"
    ai_fix: str = ""

    def compute_fingerprint(self, line_text: str = "", kind: str = "") -> str:
        """Stable id: independent of which tool reported it and of code moving up/down."""
        if self.category == DEPENDENCY:
            key = "|".join([self.category, self.package.lower(), self.version,
                            sorted(self.vuln_ids)[0] if self.vuln_ids else self.rule_id, self.file])
        else:
            text = " ".join((line_text or self.snippet or str(self.line)).split())
            key = "|".join([self.category, kind or self.rule_id, self.file, text])
        self.fingerprint = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:20]
        return self.fingerprint

    def to_dict(self) -> Dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict) -> "Finding":
        known = {k: d[k] for k in cls.__dataclass_fields__ if k in d}
        return cls(**known)


# Scanner run statuses
OK, FAILED, MISSING, SKIPPED, TIMEOUT = "ok", "failed", "missing", "skipped", "timeout"


@dataclass
class ScannerRun:
    name: str
    category: str
    status: str
    detail: str = ""          # error message / skip reason / install hint
    duration: float = 0.0
    findings: int = 0
    version: str = ""

    @property
    def problem(self) -> bool:
        return self.status in (FAILED, MISSING, TIMEOUT)

    def to_dict(self) -> Dict:
        return asdict(self)


@dataclass
class ScanResult:
    target: str
    root: str
    ref: str = ""                 # branch / commit scanned
    languages: Dict[str, int] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    runs: List[ScannerRun] = field(default_factory=list)
    started_at: float = 0.0
    duration: float = 0.0
    diff_base: str = ""
    changed_files: Optional[List[str]] = None
    sbom: Optional[Dict] = None
    coach_version: str = ""
    notes: List[str] = field(default_factory=list)   # coverage gaps worth knowing about

    @property
    def active(self) -> List[Finding]:
        return [f for f in self.findings if not f.suppressed]

    def counts(self) -> Dict[str, int]:
        c = {s: 0 for s in SEVERITIES}
        for f in self.active:
            c[f.severity] = c.get(f.severity, 0) + 1
        return c

    def category_counts(self) -> Dict[str, int]:
        c = {k: 0 for k in CATEGORIES}
        for f in self.active:
            c[f.category] = c.get(f.category, 0) + 1
        return c

    def score(self) -> float:
        """0-100 security score. Quality issues weigh little; one critical hurts a lot."""
        import math
        weights = {"CRITICAL": 25, "HIGH": 10, "MEDIUM": 4, "LOW": 1, "INFO": 0}
        total = 0.0
        for f in self.active:
            w = weights.get(f.severity, 1)
            total += w * (0.2 if f.category == QUALITY else 1.0)
        return round(max(0.0, 100.0 - 18.0 * math.log10(1 + total)), 1)

    @property
    def incomplete(self) -> bool:
        return any(r.problem for r in self.runs)

    def to_dict(self) -> Dict:
        return {
            "coach_version": self.coach_version,
            "target": self.target,
            "ref": self.ref,
            "started_at": self.started_at,
            "duration": round(self.duration, 2),
            "languages": self.languages,
            "diff_base": self.diff_base,
            "changed_files": self.changed_files,
            "score": self.score(),
            "incomplete": self.incomplete,
            "notes": self.notes,
            "counts": self.counts(),
            "category_counts": self.category_counts(),
            "suppressed": len([f for f in self.findings if f.suppressed]),
            "scanners": [r.to_dict() for r in self.runs],
            "findings": [f.to_dict() for f in self.findings],
        }
