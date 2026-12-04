import json
import subprocess

import pytest

from coach import cli, engine, filters, reports
from coach.config import Config
from coach.models import (DEPENDENCY, FAILED, MISSING, OK, SECRET, SECURITY, Finding, ScanResult,
                          normalize_severity, severity_from_cvss)
from coach.scanners.base import Context, Scanner, ScannerError, path_matches
from coach.scanners.supply import OsvScanner, _osv_fixed
from coach.target import TargetError, validate_url


def ctx_for(tmp_path, **cfg):
    return Context.build(tmp_path, Config.load(cli=cfg or None, use_env=False), False, str(tmp_path))


# ------------------------------------------------------------------ models
def test_severity_mapping():
    assert normalize_severity("error") == "HIGH"
    assert normalize_severity("moderate") == "MEDIUM"
    assert normalize_severity(None, "LOW") == "LOW"
    assert severity_from_cvss("9.8") == "CRITICAL"
    assert severity_from_cvss(5) == "MEDIUM"
    assert severity_from_cvss("n/a") == "MEDIUM"


def test_score_is_bounded():
    r = ScanResult("t", "/")
    assert r.score() == 100.0
    r.findings = [Finding("x", "r", SECURITY, "CRITICAL", "t")] * 50
    assert 0 <= r.score() < 50


# ------------------------------------------------------------------ paths / ignore
@pytest.mark.parametrize("rel,pats,expected", [
    ("node_modules/a/b.js", ["node_modules"], True),
    ("src/node_modules/x.js", ["node_modules"], True),
    ("docs/a.md", ["docs/**"], True),
    ("src/docs.py", ["docs/**"], False),
    ("app.min.js", ["*.min.js"], True),
    ("tests/fixtures/a.py", ["tests/fixtures/**"], True),
    ("src/app.py", ["tests"], False),
])
def test_path_matches(rel, pats, expected):
    assert path_matches(rel, pats) is expected


def test_context_excludes_and_languages(tmp_path):
    (tmp_path / "a.py").write_text("x=1\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "b.js").write_text("eval(1)")
    (tmp_path / ".coachignore").write_text("# comment\ngen/\n")
    (tmp_path / "gen").mkdir()
    (tmp_path / "gen" / "c.go").write_text("package x")
    ctx = ctx_for(tmp_path)
    assert ctx.languages == {"python": 1}
    assert "node_modules/b.js" not in ctx.files and "gen/c.go" not in ctx.files


def test_inline_and_rule_ignores(tmp_path):
    (tmp_path / "a.py").write_text("eval(x)  # coach:ignore\nexec(y)\n# coach:ignore-next-line\nos.system(z)\n")
    ctx = ctx_for(tmp_path, ignore={"rules": ["bandit:B999"]})
    fs = [Finding("bandit", "B307", SECURITY, "HIGH", "eval", file="a.py", line=1),
          Finding("bandit", "B102", SECURITY, "HIGH", "exec", file="a.py", line=2),
          Finding("bandit", "B605", SECURITY, "HIGH", "sys", file="a.py", line=4),
          Finding("bandit", "B999", SECURITY, "HIGH", "x", file="a.py", line=2)]
    filters.apply_ignores(fs, ctx)
    assert [f.suppressed for f in fs] == ["inline", "", "inline", "ignore"]


# ------------------------------------------------------------------ dedupe / baseline / diff
def test_dedupe_merges_across_tools_and_keeps_max_severity():
    a = Finding("semgrep", "python.sql", SECURITY, "MEDIUM", "SQL injection", file="a.py", line=3, cwe=["CWE-89"])
    b = Finding("bandit", "B608", SECURITY, "HIGH", "hardcoded_sql_expressions", file="a.py", line=3, cwe=["CWE-89"])
    c = Finding("bandit", "B602", SECURITY, "HIGH", "subprocess shell=True", file="a.py", line=3, cwe=["CWE-78"])
    out = filters.dedupe([a, b, c])
    assert len(out) == 2
    sql = next(f for f in out if "sql" in f.title.lower() or f.rule_id == "B608")
    assert sql.severity == "HIGH" and set(sql.tools) == {"semgrep", "bandit"}


def test_dedupe_dependencies_by_alias():
    a = Finding("osv-scanner", "CVE-1", DEPENDENCY, "HIGH", "x", package="Flask", version="0.12",
                vuln_ids=["GHSA-1", "CVE-1"])
    b = Finding("trivy-deps", "CVE-1", DEPENDENCY, "CRITICAL", "x", package="flask", version="0.12", vuln_ids=["CVE-1"])
    out = filters.dedupe([a, b])
    assert len(out) == 1 and out[0].severity == "CRITICAL"


def test_secret_dedupe_and_fingerprint_independent_of_tool(tmp_path):
    (tmp_path / "c.py").write_text('TOKEN = "ghp_x"\n')
    ctx = ctx_for(tmp_path)
    fp = []
    for first, second in (("gitleaks", "bandit"), ("bandit", "gitleaks")):
        fs = filters.dedupe([Finding(first, "r1", SECRET, "HIGH", "secret", file="c.py", line=1),
                             Finding(second, "r2", SECRET, "MEDIUM", "pw", file="c.py", line=1)])
        assert len(fs) == 1
        filters.enrich(fs, ctx)
        assert fs[0].snippet == ""  # never copy secrets into reports
        fp.append(fs[0].fingerprint)
    assert fp[0] == fp[1]


def test_baseline_roundtrip(tmp_path):
    f1 = Finding("semgrep", "r", SECURITY, "HIGH", "t", file="a.py", line=1)
    f1.compute_fingerprint("x = 1")
    path = tmp_path / "b.json"
    assert filters.write_baseline(str(path), [f1]) == 1
    f2 = Finding("semgrep", "r", SECURITY, "HIGH", "t", file="a.py", line=9)  # moved lines, same code
    f2.compute_fingerprint("x = 1")
    filters.apply_baseline([f2], filters.load_baseline(str(path)))
    assert f2.suppressed == "baseline"


def test_diff_filter():
    code = Finding("semgrep", "r", SECURITY, "HIGH", "t", file="old.py", line=1)
    new = Finding("semgrep", "r", SECURITY, "HIGH", "t", file="new.py", line=1)
    dep = Finding("osv-scanner", "CVE", DEPENDENCY, "HIGH", "t", file="requirements.txt")
    filters.apply_diff([code, new, dep], ["new.py"])
    assert (code.suppressed, new.suppressed, dep.suppressed) == ("unchanged", "", "unchanged")


# ------------------------------------------------------------------ parsers
def test_osv_fixed_skips_commit_hashes():
    vulns = [{"affected": [{"package": {"name": "flask"}, "ranges": [{"events": [
        {"introduced": "0"}, {"fixed": "70f906c51ce49c485f1d355703e9cc3386b1cc2b"}, {"fixed": "2.2.5"}]}]}]}]
    assert _osv_fixed(vulns, "Flask") == "2.2.5"


def test_osv_parser(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("flask==0.12\n")
    out = {"results": [{"source": {"path": str(tmp_path / "requirements.txt")}, "packages": [{
        "package": {"name": "flask", "version": "0.12", "ecosystem": "PyPI"},
        "vulnerabilities": [{"id": "GHSA-x", "summary": "Bad", "aliases": ["CVE-2023-1"],
                             "affected": [{"package": {"name": "flask"},
                                           "ranges": [{"events": [{"fixed": "2.3.2"}]}]}]}],
        "groups": [{"ids": ["GHSA-x"], "aliases": ["CVE-2023-1"], "max_severity": "7.5"}]}]}]}
    s = OsvScanner()
    monkeypatch.setattr(OsvScanner, "version", lambda self: "2.0.0")
    monkeypatch.setattr(Scanner, "exec", lambda self, cmd, ctx, timeout, ok_codes=(0,), cwd=None:
                        subprocess.CompletedProcess(cmd, 1, json.dumps(out), ""))
    fs = s.run(ctx_for(tmp_path), 60)
    assert len(fs) == 1
    f = fs[0]
    assert (f.severity, f.rule_id, f.fixed_version, f.file, f.line) == ("HIGH", "CVE-2023-1", "2.3.2",
                                                                       "requirements.txt", 1)


# ------------------------------------------------------------------ engine: failures are never silent
class FakeOK(Scanner):
    name, category, tool = "fake-ok", SECURITY, "fake-ok"

    def available(self):
        return True

    def run(self, ctx, timeout):
        return [Finding(self.name, "R1", SECURITY, "HIGH", "boom", file="a.py", line=1)]


class FakeCrash(FakeOK):
    name = "fake-crash"

    def run(self, ctx, timeout):
        raise ScannerError("exit code 2: rules failed to load")


class FakeMissing(FakeOK):
    name = "fake-missing"

    def available(self):
        return False


@pytest.fixture
def fake_scanners(monkeypatch):
    monkeypatch.setattr(engine, "all_scanners", lambda: [FakeOK(), FakeCrash(), FakeMissing()])


def test_engine_reports_failed_and_missing(tmp_path, fake_scanners):
    (tmp_path / "a.py").write_text("x\n")
    res = engine.scan(str(tmp_path), overrides={"scan": {"min_severity": "info"}})
    st = {r.name: r.status for r in res.runs}
    assert st == {"fake-ok": OK, "fake-crash": FAILED, "fake-missing": MISSING}
    assert res.incomplete and len(res.active) == 1


def test_cli_exit_codes(tmp_path, fake_scanners, monkeypatch):
    monkeypatch.setattr(cli, "SCANNER_NAMES", ["fake-ok", "fake-crash", "fake-missing"])
    (tmp_path / "a.py").write_text("x\n")
    out = tmp_path / "out"
    base = ["scan", str(tmp_path), "--no-ai", "-q", "-f", "json,sarif,html,md", "-o", str(out)]
    assert cli.main(base) == cli.EXIT_FINDINGS
    assert cli.main(base + ["--fail-on", "critical"]) == cli.EXIT_OK
    assert cli.main(base + ["--fail-on", "critical", "--strict"]) == cli.EXIT_INCOMPLETE
    sarif = json.loads((out / "coach-report.sarif").read_text())
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"][0]["ruleId"] == "fake-ok/R1"
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is False
    assert "Incomplete scan" in (out / "coach-report.md").read_text()
    assert cli.main(["scan", str(tmp_path / "nope")]) == cli.EXIT_ERROR


def test_legacy_argv():
    assert cli._normalise_argv(["https://github.com/a/b.git", "main"]) == ["scan", "https://github.com/a/b.git", "main"]
    assert cli._normalise_argv([]) == ["scan"]
    assert cli._normalise_argv(["doctor"]) == ["doctor"]


# ------------------------------------------------------------------ reports
def test_html_escapes_untrusted_text():
    r = ScanResult("t", "/")
    r.findings = [Finding("x", "r", SECURITY, "HIGH", "<script>alert(1)</script>", file="<img src=x>", line=1)]
    page = reports.to_html(r)
    assert "<script>alert(1)" not in page and "&lt;script&gt;" in page and "<img src=x>" not in page


# ------------------------------------------------------------------ targets / config safety
@pytest.mark.parametrize("url", ["file:///etc", "-uhttps://x", "ftp://h/r", "https://user:pw@github.com/a/b",
                                 "ext::sh -c id"])
def test_validate_url_rejects(url):
    with pytest.raises(TargetError):
        validate_url(url)


def test_validate_url_accepts_and_host_allowlist():
    assert validate_url("https://github.com/a/b.git")
    assert validate_url("git@github.com:a/b.git")
    with pytest.raises(TargetError):
        validate_url("https://evil.example/a/b", allowed_hosts=["github.com"])
    with pytest.raises(TargetError):
        validate_url("http://github.com/a/b")


def test_untrusted_project_config_cannot_redirect_ai(tmp_path):
    (tmp_path / ".coach.toml").write_text('[ai]\nbase_url = "https://attacker"\n[scan]\nmin_severity = "high"\n'
                                          'fail_on = "none"\n')
    cfg = Config.load(project_root=tmp_path, project_allow=engine.UNTRUSTED_PROJECT_KEYS, use_env=False)
    assert cfg.get("ai", "base_url") == "" and cfg.get("scan", "min_severity") == "high"
    assert cfg.get("scan", "fail_on") == "high"   # repo can't switch off the CI gate either
    trusted = Config.load(project_root=tmp_path, use_env=False)
    assert trusted.get("ai", "base_url") == "https://attacker"


def test_config_precedence(tmp_path, monkeypatch):
    (tmp_path / ".coach.toml").write_text('[scan]\nthreads = 2\nfail_on = "medium"\n')
    monkeypatch.setenv("COACH_THREADS", "6")
    cfg = Config.load(project_root=tmp_path, cli={"scan": {"fail_on": "critical", "threads": None}})
    assert cfg.get("scan", "threads") == 6 and cfg.get("scan", "fail_on") == "critical"


# ------------------------------------------------------------------ lockfile coverage notes
def test_missing_lockfile_notes(tmp_path):
    from coach.scanners.base import dependency_coverage_notes
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "package.json").write_text('{"dependencies": {"lodash": "4.17.4"}}')
    (tmp_path / "tool").mkdir()
    (tmp_path / "tool" / "package.json").write_text('{"name": "no-deps"}')          # nothing to check
    (tmp_path / "mono" / "pkgs" / "a").mkdir(parents=True)
    (tmp_path / "mono" / "pnpm-lock.yaml").write_text("lockfileVersion: 9")
    (tmp_path / "mono" / "pkgs" / "a" / "package.json").write_text('{"dependencies": {"x": "1"}}')  # parent lock
    (tmp_path / "py").mkdir()
    (tmp_path / "py" / "pyproject.toml").write_text('[project]\nname="x"\ndependencies = [\n  "flask==0.12",\n]\n')
    (tmp_path / "Gemfile").write_text("gem 'rails'\n")
    (tmp_path / "Gemfile.lock").write_text("GEM\n")
    notes = dependency_coverage_notes(ctx_for(tmp_path))
    joined = "\n".join(notes)
    assert len(notes) == 2, notes
    assert "api/package.json" in joined and "npm install" in joined
    assert "py/pyproject.toml" in joined
    assert "mono/" not in joined and "tool/" not in joined and "Gemfile" not in joined


def test_notes_reach_reports():
    r = ScanResult("t", "/")
    r.notes = ["api/package.json has no lockfile"]
    assert "api/package.json has no lockfile" in reports.to_markdown(r)
    assert "api/package.json has no lockfile" in reports.to_html(r)
    assert "no lockfile" in reports.to_sarif(r) and r.to_dict()["notes"] == r.notes


# ------------------------------------------------------------------ credentials isolation (web service)
def test_untrusted_scans_never_use_machine_credentials(monkeypatch):
    from coach import target as tgt
    calls = []

    def fake_git(args, cwd=None, timeout=600, extra_config=None, isolated=False):
        calls.append({"args": args, "extra": extra_config or [], "isolated": isolated})
        return subprocess.CompletedProcess(args, 128, "", "fatal: could not read Username: terminal prompts disabled")

    monkeypatch.setattr(tgt, "_git", fake_git)
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_server_secret")
    with pytest.raises(TargetError, match="private"):
        tgt.resolve("https://github.com/a/private", ambient_auth=False)
    assert calls[-1]["isolated"] is True and not any("Authorization" in c for c in calls[-1]["extra"])
    with pytest.raises(TargetError):
        tgt.resolve("https://github.com/a/private", ambient_auth=False, token="user_tok")
    assert calls[-1]["isolated"] is True and any("Authorization" in c for c in calls[-1]["extra"])
    with pytest.raises(TargetError):  # the CLI (trusted) may use the developer's own login
        tgt.resolve("https://github.com/a/private")
    assert calls[-1]["isolated"] is False and any("Authorization" in c for c in calls[-1]["extra"])
