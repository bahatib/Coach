# Coach

**One command to find security problems in your code** — vulnerable code (SAST), leaked secrets, vulnerable
dependencies, Docker/Terraform/Kubernetes misconfigurations and code-quality issues — in one report, with
optional AI fix suggestions.

📘 **[User guide (PDF)](Documentation.pdf)** — installation, usage, reports, configuration, CI and the web app, with screenshots.

Coach runs proven open-source scanners for you, merges duplicate findings, and tells you clearly when a check
could **not** run (it never shows a silent "all clear").

| Check | Tool | Languages / files |
|---|---|---|
| Vulnerable code (SAST) | Semgrep (+ Bandit, gosec, Brakeman) | 30+ languages |
| Leaked secrets / API keys | Gitleaks | everything (optionally full git history) |
| Vulnerable dependencies | OSV-Scanner (Trivy fallback) | npm, pnpm, yarn, pip, poetry, uv, Go, Cargo, Maven, Gradle, Composer, Bundler, NuGet, … |
| Infrastructure as code | Trivy | Dockerfile, Kubernetes, Terraform, Helm, Compose |
| Code quality | Ruff, ESLint (project config), cppcheck | Python, JS/TS, C/C++ |

---

## Install

**Linux / macOS / WSL (recommended)** — installs Coach and all scanners:

```bash
curl -fsSL https://raw.githubusercontent.com/Rukundo-Bahati/Coach/main/install.sh | bash
```

**With pipx / uv / pip** (any OS, including Windows):

```bash
pipx install "git+https://github.com/Rukundo-Bahati/Coach.git"
coach setup        # downloads semgrep, gitleaks, osv-scanner, trivy, bandit, ruff (checksums verified)
```

**Docker** (nothing to install):

```bash
docker build -t coach .
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" coach          # reports in ./coach-reports
docker run --rm coach scan https://github.com/owner/repo -f console
```

`coach doctor` shows what is installed. Scanners live in `~/.coach` and never touch your system Python.

## Use

```bash
coach                                   # scan the current folder
coach scan path/to/project
coach scan https://github.com/owner/repo            # public repo (default branch)
coach scan https://github.com/owner/repo -b develop
coach scan https://github.com/owner/private --token $GITHUB_TOKEN   # or just export GITHUB_TOKEN
coach https://github.com/owner/repo main            # Coach 1.x syntax still works
```

Useful options:

| Option | What it does |
|---|---|
| `-f console,html,json,sarif,md,sbom` | report formats (files go to `-o DIR`, default `~/coach_reports/<repo>-<time>`) |
| `--fail-on high` | exit code 1 if anything ≥ this severity is found (CI gate). `none` never fails |
| `--min-severity medium` | hide low-severity noise |
| `--diff origin/main` | only report issues in files you changed (great for pull requests) |
| `--write-baseline .coach-baseline.json` / `--baseline …` | accept today's findings, report only new ones from now on |
| `--only semgrep,gitleaks` / `--skip ruff` / `--no-quality` | choose scanners |
| `--history` | also search the whole git history for secrets |
| `--sbom` | write a CycloneDX SBOM (`coach-sbom.cdx.json`) |
| `--ai` | add AI fix suggestions (see below) |
| `--strict` | exit 2 if any scanner is missing or failed |

Exit codes: `0` ok · `1` findings at/above `--fail-on` · `2` incomplete scan (`--strict`) · `3` error.

## Configure a project

`coach init` creates `.coach.toml` and `.coachignore` in your project:

```toml
[scan]
fail_on = "high"
min_severity = "low"
formats = ["console", "html", "sarif"]
skip = ["ruff"]

[ignore]
paths = ["tests/fixtures/**"]
rules = ["bandit:B101", "CVE-2023-12345"]
```

Suppress one line with a comment: `# coach:ignore` (or `// coach:ignore`), or `# coach:ignore-next-line` on the
line above. Settings are layered: defaults → `~/.coach/config.toml` → project `.coach.toml` → `COACH_*`
environment variables → command-line flags.

## AI fix suggestions

Set **one** key and run with `--ai` (or answer "y" when asked):

```bash
export OPENROUTER_API_KEY=...   # free models available; Coach picks one and falls back automatically
export DEEPSEEK_API_KEY=...     # or
export OPENAI_API_KEY=...       # or any OpenAI-compatible server:
export COACH_AI_API_KEY=... COACH_AI_BASE_URL=https://your-server/v1 COACH_AI_MODEL=model-name
```

Keys are read from the environment only. Secrets found in your code are **never** sent to the AI; set
`[ai] send_code = false` to send no code at all. Without a key Coach falls back to `tgpt` if installed.

## GitHub Actions

```yaml
name: Security
on: [push, pull_request]
jobs:
  coach:
    runs-on: ubuntu-latest
    permissions: { contents: read, security-events: write }
    steps:
      - uses: actions/checkout@v4
      - uses: Rukundo-Bahati/Coach@main
        with:
          fail-on: high          # break the build on high/critical
          # diff-only: auto      # on PRs only new issues in changed files (default)
```

Results appear in the repo's **Security → Code scanning** tab, a summary is added to the job page, and the
HTML/JSON reports are uploaded as an artifact.

## Development

```bash
python -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
pytest -q tests
```

Layout: `coach/scanners/` (one adapter per tool), `engine.py` (parallel run, dedupe, filters),
`reports.py` (console/HTML/JSON/SARIF/Markdown), `ai.py`, `tools.py` (`coach setup`), `cli.py`.
Adding a scanner = one class with `applies()` and `run()`; failures must raise `ScannerError` so they are
reported, never swallowed.
