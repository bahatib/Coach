"""Builds the Coach 2.0 user guide (Documentation.pdf)."""
import sys
from pathlib import Path

from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib.fonts import addMapping

# Embed real fonts: GitHub's and some mobile PDF viewers don't draw the non-embedded standard fonts
_L = "/usr/share/fonts/truetype/liberation/"
for name, f in [("Sans", "LiberationSans-Regular"), ("Sans-Bold", "LiberationSans-Bold"),
                ("Sans-Italic", "LiberationSans-Italic"), ("Sans-BoldItalic", "LiberationSans-BoldItalic"),
                ("Mono", "LiberationMono-Regular"), ("Mono-Bold", "LiberationMono-Bold")]:
    pdfmetrics.registerFont(TTFont(name, _L + f + ".ttf"))
for fam, n, b, i, bi in [("Sans", "Sans", "Sans-Bold", "Sans-Italic", "Sans-BoldItalic"),
                         ("Mono", "Mono", "Mono-Bold", "Mono", "Mono-Bold")]:
    addMapping(fam, 0, 0, n); addMapping(fam, 1, 0, b); addMapping(fam, 0, 1, i); addMapping(fam, 1, 1, bi)

from reportlab import rl_config  # noqa: E402
rl_config.canvas_basefontname = "Sans"   # before styles/platypus are imported

from PIL import Image as PILImage
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (Image, KeepTogether, PageBreak, Paragraph, Preformatted, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

HERE = Path(__file__).parent
OUT = sys.argv[1]
W, H = A4
M = 18 * mm
CW = W - 2 * M

NAVY = colors.HexColor("#0f172a")
BLUE = colors.HexColor("#2563eb")
INK = colors.HexColor("#111827")
MUTED = colors.HexColor("#6b7280")
LINE = colors.HexColor("#e5e7eb")
SOFT = colors.HexColor("#f3f4f6")

ss = getSampleStyleSheet()
body = ParagraphStyle("body", parent=ss["Normal"], fontName="Sans", fontSize=10, leading=14.5, textColor=INK,
                      spaceAfter=6)
small = ParagraphStyle("small", parent=body, fontSize=8.5, leading=11, textColor=MUTED, alignment=TA_CENTER)
h1 = ParagraphStyle("h1", parent=body, fontName="Sans-Bold", fontSize=17, leading=21, textColor=NAVY,
                    spaceBefore=4, spaceAfter=10)
h2 = ParagraphStyle("h2", parent=body, fontName="Sans-Bold", fontSize=12, leading=16, textColor=BLUE,
                    spaceBefore=10, spaceAfter=5)
bullet = ParagraphStyle("bullet", parent=body, leftIndent=12, bulletIndent=2, spaceAfter=3)
cell = ParagraphStyle("cell", parent=body, fontSize=9, leading=12, spaceAfter=0)
cellb = ParagraphStyle("cellb", parent=cell, fontName="Sans-Bold")
codecell = ParagraphStyle("codecell", parent=cell, fontName="Mono", fontSize=8.5)

story = []
P = lambda t, s=body: story.append(Paragraph(t, s))
B = lambda t: story.append(Paragraph(t, bullet, bulletText="-"))


def code(text):
    pre = Preformatted(text.strip("\n"), ParagraphStyle("code", fontName="Mono", fontSize=8.6, leading=11.5,
                                                        textColor=INK))
    t = Table([[pre]], colWidths=[CW])
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), SOFT), ("BOX", (0, 0), (-1, -1), 0.5, LINE),
                           ("LEFTPADDING", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, -1), 6),
                           ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    story.append(t)
    story.append(Spacer(1, 8))


def table(rows, widths, header=True, code_col=None):
    data = []
    for r, row in enumerate(rows):
        out = []
        for c, v in enumerate(row):
            st = cellb if (header and r == 0) else (codecell if c == code_col and r > 0 else cell)
            out.append(Paragraph(v, st))
        data.append(out)
    t = Table(data, colWidths=[w * CW for w in widths], repeatRows=1 if header else 0)
    style = [("GRID", (0, 0), (-1, -1), 0.5, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
             ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef2ff"))]
    t.setStyle(TableStyle(style))
    story.append(t)
    story.append(Spacer(1, 8))


def image(name, caption, max_h=150 * mm, width=CW):
    p = HERE / name
    if not p.exists():
        return
    w, h = PILImage.open(p).size
    dw = width
    dh = dw * h / w
    if dh > max_h:
        dh = max_h
        dw = dh * w / h
    img = Image(str(p), width=dw, height=dh)
    frame = Table([[img]], colWidths=[dw + 4])
    frame.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.5, LINE), ("LEFTPADDING", (0, 0), (-1, -1), 2),
                               ("RIGHTPADDING", (0, 0), (-1, -1), 2), ("TOPPADDING", (0, 0), (-1, -1), 2),
                               ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
    story.append(KeepTogether([frame, Spacer(1, 3), Paragraph(caption, small), Spacer(1, 10)]))


def image_pair(a, b, max_h):
    cells, caps = [], []
    for name, cap in (a, b):
        w, h = PILImage.open(HERE / name).size
        dh = max_h
        dw = dh * w / h
        cells.append((name, dw, dh))
        caps.append(cap)
    total = sum(c[1] for c in cells) + 10 * mm
    scale = min(1.0, CW / total)
    imgs = [Image(str(HERE / n), width=dw * scale, height=dh * scale) for n, dw, dh in cells]
    t = Table([imgs, [Paragraph(c, small) for c in caps]], colWidths=[c[1] * scale + 5 * mm for c in cells])
    t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                           ("BOX", (0, 0), (0, 0), 0.5, LINE), ("BOX", (1, 0), (1, 0), 0.5, LINE)]))
    story.append(t)
    story.append(Spacer(1, 10))


# ------------------------------------------------------------------ cover (drawn in on_first_page)
story.append(Spacer(1, 120 * mm))
P("A one-command scanner for vulnerable code, leaked secrets, vulnerable dependencies, "
  "infrastructure misconfigurations and code-quality issues, with clear reports and optional AI fix suggestions.",
  ParagraphStyle("lead", parent=body, fontSize=12, leading=17, textColor=INK))
story.append(Spacer(1, 10 * mm))
table([["Version", "2.0.0"], ["Author", "RUKUNDO BAHATI Samuel"],
       ["Source code", "https://github.com/bahatib/Coach"], ["Date", "December 2026"]],
      [0.25, 0.75], header=False)
story.append(PageBreak())

# ------------------------------------------------------------------ 1
P("1. What Coach does", h1)
P("Coach scans a project folder or a Git repository (GitHub, GitLab, Bitbucket, public or private) and runs "
  "well-known open-source security tools on it for you. It merges what they find into one report, removes "
  "duplicates, ranks everything by severity and tells you how to fix it.")
table([["Check", "Tool used", "Covers"],
       ["Vulnerable code (SAST)", "Semgrep, plus Bandit, gosec and Brakeman", "30+ languages: Python, JavaScript/TypeScript, Java, Go, PHP, Ruby, C#, C/C++, Kotlin and more"],
       ["Leaked secrets", "Gitleaks", "API keys, tokens, passwords and private keys in any file (optionally the whole git history)"],
       ["Vulnerable dependencies", "OSV-Scanner (Trivy as fallback)", "npm, pnpm, yarn, pip, Poetry, uv, Go, Cargo, Maven, Gradle, Composer, Bundler, NuGet"],
       ["Infrastructure as code", "Trivy", "Dockerfile, Docker Compose, Kubernetes, Helm, Terraform"],
       ["Code quality", "Ruff, ESLint, cppcheck", "Python, JavaScript/TypeScript (with the project's ESLint config), C/C++"]],
      [0.24, 0.3, 0.46])
P("<b>Coach never reports a silent \"all clear\".</b> If a scanner is missing, crashes or times out, the report "
  "says the scan is <i>incomplete</i> and names the check that did not run. It also warns when dependencies "
  "could not be checked, for example a <font face='Mono'>package.json</font> without a lockfile.")

P("What is new in version 2.0", h2)
for t in ["One shared engine for the command line and the web app, rewritten for reliability, with automated tests.",
          "Modern scanners: Semgrep, Gitleaks, OSV-Scanner and Trivy replace Safety, retire.js, OWASP "
          "Dependency-Check, golint and pylint.",
          "One-command setup: <font face='Mono'>coach setup</font> downloads every scanner (checksums verified). "
          "Also available as a Docker image.",
          "Scan local folders, any branch, and private repositories (access token).",
          "New report formats: SARIF (GitHub code scanning), Markdown and an SBOM, besides HTML and JSON.",
          "CI/CD ready: exit codes, a GitHub Action, baselines and pull-request (changed files only) scans.",
          "Ignore rules, inline suppressions and duplicate merging to keep reports short and useful.",
          "AI fix suggestions through OpenRouter (free models), DeepSeek, OpenAI or any compatible service.",
          "Web app: background scans with live progress, saved history and PDF/HTML/SARIF downloads."]:
    B(t)

# ------------------------------------------------------------------ 2
story.append(PageBreak())
P("2. Installation", h1)
P("Requirements: Python 3.10 or newer and Git. Everything else is installed for you.")
P("Option A - one line (Linux, macOS, WSL)", h2)
P("Installs Coach and all scanners:")
code("curl -fsSL https://raw.githubusercontent.com/bahatib/Coach/main/install.sh | bash")
P("Option B - pipx / uv / pip (any operating system, including Windows)", h2)
code("""pipx install "git+https://github.com/bahatib/Coach.git"
coach setup          # downloads semgrep, gitleaks, osv-scanner, trivy, bandit, ruff""")
P("Option C - Docker (nothing to install on your machine)", h2)
code("""git clone https://github.com/bahatib/Coach.git && cd Coach
docker build -t coach .
# scan the current folder; reports are written to ./coach-reports
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/src" coach""")
P("Check the installation", h2)
P("<font face='Mono'>coach doctor</font> lists every scanner, its version, and how to install anything that is "
  "missing. Scanners are kept in <font face='Mono'>~/.coach</font> and never touch your system Python.")
image("doctor.png", "Figure 1 - coach doctor: all core scanners installed", max_h=70 * mm)
P("Optional tools are used automatically when present: gosec (Go), Brakeman (Rails), ESLint (installed in the "
  "project) and cppcheck (C/C++). <font face='Mono'>coach doctor</font> shows the install command for each.")

# ------------------------------------------------------------------ 3
story.append(PageBreak())
P("3. Usage", h1)
code("""coach                                         # scan the current folder
coach scan path/to/project                    # scan a folder
coach scan https://github.com/owner/repo      # public repository (default branch)
coach scan https://github.com/owner/repo -b develop
coach scan https://github.com/owner/private --token <TOKEN>   # or export GITHUB_TOKEN
coach https://github.com/owner/repo main      # version 1.x syntax still works""")
P("Most useful options", h2)
table([["Option", "What it does"],
       ["-f console,html,json,sarif,md,sbom", "Report formats. Files go to <font face='Mono'>-o DIR</font> (default ~/coach_reports/&lt;repo&gt;-&lt;time&gt;)"],
       ["--fail-on high", "Exit code 1 when anything at or above this severity is found (CI gate). <i>none</i> never fails"],
       ["--min-severity medium", "Hide lower-severity findings"],
       ["--diff origin/main", "Only report issues in files changed since that branch (pull requests)"],
       ["--write-baseline FILE / --baseline FILE", "Accept today's findings; later scans report only new ones"],
       ["--only semgrep,gitleaks / --skip ruff", "Choose scanners. <font face='Mono'>--no-quality</font> runs security checks only"],
       ["--history", "Also search the whole git history for secrets"],
       ["--sbom", "Write a CycloneDX software bill of materials"],
       ["--ai / --no-ai", "Ask for AI fix suggestions / never ask"],
       ["--strict", "Exit code 2 if any scanner is missing or failed"]],
      [0.42, 0.58], code_col=0)
P("Exit codes: <b>0</b> success, <b>1</b> findings at or above <i>--fail-on</i>, <b>2</b> incomplete scan "
  "(with --strict), <b>3</b> error (for example a wrong URL or a repository you cannot access).")

P("4. How it works", h1)
for i, t in enumerate([
        "<b>Target.</b> A folder is scanned in place. A URL is cloned safely into a temporary folder "
        "(only https and ssh links are accepted) and deleted afterwards.",
        "<b>Inventory.</b> Coach lists the files, detects the languages, lockfiles and infrastructure files, and "
        "skips folders such as .git, node_modules, virtual environments and build output.",
        "<b>Scanners.</b> Every scanner that applies runs in parallel with a time limit. Scanners that do not apply "
        "are skipped with a reason (for example \"no Python code\").",
        "<b>Merge.</b> Findings are normalised to five severities (Critical, High, Medium, Low, Info). The same "
        "problem reported by several tools becomes one finding listing all of them.",
        "<b>Filter.</b> Ignore rules, inline comments, the baseline and diff mode are applied.",
        "<b>Report.</b> Coach prints the summary, writes the report files and, if asked, adds AI fix suggestions."], 1):
    story.append(Paragraph(t, bullet, bulletText=f"{i}."))

# ------------------------------------------------------------------ 5
story.append(PageBreak())
P("5. Reading the results", h1)
P("The terminal shows each scanner's result, the findings sorted by severity (with the version to upgrade to "
  "for vulnerable packages) and a summary with the security score out of 100.")
image("scan.png", "Figure 2 - coach scan on a project with JavaScript, Go, Java and PHP code", max_h=165 * mm)
story.append(PageBreak())
P("The HTML report is a single file you can open in any browser or send to someone. It has severity filters, "
  "the offending code line, the explanation, references and the fix.")
image("htmlreport.png", "Figure 3 - HTML report", max_h=150 * mm)
table([["File", "Use it for"],
       ["coach-report.html", "Reading and sharing the full report"],
       ["coach-report.json", "Machine-readable results for scripts and dashboards"],
       ["coach-report.sarif", "GitHub / GitLab code scanning and IDE plugins"],
       ["coach-report.md", "Pasting into a pull request or ticket"],
       ["coach-sbom.cdx.json", "Software bill of materials (with --sbom)"]], [0.35, 0.65], code_col=0)

# ------------------------------------------------------------------ 6
story.append(PageBreak())
P("6. Configuration", h1)
P("<font face='Mono'>coach init</font> creates two files in your project. Settings are applied in this order: "
  "built-in defaults, <font face='Mono'>~/.coach/config.toml</font>, the project's "
  "<font face='Mono'>.coach.toml</font>, COACH_* environment variables, then command-line options.")
code("""# .coach.toml
[scan]
fail_on = "high"                 # critical | high | medium | low | none
min_severity = "low"
formats = ["console", "html", "sarif"]
skip = ["ruff"]
exclude = ["docs/**"]

[ignore]
paths = ["tests/fixtures/**"]
rules = ["bandit:B101", "CVE-2023-12345"]

[ai]
enabled = true                   # always add AI suggestions""")
P("Hiding accepted findings", h2)
B("<b>.coachignore</b> - one folder or file pattern per line, like .gitignore.")
B("<b>Inline</b> - add <font face='Mono'># coach:ignore</font> (or <font face='Mono'>// coach:ignore</font>) "
  "to a line, or <font face='Mono'># coach:ignore-next-line</font> above it.")
B("<b>Baseline</b> - <font face='Mono'>coach scan . --write-baseline .coach-baseline.json</font> once, then "
  "<font face='Mono'>--baseline .coach-baseline.json</font>: only new problems are reported, even if code moves.")
P("Dependencies need lockfiles", h2)
P("Exact versions come from lockfiles (package-lock.json, yarn.lock, pnpm-lock.yaml, poetry.lock, uv.lock, "
  "Gemfile.lock, composer.lock, Cargo.lock, go.mod ...). If a manifest has no lockfile, Coach shows a warning with "
  "the command to create one, for example <font face='Mono'>npm install</font>.")

P("7. AI fix suggestions", h1)
P("Set one key, then run <font face='Mono'>coach scan . --ai</font> (or answer <i>y</i> when asked):")
code("""export OPENROUTER_API_KEY=...    # free models; Coach picks one and falls back automatically
export DEEPSEEK_API_KEY=...      # or
export OPENAI_API_KEY=...        # or any OpenAI-compatible service:
export COACH_AI_API_KEY=... COACH_AI_BASE_URL=https://server/v1 COACH_AI_MODEL=model""")
P("Keys are read only from the environment, never from files in the scanned project. Secrets found in your code "
  "are never sent to the AI. Set <font face='Mono'>send_code = false</font> under [ai] to send no code at all.")

# ------------------------------------------------------------------ 8
story.append(PageBreak())
P("8. Continuous integration (GitHub Actions)", h1)
P("Add this file as <font face='Mono'>.github/workflows/security.yml</font> in any repository:")
code("""name: Security
on: [push, pull_request]
jobs:
  coach:
    runs-on: ubuntu-latest
    permissions: { contents: read, security-events: write }
    steps:
      - uses: actions/checkout@v4
      - uses: bahatib/Coach@main
        with:
          fail-on: high            # break the build on high or critical findings""")
P("On pull requests only new issues in changed files are reported. Results appear under "
  "<b>Security - Code scanning</b>, a summary is added to the job page, and the HTML/JSON reports are attached "
  "as an artifact. Other CI systems can run <font face='Mono'>coach scan . -f sarif --fail-on high</font> "
  "or the Docker image.")

story.append(PageBreak())
P("9. Web app", h1)
P("For people who prefer a browser, the web app scans repositories by URL. It uses the same engine as the "
  "command line. Start it with Docker from the Coach project folder:")
code("""export OPENROUTER_API_KEY=...       # optional: enables "Generate AI Fixes"
docker compose up --build           # open http://localhost:3000""")
image_pair(("webapp.png", "Figure 4 - web app results (OWASP NodeGoat demo)"),
           ("pdfexport.png", "Figure 5 - PDF export"), max_h=120 * mm)
P("Scans run in the background with live progress per scanner and are kept for 7 days. Results can be exported "
  "as PDF, HTML, SARIF or JSON. Only GitHub, GitLab and Bitbucket links are accepted by default, access tokens "
  "are never stored, and the number of scans per user is limited.")

# ------------------------------------------------------------------ 10
story.append(PageBreak())
P("10. Troubleshooting", h1)
table([["Message or problem", "What to do"],
       ["\"X not installed - run: coach setup X\"", "Run the command shown, then <font face='Mono'>coach doctor</font>."],
       ["\"Incomplete scan\"", "A scanner could not run. The Scanners table shows which one and why (missing, failed, timed out)."],
       ["\"... has no lockfile\"", "Run the suggested command (e.g. npm install) in that folder and scan again."],
       ["\"cannot access repository\"", "The repository is private or the URL is wrong. Use --token or set GITHUB_TOKEN."],
       ["semgrep failed to load rules", "Semgrep downloads its rules from semgrep.dev; check your internet connection or proxy."],
       ["Too many low-severity results", "Use --min-severity medium, --no-quality, ignore rules or a baseline."],
       ["\"AI rate limit reached\"", "Free AI models are busy: try again later or use another provider key."]],
      [0.4, 0.6])
P("Coach writes nothing outside its report folder and <font face='Mono'>~/.coach</font>. To remove it: "
  "<font face='Mono'>pipx uninstall coach-scanner</font> and delete <font face='Mono'>~/.coach</font>.")

P("Conclusion", h1)
P("Coach 2.0 turns several industry-standard security tools into one simple command. It covers code, secrets, "
  "dependencies and infrastructure in one report, explains every problem and how to fix it, and fits into daily "
  "development: on a laptop, in a pull request or in the browser. Because it never hides a failed check, a clean "
  "report from Coach can be trusted.")


def first_page(c, d):
    c.saveState()
    c.setFillColor(NAVY)
    c.rect(0, H - 110 * mm, W, 110 * mm, fill=1, stroke=0)
    c.setFillColor(colors.white)
    c.setFont("Sans-Bold", 44)
    c.drawString(M, H - 55 * mm, "COACH")
    c.setFont("Sans", 18)
    c.drawString(M, H - 68 * mm, "Code security & quality scanner")
    c.setFillColor(colors.HexColor("#93c5fd"))
    c.setFont("Sans", 13)
    c.drawString(M, H - 80 * mm, "User guide - version 2.0")
    c.restoreState()


def later_pages(c, d):
    c.saveState()
    c.setStrokeColor(LINE)
    c.line(M, H - 12 * mm, W - M, H - 12 * mm)
    c.setFont("Sans", 8)
    c.setFillColor(MUTED)
    c.drawString(M, H - 10 * mm, "Coach 2.0 - User guide")
    c.drawRightString(W - M, 10 * mm, f"Page {d.page}")
    c.drawString(M, 10 * mm, "github.com/bahatib/Coach")
    c.restoreState()


doc = SimpleDocTemplate(OUT, pagesize=A4, leftMargin=M, rightMargin=M, topMargin=18 * mm, bottomMargin=18 * mm,
                        title="Coach 2.0 - User guide", author="RUKUNDO BAHATI Samuel",
                        subject="Code security and quality scanner")
doc.build(story, onFirstPage=first_page, onLaterPages=later_pages)
print("written", OUT)
