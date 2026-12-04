"""All scanners Coach knows about, in display order."""

from .base import Context, Scanner, ScannerError, dependency_coverage_notes, path_matches  # noqa: F401
from .sast import Bandit, Brakeman, Cppcheck, Eslint, Gosec, Ruff, Semgrep
from .supply import Gitleaks, OsvScanner, TrivyDeps, TrivyIac, trivy_sbom  # noqa: F401


def all_scanners():
    return [Semgrep(), Bandit(), Gosec(), Brakeman(), Gitleaks(), OsvScanner(), TrivyDeps(), TrivyIac(),
            Ruff(), Eslint(), Cppcheck()]


SCANNER_NAMES = [s.name for s in all_scanners()]
