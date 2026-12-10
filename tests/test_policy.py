"""Tests for the policy step of .github/workflows/advisory.yml.

The policy is embedded in the workflow so that the workflow is self-contained.
These tests extract it and run it on synthetic scan results.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "advisory.yml"
MARKER = "POLICY"
SBOM = {"artifacts": [{"name": "example", "version": "1.0.0", "locations": [{"path": "/uv.lock"}]}]}
# Low-entropy placeholder, so that gitleaks does not flag this file itself.
SECRET = "zzzzzzzzzzzzzzzz"


def extract_policy():
    lines = WORKFLOW.read_text().splitlines()
    for index, line in enumerate(lines):
        if line.rstrip().endswith(f"<<'{MARKER}'"):
            indent = len(line) - len(line.lstrip())
            body = []
            for inner in lines[index + 1:]:
                if inner.strip() == MARKER:
                    return "\n".join(body) + "\n"
                body.append(inner[indent:])
    raise AssertionError(f"no <<'{MARKER}' heredoc in {WORKFLOW}")


POLICY = extract_policy()


def match(vuln_id="GHSA-aaaa-bbbb-cccc", cve="CVE-2026-0001", severity="High", fix_state="fixed",
          versions=("2.0.0",), kev=False, related_kev=False, name="example", version="1.0.0", path="/uv.lock"):
    vulnerability = {
        "id": vuln_id,
        "severity": severity,
        "dataSource": f"https://example.org/{vuln_id}",
        "fix": {"state": fix_state, "versions": list(versions)},
    }
    if kev:
        vulnerability["knownExploited"] = [{"cve": cve}]
    related = {"id": cve}
    if related_kev:
        related["knownExploited"] = [{"cve": cve}]
    return {
        "vulnerability": vulnerability,
        "relatedVulnerabilities": [related],
        "artifact": {"name": name, "version": version, "locations": [{"path": path}]},
    }


def leak(rule="generic-api-key", path="config.py", line=3):
    return {
        "RuleID": rule,
        "File": path,
        "StartLine": line,
        "Commit": "0123456789abcdef0123456789abcdef01234567",
        "Secret": SECRET,
        "Match": f"token = {SECRET}",
        "Fingerprint": f"0123456789abcdef0123456789abcdef01234567:{path}:{rule}:{line}",
    }


class PolicyTest(unittest.TestCase):
    def run_policy(self, grype=None, sbom=SBOM, leaks=()):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "advisory"
            out.mkdir()
            for name, data in (("sbom.json", sbom), ("grype.json", grype), ("gitleaks.json", leaks)):
                if data is not None:
                    (out / name).write_text(json.dumps(list(data) if name == "gitleaks.json" else data))
            (out / "gitleaks-scope.txt").write_text("commits aaaaaaaaaaaa..bbbbbbbbbbbb")
            summary = Path(tmp) / "summary.md"
            result = subprocess.run(
                [sys.executable, "-", str(out)],
                input=POLICY,
                text=True,
                capture_output=True,
                env={**os.environ, "GITHUB_STEP_SUMMARY": str(summary)},
                check=False,
            )
            self.assertEqual(result.stderr, "")
            return result.returncode, result.stdout, summary.read_text() if summary.exists() else ""

    def test_nothing_to_fix(self):
        grype = {"matches": [
            match(severity="Medium"),
            match(vuln_id="GHSA-2", cve="CVE-2026-0002", severity="High", fix_state="not-fixed", versions=()),
        ]}
        code, stdout, summary = self.run_policy(grype)
        self.assertEqual(code, 0)
        self.assertIn("nothing to fix", summary)
        self.assertIn("1 package from `uv.lock`", summary)
        self.assertIn("high 1, medium 1 (1 with a fix)", summary)
        self.assertIn("No secrets found in commits aaaaaaaaaaaa..bbbbbbbbbbbb.", summary)
        self.assertNotIn("::error", stdout)

    def test_fixable_high_turns_red(self):
        code, stdout, summary = self.run_policy({"matches": [match()]})
        self.assertEqual(code, 1)
        self.assertIn("- 1 vulnerability in 1 dependency", summary)
        self.assertIn("| [GHSA-aaaa-bbbb-cccc](https://example.org/GHSA-aaaa-bbbb-cccc) (CVE-2026-0001) | High | no | 2.0.0 |",
                      summary)
        self.assertIn("::error file=uv.lock,title=example 1.0.0::1 vulnerability (1 high). See the job summary.", stdout)

    def test_known_exploited_without_fix_turns_red(self):
        grype = {"matches": [match(severity="Medium", fix_state="not-fixed", versions=(), related_kev=True)]}
        code, stdout, summary = self.run_policy(grype)
        self.assertEqual(code, 1)
        self.assertIn("| Medium | yes | no fix yet |", summary)
        self.assertIn("1 vulnerability (1 medium), 1 known exploited.", stdout)

    def test_same_cve_from_two_sources_is_one_finding(self):
        grype = {"matches": [
            match(vuln_id="GHSA-aaaa-bbbb-cccc", severity="High", versions=("4.2.17",)),
            match(vuln_id="CVE-2026-0001", severity="Critical", versions=("5.0.10", "4.2.17")),
        ]}
        code, _, summary = self.run_policy(grype)
        self.assertEqual(code, 1)
        self.assertIn("- 1 vulnerability in 1 dependency", summary)
        self.assertIn("(CVE-2026-0001) | Critical | no | 4.2.17, 5.0.10 |", summary)

    def test_known_exploited_comes_first(self):
        grype = {"matches": [
            match(name="alpha", vuln_id="GHSA-critical", cve="CVE-2026-0001", severity="Critical"),
            match(name="zeta", vuln_id="GHSA-kev", cve="CVE-2026-0002", severity="Low", kev=True),
            match(name="zeta", vuln_id="GHSA-high", cve="CVE-2026-0003", severity="High"),
        ]}
        _, _, summary = self.run_policy(grype)
        self.assertLess(summary.index("GHSA-kev"), summary.index("GHSA-high"))
        self.assertLess(summary.index("GHSA-high"), summary.index("GHSA-critical"))

    def test_one_annotation_per_dependency_and_file(self):
        grype = {"matches": [
            match(vuln_id="GHSA-1", cve="CVE-2026-0001", severity="Critical"),
            match(vuln_id="GHSA-2", cve="CVE-2026-0002"),
            match(vuln_id="GHSA-3", cve="CVE-2026-0003"),
            match(vuln_id="GHSA-3", cve="CVE-2026-0003", path="/backend/requirements.txt"),
        ]}
        code, stdout, summary = self.run_policy(grype)
        self.assertEqual(code, 1)
        self.assertIn("- 3 vulnerabilities in 1 dependency", summary)
        self.assertIn("`backend/requirements.txt`, `uv.lock`", summary)
        self.assertEqual(stdout.count("::error"), 2)
        self.assertIn("title=example 1.0.0::3 vulnerabilities (1 critical, 2 high).", stdout)

    def test_secret_turns_red_without_printing_it(self):
        code, stdout, summary = self.run_policy({"matches": []}, leaks=[leak()])
        self.assertEqual(code, 1)
        self.assertIn("1 possible secret in new commits", summary)
        self.assertIn(":config.py:generic-api-key:3", summary)
        self.assertIn("::error file=config.py,line=3,title=Possible secret (generic-api-key)::", stdout)
        self.assertNotIn(SECRET, stdout + summary)

    def test_missing_results_turn_red(self):
        code, _, summary = self.run_policy(grype=None, sbom=None, leaks=None)
        self.assertEqual(code, 1)
        self.assertIn("the dependency scan did not finish", summary)
        self.assertIn("the secret scan did not finish", summary)

    def test_ignored_matches_are_reported(self):
        code, _, summary = self.run_policy({"matches": [], "ignoredMatches": [match()]})
        self.assertEqual(code, 0)
        self.assertIn("1 match was ignored by the Grype configuration.", summary)

    def test_empty_repository(self):
        code, _, summary = self.run_policy({"matches": []}, sbom={"artifacts": []})
        self.assertEqual(code, 0)
        self.assertIn("No lockfile or dependency manifest was found.", summary)


if __name__ == "__main__":
    unittest.main()
