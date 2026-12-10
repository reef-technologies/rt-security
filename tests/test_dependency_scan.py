"""End-to-end tests of the dependency scan and of exceptions.

They run the workflow's "Scan dependencies" and "Apply the policy" steps on a
throwaway repository whose requirements.txt pins PyYAML 5.3. That version has
two critical vulnerabilities with a fix: CVE-2020-1747 (GHSA-6757-jp84-gxfx)
and CVE-2020-14343 (GHSA-8q59-q68h-6hv4). The repository also has a
.grype.yaml that would ignore PyYAML, to show that the scan does not read it.

Syft and Grype must be on PATH, at the versions pinned in the workflow;
without them the tests are skipped. The Self-test workflow installs both.
Grype downloads its database unless GRYPE_DB_CACHE_DIR points at one.
"""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from workflow import extract_step

SCAN = extract_step("Scan dependencies")
POLICY = extract_step("Apply the policy")
TODAY = datetime.now(timezone.utc).date()
PYYAML = "pkg:pypi/pyyaml@5.3"


def day(offset):
    return (TODAY + timedelta(days=offset)).isoformat()


def document(*statements):
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.org/vex/pyyaml",
        "author": "Test",
        "timestamp": f"{day(0)}T09:00:00Z",
        "version": 1,
        "statements": list(statements),
    }


ACCEPTED_RISK = {
    "vulnerability": {"name": "CVE-2020-1747"},
    "products": [{"@id": PYYAML}],
    "status": "affected",
    "action_statement": "Only trusted configuration is loaded; upgrade with the next release.",
    "expires": day(30),
}
NOT_AFFECTED = {
    "vulnerability": {"name": "GHSA-8q59-q68h-6hv4"},
    "products": [{"@id": "pkg:pypi/PyYAML"}],
    "status": "not_affected",
    "justification": "vulnerable_code_not_in_execute_path",
    "impact_statement": "The code calls yaml.safe_load only.",
    "expires": day(30),
}


@unittest.skipUnless(shutil.which("syft") and shutil.which("grype"), "Syft and Grype are not installed")
class DependencyScanTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.repo, cls.runner = base / "repo", base / "runner"
        cls.repo.mkdir()
        cls.runner.mkdir()
        (cls.repo / "requirements.txt").write_text("pyyaml==5.3\n")
        (cls.repo / ".grype.yaml").write_text("ignore:\n  - package:\n      name: pyyaml\n")
        cls.env = {**os.environ, "RUNNER_TEMP": str(cls.runner),
                   "SYFT_CHECK_FOR_APP_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false"}
        cls.env.setdefault("GRYPE_DB_CACHE_DIR", str(cls.runner / "grype-db"))
        scan = subprocess.run(["bash", "-c", SCAN], cwd=cls.repo, env=cls.env, capture_output=True, text=True)
        if scan.returncode:
            cls.tmp.cleanup()
            raise AssertionError(f"the scan step failed:\n{scan.stdout}\n{scan.stderr}")
        cls.out = cls.runner / "advisory"
        cls.grype = json.loads((cls.out / "grype.json").read_text())
        # The secret scan is tested elsewhere; give the policy an empty result.
        (cls.out / "gitleaks.json").write_text("[]")
        (cls.out / "gitleaks-scope.txt").write_text("the last commit, 0123456789ab")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def policy(self, *statements):
        vex = self.repo / ".vex"
        shutil.rmtree(vex, ignore_errors=True)
        if statements:
            vex.mkdir()
            (vex / "pyyaml.json").write_text(json.dumps(document(*statements), indent=2))
        summary = self.runner / "summary.md"
        summary.unlink(missing_ok=True)
        result = subprocess.run(["bash", "-c", POLICY], cwd=self.repo, capture_output=True, text=True,
                                env={**self.env, "GITHUB_STEP_SUMMARY": str(summary)})
        self.assertEqual(result.stderr, "")
        return result.returncode, result.stdout, summary.read_text()

    def test_grype_does_not_read_the_repositorys_grype_yaml(self):
        names = {match["artifact"]["name"].lower() for match in self.grype["matches"]}
        self.assertIn("pyyaml", names)
        self.assertEqual(self.grype.get("ignoredMatches") or [], [])

    def test_pyyaml_turns_the_check_red(self):
        code, stdout, summary = self.policy()
        self.assertEqual(code, 1)
        self.assertIn("| pyyaml | 5.3 | 2 | 0 | 0 | 5.4 | `requirements.txt` |", summary)
        self.assertIn("`pkg:pypi/pyyaml@5.3`", summary)
        self.assertIn("This check does not read `.grype.yaml`.", summary)
        self.assertIn("::error file=requirements.txt,title=pyyaml 5.3::", stdout)

    def test_exceptions_hide_both_vulnerabilities(self):
        code, stdout, summary = self.policy(ACCEPTED_RISK, NOT_AFFECTED)
        self.assertEqual(code, 0, summary)
        self.assertIn("## Security advisory: nothing to fix", summary)
        self.assertIn("Exceptions in `.vex/` hide 2 vulnerabilities.", summary)
        self.assertEqual(summary.count("| Hides 1 vulnerability | `.vex/pyyaml.json` |"), 2)
        self.assertNotIn("::error", stdout)

    def test_expired_exception_brings_the_vulnerability_back(self):
        expired = {**ACCEPTED_RISK, "timestamp": f"{day(-40)}T09:00:00Z", "expires": day(-1)}
        code, stdout, summary = self.policy(expired, NOT_AFFECTED)
        self.assertEqual(code, 1)
        self.assertIn("- 1 vulnerability in 1 dependency", summary)
        self.assertIn(f"Not applied: expired on {day(-1)}", summary)
        self.assertIn("::warning file=.vex/pyyaml.json,title=Exception not applied::CVE-2020-1747: expired on", stdout)


if __name__ == "__main__":
    unittest.main()
