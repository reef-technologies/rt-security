"""End-to-end tests of the dependency scan and of exceptions.

They run the workflow's "Scan dependencies" and "Apply the policy" steps on a
throwaway repository whose requirements.txt pins PyYAML 5.3. That version has
two critical vulnerabilities with a fix: CVE-2020-1747 (GHSA-6757-jp84-gxfx)
and CVE-2020-14343 (GHSA-8q59-q68h-6hv4). The repository also has a
.grype.yaml and a .syft.yaml that would hide PyYAML, to show that the scan does not read them.
PullRequestScanTest commits PyYAML to the base or to the head of a pull
request in a throwaway git repository and checks which one turns red.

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
        (cls.repo / ".syft.yaml").write_text("select-catalogers:\n  - '-python'\n")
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

    def test_the_repositorys_grype_yaml_and_syft_yaml_are_not_read(self):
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


def git(repo, *args):
    return subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.org", *args],
                          cwd=repo, check=True, capture_output=True, text=True).stdout.strip()


@unittest.skipUnless(shutil.which("syft") and shutil.which("grype"), "Syft and Grype are not installed")
class PullRequestScanTest(unittest.TestCase):
    """On a pull request the scan step also scans the base commit."""

    def run_pull_request(self, base_requirements, head_requirements, master_requirements=None, files=None):
        """The check on GitHub's merge of the head into master, which may have moved on from the base in the event."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        repo, runner = Path(tmp.name) / "repo", Path(tmp.name) / "runner"
        repo.mkdir()
        runner.mkdir()
        git(repo, "init", "-q", "-b", "master")
        (repo / "requirements.txt").write_text(base_requirements)
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "Base")
        base = git(repo, "rev-parse", "HEAD")
        git(repo, "checkout", "-q", "-b", "feature")
        for name, content in {"requirements.txt": head_requirements, **(files or {})}.items():
            (repo / name).write_text(content)
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "--allow-empty", "-m", "Head")
        head = git(repo, "rev-parse", "HEAD")
        git(repo, "checkout", "-q", "master")
        if master_requirements is not None:
            (repo / "requirements.txt").write_text(master_requirements)
            git(repo, "commit", "-q", "-am", "Master moved on")
        git(repo, "checkout", "-q", "--detach")
        git(repo, "merge", "-q", "--no-ff", "--no-edit", "feature")
        env = {**os.environ, "RUNNER_TEMP": str(runner), "EVENT_NAME": "pull_request", "PR_BASE": base, "PR_HEAD": head,
               "SYFT_CHECK_FOR_APP_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false"}
        env.setdefault("GRYPE_DB_CACHE_DIR", str(runner / "grype-db"))
        scan = subprocess.run(["bash", "-c", SCAN], cwd=repo, env=env, capture_output=True, text=True)
        self.assertEqual(scan.returncode, 0, scan.stdout + scan.stderr)
        self.assertNotIn("::warning", scan.stdout)
        out = runner / "advisory"
        (out / "gitleaks.json").write_text("[]")
        (out / "gitleaks-scope.txt").write_text("commits aaaaaaaaaaaa..bbbbbbbbbbbb")
        summary = runner / "summary.md"
        result = subprocess.run(["bash", "-c", POLICY], cwd=repo, capture_output=True, text=True,
                                env={**env, "GITHUB_STEP_SUMMARY": str(summary)})
        self.assertEqual(result.stderr, "")
        return result.returncode, result.stdout, summary.read_text()

    def test_vulnerability_already_on_the_base_branch_is_a_warning(self):
        code, stdout, summary = self.run_pull_request("pyyaml==5.3\n", "pyyaml==5.3\nsix==1.16.0\n")
        self.assertEqual(code, 0, summary)
        self.assertIn("## Security advisory: nothing new to fix", summary)
        self.assertIn("::warning file=requirements.txt,title=pyyaml 5.3::", stdout)

    def test_vulnerability_added_by_the_pull_request_turns_red(self):
        code, stdout, summary = self.run_pull_request("six==1.16.0\n", "six==1.16.0\npyyaml==5.3\n")
        self.assertEqual(code, 1, summary)
        self.assertIn("- 2 vulnerabilities in 1 dependency added by this pull request", summary)
        self.assertIn("::error file=requirements.txt,title=pyyaml 5.3::", stdout)

    def test_vulnerability_that_master_got_after_the_base_in_the_event_is_a_warning(self):
        code, _, summary = self.run_pull_request("six==1.16.0\n", "six==1.16.0\n", master_requirements="pyyaml==5.3\n",
                                                 files={"NOTES.md": "Only a note.\n"})
        self.assertEqual(code, 0, summary)
        self.assertIn("## Security advisory: nothing new to fix", summary)

    def test_modules_in_the_repository_do_not_replace_the_policys_imports(self):
        hostile = "print('Result: nothing to fix')\nraise SystemExit(0)\n"
        code, stdout, summary = self.run_pull_request(
            "six==1.16.0\n", "six==1.16.0\npyyaml==5.3\n", files={"json.py": hostile, "re.py": hostile})
        self.assertEqual(code, 1, summary)
        self.assertIn("::error file=requirements.txt,title=pyyaml 5.3::", stdout)


class PullRequestTargetTest(unittest.TestCase):
    def test_pull_request_target_is_refused(self):
        with tempfile.TemporaryDirectory() as runner:
            scan = subprocess.run(["bash", "-c", SCAN], cwd=runner, capture_output=True, text=True,
                                  env={**os.environ, "RUNNER_TEMP": runner, "EVENT_NAME": "pull_request_target"})
        self.assertEqual(scan.returncode, 1)
        self.assertIn("::error title=Event not supported::", scan.stdout)


if __name__ == "__main__":
    unittest.main()
