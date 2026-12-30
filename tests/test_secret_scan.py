"""Tests for the secret scan step of .github/workflows/advisory.yml.

They run the step's script on throwaway git repositories, with the gitleaks
version pinned in the workflow: a new secret is found and redacted, old
commits are not scanned again, both exceptions documented in the README hide
a finding, and nothing else in the repository does. The secret is generated at run time, so this repository never
contains one. The Self-test workflow installs gitleaks; without it on PATH the
tests are skipped.
"""

import json
import os
import random
import shutil
import string
import subprocess
import tempfile
import unittest
from pathlib import Path

from workflow import extract_step

SCRIPT = extract_step("Scan new commits for secrets")


@unittest.skipUnless(shutil.which("gitleaks"), "gitleaks is not installed")
class SecretScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        self.env = {
            **os.environ,
            "GIT_AUTHOR_NAME": "test", "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "test", "GIT_COMMITTER_EMAIL": "test@example.com",
        }
        self.git("init", "-q", "-b", "master")
        self.base = self.commit("README.md", "# test\n")
        # Random letters and digits, so that it looks like a real key to gitleaks. It is
        # test data; CodeQL treats a value named "secret" that is written to a file as a
        # stored secret, so the name avoids that word.
        alphabet = string.ascii_letters + string.digits
        self.random_value = "".join(random.SystemRandom().choices(alphabet, k=32))

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.repo, env=self.env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(self, path, content):
        (self.repo / path).write_text(content)
        self.git("add", path)
        self.git("commit", "-q", "-m", f"Change {path}")
        return self.git("rev-parse", "HEAD")

    def scan(self, before, after, event="push"):
        runner = Path(self.tmp.name) / "runner"
        shutil.rmtree(runner, ignore_errors=True)
        runner.mkdir()
        env = {**self.env, "RUNNER_TEMP": str(runner), "EVENT_NAME": event, "PUSH_BEFORE": before,
               "PUSH_AFTER": after, "PR_BASE": before, "PR_HEAD": after}
        subprocess.run(["bash", "-c", SCRIPT], cwd=self.repo, env=env, check=True, capture_output=True, text=True)
        report = (runner / "advisory" / "gitleaks.json").read_text()
        self.assertNotIn(self.random_value, report)
        return json.loads(report)

    def test_new_secret_is_found_and_redacted(self):
        head = self.commit("settings.py", f'api_key = "{self.random_value}"\n')
        leaks = self.scan(self.base, head)
        self.assertEqual([(leak["File"], leak["StartLine"]) for leak in leaks], [("settings.py", 1)])

    def test_old_commits_are_not_scanned_again(self):
        leaked = self.commit("settings.py", f'api_key = "{self.random_value}"\n')
        head = self.commit("NOTES.md", "nothing secret\n")
        self.assertEqual(self.scan(leaked, head), [])

    def test_first_push_of_a_branch_scans_every_commit(self):
        self.commit("settings.py", f'api_key = "{self.random_value}"\n')
        head = self.commit("NOTES.md", "nothing secret\n")
        self.assertEqual([leak["File"] for leak in self.scan("0" * 40, head)], ["settings.py"])

    def test_without_the_commit_before_the_push_the_last_one_is_scanned(self):
        self.commit("settings.py", f'api_key = "{self.random_value}"\n')
        head = self.commit("NOTES.md", "nothing secret\n")
        self.assertEqual(self.scan("1" * 40, head), [])

    def test_gitleaks_toml_of_the_repository_is_not_read(self):
        self.commit(".gitleaks.toml", "[[rules]]\nid = \"nothing\"\nregex = 'never-matches'\n")
        head = self.commit("settings.py", f'api_key = "{self.random_value}"\n')
        self.assertEqual([leak["File"] for leak in self.scan(self.base, head)], ["settings.py"])

    def test_gitattributes_do_not_hide_a_file(self):
        self.commit(".gitattributes", "*.py -diff\n")
        head = self.commit("settings.py", f'api_key = "{self.random_value}"\n')
        self.assertEqual([leak["File"] for leak in self.scan(self.base, head)], ["settings.py"])

    def test_secret_added_while_resolving_a_conflict_is_found(self):
        self.git("checkout", "-q", "-b", "feature")
        self.commit("settings.py", "debug = True\n")
        self.git("checkout", "-q", "master")
        master = self.commit("settings.py", "debug = False\n")
        self.git("checkout", "-q", "feature")
        subprocess.run(["git", "merge", "-q", "master"], cwd=self.repo, env=self.env, check=False, capture_output=True)
        (self.repo / "settings.py").write_text(f'debug = False\napi_key = "{self.random_value}"\n')
        self.git("commit", "-q", "-am", "Merge master")
        leaks = self.scan(master, self.git("rev-parse", "HEAD"))
        # gitleaks does not strip git's prefix from a file with a conflict; the policy step does.
        self.assertEqual([leak["File"] for leak in leaks], ["b/settings.py"])

    def test_pull_request_is_compared_with_the_base_it_was_merged_with(self):
        # The base in the event is older than the base branch, which the pull request has merged.
        self.git("checkout", "-q", "-b", "feature")
        self.commit("NOTES.md", "nothing secret\n")
        self.git("checkout", "-q", "master")
        self.commit("settings.py", f'api_key = "{self.random_value}"\n')
        self.git("checkout", "-q", "feature")
        self.git("merge", "-q", "--no-edit", "master")
        head = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "--detach", "master")
        self.git("merge", "-q", "--no-ff", "--no-edit", "feature")
        self.assertEqual(self.scan(self.base, head, event="pull_request"), [])

    def test_gitleaksignore_hides_a_finding(self):
        self.commit("settings.py", f'api_key = "{self.random_value}"\n')
        fingerprint = self.scan(self.base, self.git("rev-parse", "HEAD"))[0]["Fingerprint"]
        head = self.commit(".gitleaksignore", fingerprint + "\n")
        self.assertEqual(self.scan(self.base, head), [])

    def test_gitleaks_allow_comment_hides_a_finding(self):
        head = self.commit("settings.py", f'api_key = "{self.random_value}"  # gitleaks:allow\n')
        self.assertEqual(self.scan(self.base, head), [])


if __name__ == "__main__":
    unittest.main()
