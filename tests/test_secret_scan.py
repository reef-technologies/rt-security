"""Tests for the secret scan step of .github/workflows/advisory.yml.

They run the step's script on throwaway git repositories, with the gitleaks
version pinned in the workflow: a new secret is found and redacted, old
commits are not scanned again, and both exceptions documented in the README
hide a finding. The secret is generated at run time, so this repository never
contains one. The Self-test workflow installs gitleaks; without it on PATH the
tests are skipped.
"""

import json
import os
import secrets
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "advisory.yml"
STEP = "Scan new commits for secrets"


def extract_step(name):
    lines = WORKFLOW.read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == f"- name: {name}")
    run = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |")
    indent, body = None, []
    for line in lines[run + 1:]:
        if line.strip():
            current = len(line) - len(line.lstrip())
            indent = current if indent is None else indent
            if current < indent:
                break
        body.append(line[indent:] if line.strip() else "")
    return "\n".join(body).rstrip() + "\n"


SCRIPT = extract_step(STEP)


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
        # Random, with letters and digits, so that it looks like a real key to gitleaks.
        self.secret = secrets.token_urlsafe(24) + "7Qz"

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

    def scan(self, before, after):
        runner = Path(self.tmp.name) / "runner"
        shutil.rmtree(runner, ignore_errors=True)
        runner.mkdir()
        env = {**self.env, "RUNNER_TEMP": str(runner), "EVENT_NAME": "push",
               "PUSH_BEFORE": before, "PUSH_AFTER": after}
        subprocess.run(["bash", "-c", SCRIPT], cwd=self.repo, env=env, check=True, capture_output=True, text=True)
        report = (runner / "advisory" / "gitleaks.json").read_text()
        self.assertNotIn(self.secret, report)
        return json.loads(report)

    def test_new_secret_is_found_and_redacted(self):
        head = self.commit("settings.py", f'api_key = "{self.secret}"\n')
        leaks = self.scan(self.base, head)
        self.assertEqual([(leak["File"], leak["StartLine"]) for leak in leaks], [("settings.py", 1)])

    def test_old_commits_are_not_scanned_again(self):
        leaked = self.commit("settings.py", f'api_key = "{self.secret}"\n')
        head = self.commit("NOTES.md", "nothing secret\n")
        self.assertEqual(self.scan(leaked, head), [])

    def test_gitleaksignore_hides_a_finding(self):
        self.commit("settings.py", f'api_key = "{self.secret}"\n')
        fingerprint = self.scan(self.base, self.git("rev-parse", "HEAD"))[0]["Fingerprint"]
        head = self.commit(".gitleaksignore", fingerprint + "\n")
        self.assertEqual(self.scan(self.base, head), [])

    def test_gitleaks_allow_comment_hides_a_finding(self):
        head = self.commit("settings.py", f'api_key = "{self.secret}"  # gitleaks:allow\n')
        self.assertEqual(self.scan(self.base, head), [])


if __name__ == "__main__":
    unittest.main()
