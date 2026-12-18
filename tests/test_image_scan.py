"""Tests of the image scan: the workflow's "Scan images" and "Apply the policy" steps.

Docker, Syft and Grype are stand-ins on PATH, so the tests build and pull nothing. Each commit of
the throwaway repository has a file, images.json, that says what the stand-ins answer in it:

  config   what `docker compose config --format json` prints
  inspect  {image: what `docker image inspect` knows of it}
  matches  {image: the matches that Grype finds in it}
"""

import json
import os
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from workflow import extract_step

SCAN = extract_step("Scan images")
POLICY = extract_step("Apply the policy")
TODAY = datetime.now(timezone.utc).date()
NGINX = "ghcr.io/acme/nginx"
DIGEST = "sha256:" + "ab" * 32

STAND_IN = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
name, args, state = Path(sys.argv[0]).name, sys.argv[1:], Path(os.environ["STAND_IN_STATE"])
with open(state / "calls.txt", "a") as calls:
    calls.write(" ".join([name, *args]) + "\n")
if name == "docker" and args[0] == "compose":
    fixture = json.loads(Path("images.json").read_text())
    if "build" in args:
        # The images that exist from now on are those of this commit.
        (state / "tree").write_text(os.getcwd())
        sys.exit(fixture.get("build_fails", 0))
    if "config" in args:
        # Compose prints absolute build contexts.
        print(json.dumps(fixture["config"]).replace("{root}", os.getcwd()))
    sys.exit(0)
fixture = json.loads(Path((state / "tree").read_text(), "images.json").read_text())
if name == "docker":  # image inspect NAME
    print(json.dumps([fixture.get("inspect", {}).get(args[2], {"RepoTags": [args[2]], "RepoDigests": []})]))
elif name == "syft":  # scan docker:NAME --output syft-json=FILE
    image = args[1].removeprefix("docker:")
    Path(args[3].removeprefix("syft-json=")).write_text(json.dumps(
        {"image": image, "artifacts": [{"name": f"package{n}"} for n in range(3)]}))
elif name == "grype":  # sbom:FILE --output json --file FILE
    image = json.loads(Path(args[0].removeprefix("sbom:")).read_text())["image"]
    Path(args[4]).write_text(json.dumps({"matches": fixture["matches"].get(image, []),
                                         "descriptor": {"db": {"status": {"built": "2026-12-18T00:00:00Z"}}}}))
'''


def match(package, vulnerability, severity="Critical", fixed="9.9", version="1.0", ecosystem="deb/debian"):
    return {"vulnerability": {"id": vulnerability, "severity": severity,
                              "fix": {"state": "fixed" if fixed else "not-fixed", "versions": [fixed] if fixed else []}},
            "relatedVulnerabilities": [],
            "artifact": {"name": package, "version": version, "purl": f"pkg:{ecosystem}/{package}@{version}",
                         "locations": [{"path": "/var/lib/dpkg/status"}]}}


def services(nginx=f"{NGINX}:v1", **others):
    """An app that is built, a worker that runs the same image, backups without a name, and nginx that is pulled."""
    return {"name": "advisory", "services": {
        "app": {"image": "shop/app", "build": {"context": "{root}", "dockerfile": "app/Dockerfile"}},
        "worker": {"image": "shop/app"},
        "backups": {"build": {"context": "{root}/backups"}},
        "nginx": {"image": nginx}} | others}


def git(repo, *args):
    return subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.org", *args], cwd=repo,
                          check=True, capture_output=True, text=True).stdout.strip()


class ImageScanTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        self.repo, self.runner, self.state, bin_ = (self.tmp / name for name in ("repo", "runner", "state", "bin"))
        for folder in (self.repo, self.runner, self.state, bin_):
            folder.mkdir()
        for name in ("docker", "syft", "grype"):
            (bin_ / name).write_text(STAND_IN)
            (bin_ / name).chmod(0o755)
        self.env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "RUNNER_TEMP": str(self.runner),
                    "STAND_IN_STATE": str(self.state), "COMPOSE_FILE_PATH": "docker-compose.yml",
                    "SETUP": "touch .env", "SCANNED": "images"}
        git(self.repo, "init", "-q", "-b", "master")

    def commit(self, message, matches, config=None, inspect=None, vex=None, **more):
        """A commit with the Compose file, the Dockerfiles and what the stand-ins answer in it."""
        for path in ("docker-compose.yml", "app/Dockerfile", "backups/Dockerfile"):
            (self.repo / path).parent.mkdir(exist_ok=True)
            (self.repo / path).write_text(f"# {message}\n")
        fixture = {"config": config or services(), "matches": matches, "inspect": inspect or {}} | more
        (self.repo / "images.json").write_text(json.dumps(fixture))
        if vex is not None:
            (self.repo / ".vex").mkdir(exist_ok=True)
            (self.repo / ".vex" / "images.json").write_text(json.dumps(vex))
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", message)
        return git(self.repo, "rev-parse", "HEAD")

    def check(self, **env):
        """Run both steps: (exit code of the policy, its output, the summary, the output of the scan)."""
        env = self.env | env
        scan = subprocess.run(["bash", "-c", SCAN], cwd=self.repo, env=env, capture_output=True, text=True)
        summary = self.runner / "summary.md"
        summary.unlink(missing_ok=True)
        result = subprocess.run(["bash", "-c", POLICY], cwd=self.repo, capture_output=True, text=True,
                                env=env | {"GITHUB_STEP_SUMMARY": str(summary)})
        self.assertEqual(result.stderr, "")
        return result.returncode, result.stdout, summary.read_text(), scan

    def calls(self):
        return (self.state / "calls.txt").read_text().splitlines()

    def test_every_image_of_the_compose_file_is_scanned(self):
        self.commit("First", {"shop/app": [match("openssl", "CVE-1"), match("zlib", "CVE-2", "Medium")],
                              "advisory-backups": [match("openssl", "CVE-1"), match("perl", "CVE-3", fixed="")],
                              f"{NGINX}:v1": [match("zlib", "CVE-4", "High")]})
        # The setup makes the file that Compose is given, as setup-prod.sh of a template project does.
        code, output, summary, scan = self.check(SETUP="touch .env && ln -sf docker-compose.yml compose.yml",
                                                 COMPOSE_FILE_PATH="compose.yml")
        self.assertEqual(scan.returncode, 0, scan.stdout + scan.stderr)
        self.assertTrue((self.repo / ".env").exists(), "the setup command did not run")
        self.assertEqual([call for call in self.calls() if call.startswith("syft")], [
            f"syft scan docker:advisory-backups --output syft-json={self.runner}/advisory/image-1.sbom.json",
            f"syft scan docker:{NGINX}:v1 --output syft-json={self.runner}/advisory/image-2.sbom.json",
            f"syft scan docker:shop/app --output syft-json={self.runner}/advisory/image-3.sbom.json"])
        self.assertIn("docker compose -f compose.yml build --pull", self.calls())
        self.assertIn("docker compose -f compose.yml pull --ignore-buildable --quiet", self.calls())
        self.assertEqual(list((self.runner / "advisory").glob("*.sbom.json")), [])
        self.assertEqual(code, 1)
        self.assertIn("## Security advisory for images: needs attention", summary)
        self.assertIn("- 2 vulnerabilities in 2 packages", summary)
        self.assertIn("9 packages in `advisory-backups` (built from `backups/Dockerfile`), "
                      f"`{NGINX}:v1`, `shop/app` (built from `app/Dockerfile`).", summary)
        # One row for a package that two images have, with both.
        self.assertIn("| openssl | 1.0 | 1 | 0 | 0 | 9.9 | `advisory-backups`, `shop/app` |", summary)
        self.assertIn(f"| zlib | 1.0 | 0 | 1 | 0 | 9.9 | `{NGINX}:v1` |", summary)
        # What has no fix or a lower severity does not turn the check red, once for both images.
        self.assertIn("Other findings, which do not turn the check red: critical 1, medium 1 (1 with a fix).", summary)
        self.assertNotIn("Secrets", summary)
        # An annotation goes to the file that brings the image in, as the repository has it.
        self.assertIn("::error file=app/Dockerfile,title=openssl 1.0::", output)
        self.assertIn("::error file=backups/Dockerfile,title=openssl 1.0::", output)
        self.assertIn("::error file=docker-compose.yml,title=zlib 1.0::1 vulnerability (1 high). Upgrade to at least"
                      f" 9.9. In {NGINX}%3Av1. See the job summary.".replace("%3A", ":"), output)

    def test_exception_for_one_image_hides_nothing_in_another(self):
        statement = {"vulnerability": {"name": "CVE-1"}, "status": "not_affected",
                     "justification": "vulnerable_code_not_in_execute_path", "impact_statement": "nginx does not call it.",
                     "products": [{"@id": f"pkg:oci/nginx?repository_url={NGINX}",
                                   "subcomponents": [{"@id": "pkg:deb/debian/openssl"}]}],
                     "expires": (TODAY + timedelta(days=30)).isoformat()}
        vex = {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://example.org/vex/images", "author": "Test",
               "timestamp": f"{TODAY.isoformat()}T09:00:00Z", "version": 1, "statements": [statement]}
        found = {"shop/app": [match("openssl", "CVE-1")], f"{NGINX}:v1": [match("openssl", "CVE-1")]}
        inspect = {f"{NGINX}:v1": {"RepoTags": [f"{NGINX}:v1"], "RepoDigests": [f"{NGINX}@{DIGEST}"]},
                   # An image that is built here can carry any name, so the statement does not cover it.
                   "shop/app": {"RepoTags": ["shop/app:latest", f"{NGINX}:v1"], "RepoDigests": [f"{NGINX}@{DIGEST}"]}}
        self.commit("First", found, inspect=inspect, vex=vex)
        code, _, summary, _ = self.check()
        self.assertEqual(code, 1)
        self.assertIn("| openssl | 1.0 | 1 | 0 | 0 | 9.9 | `shop/app` |", summary)
        self.assertIn("Hides 1 vulnerability", summary)

    def pull_request(self, base, head, base_commit=None, **commit):
        base_sha = self.commit("Base", base, **(base_commit or {}))
        git(self.repo, "checkout", "-q", "-b", "feature")
        head_sha = self.commit("Head", head, **commit)
        git(self.repo, "checkout", "-q", "--detach", "master")
        git(self.repo, "merge", "-q", "--no-ff", "--no-edit", "feature")
        return self.check(EVENT_NAME="pull_request", PR_BASE=base_sha, PR_HEAD=head_sha)

    def test_pull_request_is_red_for_what_it_adds_to_an_image(self):
        code, output, summary, scan = self.pull_request(
            {"shop/app": [match("openssl", "CVE-1")]},
            {"shop/app": [match("openssl", "CVE-1"), match("curl", "CVE-5")],
             # Another image gets what the app already has: that is new there.
             "advisory-backups": [match("openssl", "CVE-1")]})
        self.assertEqual(scan.returncode, 0, scan.stdout + scan.stderr)
        self.assertNotIn("::warning", scan.stdout)
        self.assertEqual(code, 1)
        added, existing = summary.split("#### Already on the base branch")
        self.assertIn("- 2 vulnerabilities in 2 packages added by this pull request", added)
        self.assertIn("| curl | 1.0 | 1 | 0 | 0 | 9.9 | `shop/app` |", added)
        self.assertIn("| openssl | 1.0 | 1 | 0 | 0 | 9.9 | `advisory-backups` |", added)
        self.assertIn("| openssl | 1.0 | 1 | 0 | 0 | 9.9 | `shop/app` |", existing)
        self.assertIn("::warning file=app/Dockerfile,title=openssl 1.0::", output)
        # Both commits are built, the base after the head.
        builds = [index for index, call in enumerate(self.calls()) if " build " in call]
        self.assertEqual(len(builds), 2)

    def test_bumping_an_image_does_not_add_what_its_old_version_had(self):
        code, _, summary, _ = self.pull_request(
            {f"{NGINX}:v1": [match("zlib", "CVE-4", version="1.0")]},
            {f"{NGINX}:v2": [match("zlib", "CVE-4", version="1.1")]}, config=services(nginx=f"{NGINX}:v2"))
        self.assertEqual(code, 0)
        self.assertIn("## Security advisory for images: nothing new to fix", summary)
        self.assertIn(f"`{NGINX}:v2`", summary)

    def test_base_that_cannot_be_built_makes_every_vulnerability_count(self):
        found = {"shop/app": [match("openssl", "CVE-1")]}
        code, _, summary, scan = self.pull_request(found, found, base_commit={"build_fails": 1})
        self.assertIn("::warning title=Base commit not scanned::", scan.stdout)
        self.assertEqual(code, 1)
        self.assertIn("The base commit could not be scanned, so every vulnerability counts.", summary)
        self.assertNotIn("added by this pull request", summary)

    def test_scan_that_did_not_finish_is_red(self):
        self.commit("First", {}, build_fails=1)
        code, _, summary, scan = self.check()
        self.assertNotEqual(scan.returncode, 0)
        self.assertEqual(code, 1)
        self.assertIn("- the image scan did not finish; see the log", summary)

    def test_pull_request_target_is_refused(self):
        self.commit("First", {})
        _, _, _, scan = self.check(EVENT_NAME="pull_request_target")
        self.assertEqual(scan.returncode, 1)
        self.assertIn("pull_request_target checks out the base branch", scan.stdout)


if __name__ == "__main__":
    unittest.main()
