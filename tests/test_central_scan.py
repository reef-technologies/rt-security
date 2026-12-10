"""Tests for scan/central_scan.py.

They build collector archives for one host, run the central scan with stand-ins
for Grype and Syft, and read what it writes. The stand-ins take their matches
from the SBOMs themselves: an SBOM here carries a "fake_matches" list, and the
fake Grype returns the matches whose package is still in the SBOM. The
repository is a git repository with two commits: the one the host runs and a
newer one on the default branch.
"""

import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCAN = Path(__file__).resolve().parent.parent / "scan" / "central_scan.py"
NOW = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)
RUNNING, NEWEST = "6.8.0-60-generic", "6.8.0-155-generic"
APP_IMAGE, NEW_APP_IMAGE, DB_IMAGE = "sha256:" + "a" * 64, "sha256:" + "b" * 64, "sha256:" + "c" * 64
NOT_FIXED = "not fixed on the default branch"
FIXED_NOT_DEPLOYED = "fixed on the default branch, not deployed"
FROM_IMAGE = "base image or build: rebuild with --pull"
FAKE_GRYPE = """import json, sys
sbom = json.load(sys.stdin)
names = {a["name"] for a in sbom.get("artifacts", [])}
print(json.dumps({"matches": [m for m in sbom.get("fake_matches", []) if m["artifact"]["name"] in names]}))
"""
FAKE_SYFT = """import sys
from pathlib import Path
target = next(a[4:] for a in sys.argv[1:] if a.startswith("dir:"))
sys.stdout.write((Path(target) / "fake-sbom.json").read_text())
"""
ASSETS = {
    "plan_owner": "carol",
    "hosts": {"demo": {"owner": "alice", "compose_projects": {"app": "acme/app"}}},
    "repositories": {"acme/app": {"owner": "bob"}},
}


def match(name, version, vuln, severity="High", fixed_in=(), kev=False, purl=None, cve=None):
    vulnerability = {"id": vuln, "severity": severity, "dataSource": f"https://example.org/{vuln}",
                     "fix": {"state": "fixed" if fixed_in else "not-fixed", "versions": list(fixed_in)}}
    if kev:
        vulnerability["knownExploited"] = [{"cve": cve or vuln}]
    return {"vulnerability": vulnerability, "relatedVulnerabilities": [{"id": cve}] if cve else [],
            "artifact": {"name": name, "version": version, "purl": purl or f"pkg:pypi/{name}@{version}",
                         "locations": [{"path": f"/usr/lib/{name}"}]}}


def sbom(*matches, extra=()):
    """An SBOM with the packages of the matches and the extra (name, version, purl) packages."""
    packages = {(m["artifact"]["name"], m["artifact"]["version"], m["artifact"]["purl"]) for m in matches}
    return {"artifacts": [{"id": f"id-{name}-{version}", "name": name, "version": version, "purl": purl}
                          for name, version, purl in sorted(packages | set(extra))],
            "artifactRelationships": [], "fake_matches": list(matches)}


def deb(name, version, source="linux"):
    return f"pkg:deb/ubuntu/{name}@{version}?arch=amd64&distro=ubuntu-24.04&upstream={source}"


def kernel_match(name, version, vuln, severity, fixed_in=(), kev=False, source="linux"):
    return match(name, version, vuln, severity, fixed_in, kev=kev, purl=deb(name, version, source))


HOST_SBOM = sbom(
    kernel_match(f"linux-modules-{RUNNING}", "6.8.0-60.63", "CVE-2026-1000", "High", ("6.8.0-61.64",), kev=True),
    kernel_match(f"linux-modules-{RUNNING}", "6.8.0-60.63", "CVE-2026-1001", "Critical", ("6.8.0-61.64",)),
    kernel_match(f"linux-modules-{NEWEST}", "6.8.0-155.155", "CVE-2026-1002", "Medium"),
    kernel_match("linux-tools-common", "6.8.0-155.155", "CVE-2026-1003", "Critical", ("6.8.0-156.156",)),
    kernel_match("linux-firmware", "20240318", "CVE-2026-1004", "High", ("20240318.1",), source="linux-firmware"),
)
DJANGO = match("django", "5.2", "GHSA-dj01", "High", ("5.2.20",), cve="CVE-2026-2001")
PILLOW_FIXED_IN_11_3 = match("pillow", "11.2.1", "GHSA-pi01", "Critical", ("11.3.0",), cve="CVE-2026-2002")
PILLOW_FIXED_IN_13 = match("pillow", "11.2.1", "GHSA-pi02", "High", ("13.0.0",), cve="CVE-2026-2003")
PILLOW_11_3 = match("pillow", "11.3.0", "GHSA-pi02", "High", ("13.0.0",), cve="CVE-2026-2003")
STARLETTE = match("starlette", "0.37.2", "GHSA-86qp-5c8j-p5mr", "High", ("1.0.1",), kev=True, cve="CVE-2026-48710")
# A copy that the base image's setuptools vendors: no lockfile has it.
VENDORED = match("jaraco-context", "5.3.0", "GHSA-ja01", "High", ("6.1.0",), cve="CVE-2026-2005")
LIBC = match("libc6", "2.36-9", "CVE-2026-2004", "High", ("2.36-10",), purl=deb("libc6", "2.36-9", "glibc"))
DJANGO_5_2_20 = ("django", "5.2.20", "pkg:pypi/django@5.2.20")

# The lockfiles of the commit the host runs, and of the default branch, which upgraded django and pillow.
DEPLOYED_SBOM = sbom(DJANGO, PILLOW_FIXED_IN_11_3, PILLOW_FIXED_IN_13, STARLETTE)
HEAD_SBOM = sbom(PILLOW_11_3, STARLETTE, extra=[DJANGO_5_2_20])
APP_SBOM = sbom(DJANGO, PILLOW_FIXED_IN_11_3, PILLOW_FIXED_IN_13, STARLETTE, VENDORED, LIBC)
NEW_APP_SBOM = sbom(PILLOW_11_3, STARLETTE, VENDORED, LIBC, extra=[DJANGO_5_2_20])
DB_SBOM = sbom(match("libpq5", "16.1", "CVE-2026-3001", "Critical", ("16.2",), purl=deb("libpq5", "16.1", "postgresql")))
STARLETTE_VEX = {
    "@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://example.org/vex", "author": "Test",
    "timestamp": "2026-12-10T09:00:00Z", "version": 1,
    "statements": [{"vulnerability": {"name": "GHSA-86qp-5c8j-p5mr"}, "products": [{"@id": "pkg:pypi/starlette@0.37.2"}],
                    "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
                    "impact_statement": "No Starlette app runs.", "expires": "2027-03-10"}],
}


def git(checkout, *args):
    command = ["git", "-C", str(checkout), "-c", "user.name=Test", "-c", "user.email=test@example.org",
               "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


def container(name, image, service):
    return {"name": f"/{name}", "image_id": image, "image_ref": name,
            "labels": {"com.docker.compose.project": "app", "com.docker.compose.service": service}}


def record(collected, app_image, app_sbom, revision, with_db_sbom=True):
    files = {
        "facts.txt": f"host_id=demo\ncollected_at={collected:%Y-%m-%dT%H:%M:%SZ}\nkernel_running={RUNNING}\n"
                     "reboot_required=yes\n",
        "os-release": 'PRETTY_NAME="Ubuntu 24.04.2 LTS"\n',
        "kernel-packages.txt": f"rc  linux-image-6.8.0-59-generic 6.8.0-59.61\nii  linux-image-{NEWEST} 6.8.0-155.155\n",
        "apt-upgradable.txt": "Listing...\n"
                              "libssl3t64/noble-security 3.0.13-0ubuntu3.6 amd64 [upgradable from: 3.0.13-0ubuntu3.5]\n"
                              "base-files/noble-updates 13ubuntu10.5 amd64 [upgradable from: 13ubuntu10.1]\n",
        "containers.jsonl": "\n".join(json.dumps(c) for c in (container("app-web-1", app_image, "web"),
                                                                 container("app-db-1", DB_IMAGE, "db"))) + "\n",
        "images.jsonl": "\n".join(json.dumps(i) for i in (
            {"image_id": app_image, "repo_tags": ["project/app:latest"], "deploy_sha": "",
             "labels": {"com.docker.compose.project": "app",
                        "org.opencontainers.image.source": "https://github.com/acme/app",
                        "org.opencontainers.image.revision": revision}},
            {"image_id": DB_IMAGE, "repo_tags": ["postgres:16-alpine"], "labels": None})) + "\n",
        "host-packages.syft.json": HOST_SBOM,
        f"images/{app_image[7:]}.syft.json": app_sbom,
    }
    if with_db_sbom:
        files[f"images/{DB_IMAGE[7:]}.syft.json"] = DB_SBOM
    return files


def write_archive(store, collected, files):
    path = Path(store) / "hosts" / "demo" / "runs" / f"{collected:%Y%m%dT%H%M%SZ}.tar.gz"
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as archive:
        for name, content in files.items():
            data = (content if isinstance(content, str) else json.dumps(content)).encode()
            info = tarfile.TarInfo("./" + name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))


class CentralScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.tmp / "grype.py").write_text(FAKE_GRYPE)
        (self.tmp / "syft.py").write_text(FAKE_SYFT)
        (self.tmp / "assets.json").write_text(json.dumps(ASSETS))
        checkout = self.tmp / "repos" / "acme" / "app"
        (checkout / ".vex").mkdir(parents=True)
        git(checkout, "init", "-q", "-b", "master")
        (checkout / ".vex" / "starlette.json").write_text(json.dumps(STARLETTE_VEX))
        (checkout / "fake-sbom.json").write_text(json.dumps(DEPLOYED_SBOM))
        git(checkout, "add", "-A")
        git(checkout, "commit", "-q", "-m", "Deployed")
        self.deployed = git(checkout, "rev-parse", "HEAD")
        (checkout / "fake-sbom.json").write_text(json.dumps(HEAD_SBOM))
        git(checkout, "commit", "-q", "-am", "Upgrade django and pillow")
        self.head = git(checkout, "rev-parse", "HEAD")
        self.store = self.tmp / "store"
        self.state = None

    def scan(self, now):
        out = self.tmp / f"out-{now:%Y%m%d%H%M}"
        command = [sys.executable, str(SCAN), "--store", str(self.store), "--assets", str(self.tmp / "assets.json"),
                   "--repos", str(self.tmp / "repos"), "--out", str(out), "--now", now.isoformat()]
        if self.state:
            command += ["--state", str(self.state)]
        env = {"GRYPE": f"{sys.executable} {self.tmp / 'grype.py'}", "SYFT": f"{sys.executable} {self.tmp / 'syft.py'}",
               "PATH": "/usr/bin:/bin"}
        result = subprocess.run(command, capture_output=True, text=True, env=env, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.state = out / "state.json"
        current = json.loads((out / "current.json").read_text())
        return current, json.loads(self.state.read_text())["findings"], (out / "summary.md").read_text()

    @staticmethod
    def find(findings, package, vulnerability=None):
        found = [f for f in findings if f["package"] == package
                 and (vulnerability is None or f["vulnerability"] == vulnerability)]
        return found[0] if len(found) == 1 else found

    def test_one_run(self):
        write_archive(self.store, NOW - timedelta(hours=2),
                      record(NOW - timedelta(hours=2), APP_IMAGE, APP_SBOM, self.deployed))
        current, state, summary = self.scan(NOW)
        findings = current["findings"]

        kernel = self.find(findings, "kernel")
        self.assertEqual((kernel["class"], kernel["asset"], kernel["owner"]), ("A", "host", "alice"))
        self.assertEqual((kernel["fix"], kernel["upgrade"]), ("host: reboot", NEWEST))
        self.assertEqual(self.find(findings, "linux-tools-common"), [])
        self.assertEqual(self.find(findings, "linux-firmware")["class"], "B")

        django = self.find(findings, "django")
        self.assertEqual((django["asset"], django["owner"], django["class"]), ("app/web", "bob", "B"))
        self.assertEqual(django["where"], FIXED_NOT_DEPLOYED)
        self.assertEqual(self.find(findings, "pillow", "CVE-2026-2002")["where"], FIXED_NOT_DEPLOYED)
        self.assertEqual(self.find(findings, "pillow", "CVE-2026-2003")["where"], NOT_FIXED)
        self.assertEqual(self.find(findings, "jaraco-context")["where"], FROM_IMAGE)
        self.assertEqual(self.find(findings, "libc6")["where"], FROM_IMAGE)
        libpq = self.find(findings, "libpq5")
        self.assertEqual((libpq["where"], libpq["owner"], libpq["asset"]),
                         ("third-party image: bump its pin", "bob", "app/db"))

        starlette = self.find(findings, "starlette")
        self.assertEqual((starlette["status"], starlette["class"]), ("excepted", "A"))
        self.assertEqual(starlette["exception"], "acme/app:.vex/starlette.json")

        update = self.find(findings, "libssl3t64")
        self.assertEqual((update["class"], update["vulnerability"]), ("C", "pending-security-update"))
        self.assertEqual(self.find(findings, "base-files"), [])

        self.assertTrue(all(s["status"] in ("open", "excepted") for s in state.values()))
        self.assertEqual(current["hosts"][0]["notes"], [])
        self.assertIn("| demo | alice |", summary)
        self.assertIn(f"Running kernel {RUNNING}; newest installed {NEWEST}; a reboot is required.", summary)
        self.assertIn(f"| app/web | `project/app:latest` | acme/app | acme/app {self.deployed[:12]} | {self.head[:12]} |",
                      summary)
        self.assertIn(f"| kernel | {RUNNING} | 2: 1 critical, 1 high, 1 known exploited | 1 | {NEWEST} | host: reboot |",
                      summary)
        self.assertIn(f"| pillow | 11.2.1 | 2: CVE-2026-2002, CVE-2026-2003 | 0 | 13.0.0 | {NOT_FIXED}"
                      " (1 of 2 fixed there, not deployed) |", summary)
        self.assertIn("#### Hidden by exceptions", summary)
        self.assertIn("`acme/app:.vex/starlette.json`", summary)

    def test_deployed_fix_closes_the_finding(self):
        write_archive(self.store, NOW - timedelta(hours=2),
                      record(NOW - timedelta(hours=2), APP_IMAGE, APP_SBOM, self.deployed))
        self.scan(NOW)
        later = NOW + timedelta(days=1)
        # The database image was uploaded the day before, so this archive lacks its SBOM.
        write_archive(self.store, later - timedelta(hours=1),
                      record(later - timedelta(hours=1), NEW_APP_IMAGE, NEW_APP_SBOM, self.head, with_db_sbom=False))
        current, state, summary = self.scan(later)
        closed = sorted((s["package"], s["vulnerability"], s["closed"]) for s in state.values() if s["status"] == "closed")
        self.assertEqual(closed, [("django", "CVE-2026-2001", "2026-12-11T12:00:00Z"),
                                  ("pillow", "CVE-2026-2002", "2026-12-11T12:00:00Z")])
        # The upgrade to 11.3.0 does not fix this one: it stays open since the first day.
        pillow = self.find(current["findings"], "pillow")
        self.assertEqual((pillow["version"], pillow["first_seen"], pillow["where"]),
                         ("11.3.0", "2026-12-10T12:00:00Z", NOT_FIXED))
        self.assertEqual(self.find(current["findings"], "libpq5")["where"], "third-party image: bump its pin")
        self.assertIn("#### Closed in this run", summary)
        self.assertIn("| app/web | django | 5.2 | CVE-2026-2001 | B | 2026-12-10 |", summary)

    def test_commit_the_clone_does_not_have(self):
        write_archive(self.store, NOW - timedelta(hours=2),
                      record(NOW - timedelta(hours=2), APP_IMAGE, APP_SBOM, "deadbeefdeadbeef"))
        current, _, _ = self.scan(NOW)
        self.assertEqual(current["hosts"][0]["notes"],
                         ["The image of app/web was built from deadbeefdead, which acme/app does not have:"
                          " its dependencies are compared with the default branch only."])
        # Only the default branch is known, so nothing counts as merged but not deployed.
        self.assertEqual({f["where"] for f in current["findings"]
                          if f["asset"] == "app/web" and f.get("status", "open") == "open"}, {FROM_IMAGE})

    def test_silent_host_freezes_its_findings(self):
        write_archive(self.store, NOW - timedelta(hours=2),
                      record(NOW - timedelta(hours=2), APP_IMAGE, APP_SBOM, self.deployed))
        self.scan(NOW)
        current, state, summary = self.scan(NOW + timedelta(days=4))
        self.assertEqual(current["hosts"], [])
        self.assertTrue(all(s["status"] == "frozen" for s in state.values() if s["status"] != "excepted"))
        self.assertIn("| demo |  | silent for 4 days |", summary)


if __name__ == "__main__":
    unittest.main()
