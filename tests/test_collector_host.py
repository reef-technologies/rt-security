"""Runs rt-security-collector.sh with a fake Docker and a fake systemctl, in a directory that stands for the host.

test_collector_install.sh does it for real, on a GitHub runner.
"""

import json
import os
import re
import stat
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "collector" / "rt-security-collector.sh"
IMAGE = "registry.example.org/collector"


def number(script):
    return int(re.search(r"^LAUNCHER=(\d+)$", script.read_text(), re.M)[1])


LAUNCHER = number(SCRIPT)
FIRST, SECOND, THIRD = ("sha256:" + letter * 64 for letter in "abc")
# Made up, as the .env of a project has it.
LOGIN = """\
LOKI_USER='rt|server_group=rt_app;env=prod'
LOKI_PASSWORD=pass/word+==
"""
USER, PASSWORD = "rt|server_group=rt_app;env=prod", "pass/word+=="

# FAKE_WORLD: {"tag": digest or null, "signed": [...], "gone": [...], "broken": [...], "hours": {digest: age}, "launcher": {digest: n}}
DOCKER = """#!/usr/bin/env python3
import json, os, re, sys, time
from datetime import datetime, timedelta, timezone
from pathlib import Path
args, world = sys.argv[1:], json.loads(Path(os.environ["FAKE_WORLD"]).read_text())
digest = next((arg.rpartition("@")[2] for arg in args if "@sha256:" in arg), "")
names = ("GATEWAY_URL", "GATEWAY_USER", "GATEWAY_PASSWORD", "OWNER", "UPDATE", "RUN_ONCE", "DRY_RUN")
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps({"args": args, "env": {name: os.environ.get(name) for name in names}}) + "\\n")
if args[0] == "pull" and digest:
    if digest in world["gone"]:
        sys.exit("manifest unknown")
elif args[0] == "pull":
    if not world["tag"]:
        sys.exit("no route to the registry")
    print(f"1: Pulling from collector\\nDigest: {world['tag']}\\nStatus: Image is up to date")
elif args[0] == "run" and "verify" in args:
    if digest not in world["signed"]:
        sys.exit("Error: no signatures found")
elif args[0] == "run" and "cat" in args:
    script = Path(os.environ["FAKE_SCRIPT"]).read_text()
    if digest in world["launcher"]:
        script = re.sub(r"^LAUNCHER=\\d+$", f"LAUNCHER={world['launcher'][digest]}", script, flags=re.M)
    print(script, end="")
elif args[0] == "run":
    if digest in world["broken"]:
        sys.exit(world["code"])
    if digest in world["hangs"]:
        time.sleep(30)
elif args[:2] == ["image", "inspect"]:
    print((datetime.now(timezone.utc) - timedelta(hours=world["hours"].get(digest, 100))).isoformat())
"""

SYSTEMCTL = """#!/usr/bin/env bash
echo "$*" >> "$FAKE_SYSTEMCTL"
"""


class HostTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.root = self.dir / "root"
        for name in ("etc/systemd/system", "var/lib/dpkg", "usr/local", "run"):
            (self.root / name).mkdir(parents=True)
        (self.root / "var/lib/dpkg/status").write_text("Package: bash\n")
        (self.root / "etc/os-release").write_text("ID=ubuntu\n")
        (self.dir / "bin").mkdir()
        for name, content in (("docker", DOCKER), ("systemctl", SYSTEMCTL)):
            (self.dir / "bin" / name).write_text(content)
            (self.dir / "bin" / name).chmod(0o755)
        self.world = {"tag": FIRST, "signed": [FIRST, SECOND, THIRD], "gone": [], "broken": [], "code": 1, "hangs": [], "hours": {},
                      "launcher": {}}
        self.env_file = self.login_file("app")
        self.bin = self.root / "usr/local/sbin/rt-security-collector"
        self.config = self.root / "etc/rt-security-collector/config"
        self.good = self.root / "var/lib/rt-security-collector/good"
        self.waiting = self.root / "var/lib/rt-security-collector/waiting"

    def login_file(self, project, text=f"DEBUG=0\n{LOGIN}"):
        path = self.dir / project / ".env"
        path.parent.mkdir(exist_ok=True)
        path.write_text(text)
        return path

    def script(self, *args, code=0, script=None):
        """Runs the script, and keeps what it asked of Docker and systemd."""
        (self.dir / "world").write_text(json.dumps(self.world))
        for name in ("docker.log", "systemctl.log"):
            (self.dir / name).write_text("")
        env = {"PATH": f"{self.dir / 'bin'}:{os.environ['PATH']}", "RT_SECURITY_ROOT": str(self.root),
               "RT_SECURITY_IMAGE": IMAGE, "RT_SECURITY_COSIGN": "cosign", "RT_SECURITY_PAUSE": "0",
               "RT_SECURITY_LIMIT": "3",
               "FAKE_WORLD": str(self.dir / "world"), "FAKE_LOG": str(self.dir / "docker.log"),
               "FAKE_SYSTEMCTL": str(self.dir / "systemctl.log"), "FAKE_SCRIPT": str(SCRIPT)}
        result = subprocess.run(["bash", str(script or SCRIPT), *map(str, args)], env=env, capture_output=True,
                                text=True, timeout=60)
        self.output = result.stdout + result.stderr
        self.assertEqual(result.returncode, code, self.output)
        self.docker = [json.loads(line) for line in (self.dir / "docker.log").read_text().splitlines()]
        self.systemctl = (self.dir / "systemctl.log").read_text().splitlines()

    def installed(self, *args):
        self.script("install", "--login-file", self.env_file, *args)

    def launcher(self):
        return number(self.bin)

    def runs(self):
        """(digest, what the host's record says about the update) of each run of the collector."""
        return [(call["args"][-1].rpartition("@")[2], call["env"]["UPDATE"]) for call in self.docker
                if "--init" in call["args"]]

    def test_install(self):
        self.installed("--owner", "somebody")
        self.assertEqual(self.config.read_text(), f"LOGIN_FILE={self.env_file}\nOWNER=somebody\n")
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o600)
        self.assertEqual(self.bin.read_text(), SCRIPT.read_text())
        self.assertIn("ExecStart=/usr/local/sbin/rt-security-collector run",
                      (self.root / "etc/systemd/system/rt-security-collector.service").read_text())
        self.assertEqual(self.systemctl, ["daemon-reload", "enable --now rt-security-collector.timer",
                                          "start --no-block rt-security-collector.service"])
        self.assertIn(f"reports as {USER}", self.output)
        self.assertNotIn(PASSWORD, self.output)

    def test_each_deploy_can_install_again(self):
        self.installed()
        self.script("run")
        before = {path: path.stat().st_mtime_ns for path in self.root.rglob("*") if path.is_file()}
        self.installed()
        self.assertEqual({path: path.stat().st_mtime_ns for path in self.root.rglob("*") if path.is_file()}, before)
        self.assertEqual(self.systemctl, ["enable --now rt-security-collector.timer"])
        self.assertEqual(self.output, "")

    def test_nothing_is_installed_without_a_login(self):
        for text in ("", "LOKI_USER=\nLOKI_PASSWORD=\n", "LOKI_USER=somebody\n"):
            self.env_file = self.login_file("app", text)
            self.script("install", "--login-file", self.env_file, code=3)
            self.assertIn("not installed", self.output)
        self.script("install", code=3)
        self.script("install", "--login-file", self.dir / "missing", code=2)
        self.assertFalse(self.config.exists() or self.bin.exists())
        self.assertEqual(self.systemctl, [])

    def test_login_of_another_loki_is_not_used(self):
        own = self.login_file("own", "LOKI_URL=https://loki.example.org\n" + LOGIN)
        self.script("install", "--login-file", own, code=3)
        self.assertIn("for loki.reef.pl", self.output)
        self.assertFalse(self.config.exists() or self.bin.exists())
        self.assertEqual(self.systemctl, [])
        # The project gets a Loki of its own after the installation.
        self.installed()
        self.env_file.write_text("LOKI_URL=http://loki:3100\n" + LOGIN)
        self.script("run", code=3)
        self.assertEqual(self.runs(), [])

    def test_addresses_of_the_gateway(self):
        for url in ("https://loki.reef.pl", "'https://Loki.reef.pl:443/loki/api/v1/push'", "loki.reef.pl", ""):
            with self.subTest(url):
                self.env_file.write_text(f"LOKI_URL={url}\n" + LOGIN)
                self.installed()

    def test_login_written_to_the_configuration(self):
        self.config.parent.mkdir()
        self.config.write_text(LOGIN)
        self.script("install")
        self.script("run")
        self.assertEqual(self.docker[-1]["env"]["GATEWAY_USER"], USER)

    def test_second_project_on_the_host(self):
        self.installed()
        other = self.login_file("other", "LOKI_USER=other\nLOKI_PASSWORD=other\n")
        self.script("install", "--login-file", other, "--owner", "other", "--min-age-hours", "0")
        self.assertIn(f"already installed, with the login of {self.env_file}", self.output)
        self.assertEqual(self.config.read_text(), f"LOGIN_FILE={self.env_file}\n")
        # The first project has left the host.
        self.env_file.unlink()
        self.script("install", "--login-file", other)
        self.assertEqual(self.config.read_text(), f"LOGIN_FILE={other}\n")

    def test_options(self):
        self.installed("--min-age-hours", "0")
        self.installed("--min-age-hours", "5")
        self.assertEqual(self.config.read_text(), f"LOGIN_FILE={self.env_file}\nMIN_AGE_HOURS=5\n")
        self.script("install", "--min-age-hours", "soon", code=2)
        self.script("install", "--login-file", code=2)
        self.script("install", "--other", "x", code=2)
        self.script(code=2)
        self.assertIn("install [--login-file FILE]", self.output)

    def test_first_run(self):
        self.installed("--owner", "somebody")
        self.world["hours"][FIRST] = 1  # There is nothing older to run instead.
        self.script("run")
        self.assertEqual(self.runs(), [(FIRST, f"updated to {FIRST}")])
        self.assertEqual(self.good.read_text().strip(), FIRST)
        call = self.docker[-1]
        self.assertEqual({name: call["env"][name] for name in ("GATEWAY_USER", "GATEWAY_PASSWORD", "OWNER", "RUN_ONCE")},
                         {"GATEWAY_USER": USER, "GATEWAY_PASSWORD": PASSWORD, "OWNER": "somebody", "RUN_ONCE": "1"})
        self.assertNotIn(PASSWORD, json.dumps([each["args"] for each in self.docker]))
        self.assertIn("/var/lib/dpkg:/hostpkg/var/lib/dpkg:ro", call["args"])
        # Docker would create a directory on the host for a path that is not there.
        self.assertNotIn("/usr/lib/os-release:/hostpkg/usr/lib/os-release:ro", call["args"])
        verify = next(each["args"] for each in self.docker if "verify" in each["args"])
        self.assertIn("https://github.com/reef-technologies/rt-security/.github/workflows/collector.yml@refs/heads/master",
                      verify)

    def test_no_change(self):
        self.installed()
        self.script("run")
        self.script("run")
        self.assertEqual(self.runs(), [(FIRST, "current")])
        self.assertFalse([call for call in self.docker if "verify" in call["args"]])

    def test_new_release_waits_for_a_day(self):
        self.installed()
        self.script("run")
        self.world.update(tag=SECOND, hours={SECOND: 23}, launcher={SECOND: LAUNCHER + 1})
        self.script("run")
        self.assertEqual(self.runs(), [(FIRST, f"waiting: {SECOND} is 23 of 24 hours old")])
        self.world["hours"][SECOND] = 24
        self.script("run")
        self.assertEqual(self.runs(), [(SECOND, f"updated to {SECOND}")])
        self.assertEqual(self.good.read_text().strip(), SECOND)
        self.assertEqual(self.launcher(), LAUNCHER + 1)
        self.assertIn(["image", "rm", f"{IMAGE}@{FIRST}"], [call["args"] for call in self.docker])
        # A project whose copy of the script is older does not bring it back.
        self.installed()
        self.assertEqual(self.launcher(), LAUNCHER + 1)

    def waits_for_second(self, age=20):
        self.installed()
        self.script("run")
        self.world.update(tag=SECOND, hours={SECOND: age})
        self.script("run")
        self.assertEqual(self.waiting.read_text().strip(), SECOND)

    def test_newer_release_does_not_start_the_wait_again(self):
        self.waits_for_second()
        self.world.update(tag=THIRD, hours={SECOND: 23, THIRD: 1})
        self.script("run")
        self.assertEqual(self.runs(), [(FIRST, f"waiting: {SECOND} is 23 of 24 hours old")])
        self.world.update(tag=THIRD, hours={SECOND: 24, THIRD: 2})
        self.script("run")
        self.assertEqual(self.runs(), [(SECOND, f"updated to {SECOND}")])
        self.assertEqual(self.waiting.read_text().strip(), THIRD)
        self.world["hours"] = {THIRD: 24}
        self.script("run")
        self.assertEqual(self.runs(), [(THIRD, f"updated to {THIRD}")])
        self.assertFalse(self.waiting.exists())

    def test_releases_faster_than_the_wait(self):
        """A release every 7 hours for three weeks, and a run once a day."""
        self.installed()
        self.script("run")
        ages = {}
        for day in range(1, 22):
            now = day * 24
            releases = {f"sha256:{number:064x}": now - number * 7 for number in range(1, now // 7 + 1)}
            self.world.update(tag=min(releases, key=releases.get), signed=[FIRST, *releases], hours=releases)
            self.script("run")
            ages[day] = releases.get(self.good.read_text().strip())
        self.assertIsNone(ages.pop(1))
        self.assertTrue(all(24 <= age < 72 for age in ages.values()), ages)

    def test_going_back_ends_the_wait(self):
        for back, runs, waiting in ((FIRST, [(FIRST, "current")], None),
                                    (THIRD, [(FIRST, f"waiting: {THIRD} is 22 of 24 hours old")], THIRD)):
            with self.subTest(back):
                self.waits_for_second()
                self.world.update(tag=back, hours={SECOND: 21, THIRD: 22})
                self.script("run")
                self.assertEqual(self.runs(), runs)
                self.assertEqual(self.waiting.read_text().strip() if self.waiting.exists() else None, waiting)
                self.script("remove")

    def test_release_that_the_registry_no_longer_has(self):
        self.waits_for_second()
        self.world.update(tag=THIRD, gone=[SECOND], hours={SECOND: 30, THIRD: 5})
        self.script("run")
        self.assertEqual(self.runs(), [(FIRST, f"waiting: {THIRD} is 5 of 24 hours old")])
        self.assertEqual(self.waiting.read_text().strip(), THIRD)

    def test_broken_release_that_was_waited_for(self):
        self.waits_for_second()
        self.world.update(tag=THIRD, broken=[SECOND], hours={SECOND: 30, THIRD: 5})
        self.script("run")
        self.assertEqual(self.runs()[-1], (FIRST, f"failed: {SECOND} did not work"))
        self.script("run")
        self.assertEqual(self.runs(), [(FIRST, f"waiting: {THIRD} is 5 of 24 hours old")])

    def test_test_host_does_not_wait(self):
        self.installed("--min-age-hours", "0")
        self.script("run")
        self.world.update(tag=SECOND, hours={SECOND: 0})
        self.script("run")
        self.assertEqual(self.runs(), [(SECOND, f"updated to {SECOND}")])

    def test_unsigned_image_never_runs(self):
        self.installed()
        self.world["signed"] = []
        self.script("run", code=1)
        self.assertEqual(self.runs(), [])
        self.assertIn("no signatures found", self.output)
        self.assertFalse([call for call in self.docker if "cat" in call["args"]])
        self.world["signed"] = [FIRST]
        self.script("run")
        self.world["tag"] = SECOND
        self.script("run")
        self.assertEqual(self.runs(), [(FIRST, f"refused: no valid signature on {SECOND}")])
        self.assertEqual(self.good.read_text().strip(), FIRST)

    def test_broken_release_falls_back(self):
        self.installed()
        self.script("run")
        self.world.update(tag=SECOND, broken=[SECOND], launcher={SECOND: LAUNCHER + 1})
        self.script("run")
        self.assertEqual([digest for digest, _ in self.runs()], [SECOND, FIRST])
        self.assertEqual(self.runs()[1][1], f"failed: {SECOND} did not work")
        self.assertEqual(self.good.read_text().strip(), FIRST)
        self.assertEqual(self.launcher(), LAUNCHER)

    def test_hanging_release_falls_back(self):
        self.installed()
        self.script("run")
        self.world.update(tag=SECOND, hangs=[SECOND])
        self.script("run")
        self.assertEqual([digest for digest, _ in self.runs()], [SECOND, FIRST])

    def test_failure_is_tried_again(self):
        # systemd starts the unit again an hour later, but not after the exit codes 2 and 3.
        self.installed()
        self.script("run")
        # What the collector exits with when the gateway gives no URL, or Docker does not answer.
        for exit_code in (1, 2, 3):
            self.world.update(broken=[FIRST], code=exit_code)
            self.script("run", code=1)
        self.world.update(tag=SECOND, broken=[FIRST, SECOND])
        self.script("run", code=1)

    def test_registry_down(self):
        self.installed()
        self.world["tag"] = None
        self.script("run", code=1)
        self.world["tag"] = FIRST
        self.script("run")
        self.world["tag"] = None
        self.script("run")
        self.assertEqual(self.runs(), [(FIRST, "unreachable: the registry gave no release")])

    def test_forms_of_an_env_file(self):
        planted = self.dir / "planted"
        for line, value in ((f"LOKI_USER={USER}", USER), (f'export LOKI_USER="{USER}"  # login', USER),
                            ("LOKI_USER=old\nLOKI_USER=new", "new"), ("LOKI_USER=new\r", "new"),
                            ("LOKI_USER=a#b   # comment", "a#b"), ("#LOKI_USER=old\nLOKI_USER=new", "new"),
                            (f"LOKI_USER=$(touch {planted})", f"$(touch {planted})")):
            self.env_file = self.login_file("app", f"{LOGIN}{line}\n")
            self.installed()
            self.script("collect", FIRST)
            self.assertEqual(self.docker[-1]["env"]["GATEWAY_USER"], value, line)
        self.assertFalse(planted.exists())

    def test_remove(self):
        kept = {path for path in self.root.rglob("*")}
        self.installed()
        self.script("run")
        self.script("remove")
        self.assertEqual({path for path in self.root.rglob("*")} - kept, {self.root / "usr/local/sbin"})
        self.assertTrue(self.env_file.exists())
        self.assertIn(["volume", "rm", "rt-security-collector"], [call["args"] for call in self.docker])
        self.assertIn("disable --now rt-security-collector.timer", self.systemctl)
        self.script("remove")

    def test_only_root(self):
        if os.geteuid() == 0:
            self.skipTest("runs as root")
        result = subprocess.run(["bash", str(SCRIPT), "install"], capture_output=True, text=True)
        self.assertEqual((result.returncode, "run it as root" in result.stderr), (2, True))

    def test_names_in_the_script_agree(self):
        # The removal names each file in full, so a new name has to be changed there too.
        text = SCRIPT.read_text()
        self.assertIn("\nNAME=rt-security-collector\n", text)
        self.assertRegex(text, r"COSIGN:-ghcr\.io/sigstore/cosign/cosign:v[\d.]+@sha256:[0-9a-f]{64}\}")


if __name__ == "__main__":
    unittest.main()
