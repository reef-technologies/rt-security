"""Runs collector.sh and entrypoint.sh with a fake Docker and a fake Syft against a local store.

They need bash, curl, apt, dpkg and GNU time, as in the collector's image.
"""

import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

COLLECTOR = Path(__file__).resolve().parent.parent / "collector"
IMAGES = [f"sha256:{letter * 64}" for letter in "abc"]
BUILT_IN = "built-into-the-image"  # stands for a secret in an image's ENV

DOCKER = """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
images, args = json.loads(os.environ["FAKE_IMAGES"]), sys.argv[1:]
gone, rebuilt = os.environ.get("FAKE_GONE", ""), os.environ.get("FAKE_REBUILT", "")
if args[0] == "ps":
    print("\\n".join(f"c{i}" for i in range(len(images))))
elif args[0] == "info":
    print("machine-1")
elif args[0] == "version":
    print("client=1 server=1")
elif args[0] == "inspect":
    i = int(args[-1][1:])
    if "ImageManifestDescriptor" in args[2]:
        print(f"{images[i]}|app-{i}|manifest-{i}|linux/amd64")
        sys.exit()
    print(json.dumps({"name": f"/app-{i}", "image_id": images[i], "labels": None}, separators=(",", ":")))
elif args[:2] == ["image", "inspect"] and args[-1] == rebuilt:
    print()
    sys.exit("No such image")
elif args[:3] == ["image", "inspect", "--platform"]:
    print(os.environ.get("FAKE_TAG_MANIFEST", args[-1].replace("app", "manifest")))
elif args[:2] == ["image", "inspect"] and args[3] == "{{.Id}}":
    print("new-id-of-" + args[-1])
elif args[:2] == ["image", "inspect"]:
    if args[3] == "{{.Size}}":
        if args[-1] == gone:
            sys.exit("No such image")
        print(50 * 1048576)
    else:
        print(json.dumps({"image_id": args[3].split('"')[3], "read_from": args[-1]}))
"""

SYFT = """#!/usr/bin/env python3
import json, os, signal, sys
from pathlib import Path
source = sys.argv[2]
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(source + "\\n")
(Path(os.environ["TMPDIR"]) / "layers").write_text("x" * 1000)
if source == "docker:" + os.environ.get("FAKE_KILLED", ""):
    os.kill(os.getpid(), signal.SIGKILL)
if source == "docker:" + os.environ.get("FAKE_BROKEN", ""):
    print("BUILT_IN, not JSON")
    sys.exit()
print(json.dumps({
    "source": {"metadata": {"imageID": source, "config": "BUILT_IN", "manifest": "BUILT_IN"}},
    "artifacts": [{"name": "a", "metadata": {"files": ["BUILT_IN"], "kept": 1}}]}))
""".replace("BUILT_IN", BUILT_IN)


class CollectorRunTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.bin, self.work, self.host, self.pkg = (self.dir / name for name in ("bin", "work", "host", "pkg"))
        self.bin.mkdir()
        for name, script in (("docker", DOCKER), ("syft", SYFT)):
            (self.bin / name).write_text(script)
            (self.bin / name).chmod(0o755)
        # As the Dockerfile puts them: in one directory, executable.
        for name in ("collector.sh", "entrypoint.sh", "presign.py"):
            shutil.copy(COLLECTOR / name, self.bin / name)
            (self.bin / name).chmod(0o755)
        (self.pkg / "var/lib/dpkg").mkdir(parents=True)
        (self.pkg / "var/lib/dpkg/status").write_text(
            "Package: demo\nStatus: install ok installed\nArchitecture: all\nMaintainer: x <x@example.org>\n"
            "Version: 1.0\nDescription: x\n\n")
        for path in ("etc/apt/sources.list.d", "var/lib/apt/lists/partial", "run", "var/log"):
            (self.host / path).mkdir(parents=True)
        (self.host / "etc/apt/sources.list").write_text(
            "deb [trusted=yes] https://user:password@packages.example.org/priv/token/ubuntu stable main\n")
        (self.host / "var/lib/apt/lists" / "packages.example.org_priv_token_ubuntu_dists_stable_main_binary-amd64_Packages"
         ).write_text("")
        self.answer, self.uploads = 200, []
        test = self

        class Store(BaseHTTPRequestHandler):
            def do_PUT(self):
                test.uploads.append(self.rfile.read(int(self.headers["Content-Length"])))
                self.send_response(test.answer)
                self.send_header("Location", "http://127.0.0.1:1/")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Store)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.log = self.dir / "syft.log"
        self.env = {
            "PATH": f"{self.bin}:{os.environ['PATH']}", "HOST_ID": "test", "WORK": str(self.work),
            "HOST_DIR": str(self.host), "PKG_DIR": str(self.pkg), "FAKE_IMAGES": json.dumps(IMAGES),
            "FAKE_LOG": str(self.log), "PUT_URL": f"http://127.0.0.1:{server.server_port}/archive?signature=x",
        }

    def collect(self, script="collector.sh", **env):
        self.log.write_text("")
        return subprocess.run([str(self.bin / script)], env={**self.env, **env}, capture_output=True, text=True,
                              timeout=60, check=False)

    def archive(self):
        with tarfile.open(fileobj=io.BytesIO(self.uploads[-1])) as archive:
            return {member.name.removeprefix("./"): archive.extractfile(member).read().decode()
                    for member in archive if member.isfile()}

    def scanned(self):
        return [line for line in self.log.read_text().splitlines() if line.startswith("docker:")]

    def test_record_and_uploaded_images(self):
        result = self.collect()
        self.assertEqual(result.returncode, 0, result.stderr)
        files = self.archive()
        self.assertEqual(len([name for name in files if name.startswith("images/")]), 3)
        self.assertEqual(len(files["images.jsonl"].splitlines()), 3)
        self.assertIn("apt-upgradable.txt", files)
        self.assertIn("\nmachine=machine-1\n", files["facts.txt"])
        self.assertNotIn("errors.txt", {name for name, text in files.items() if text})
        # The next run does not scan them again.
        self.assertEqual(self.collect().returncode, 0)
        self.assertEqual(self.scanned(), [])
        # Another archive name and signature are the same place; another store is not.
        url = self.env["PUT_URL"]
        self.collect(PUT_URL=url.replace("/archive?signature=x", "/archive-2?signature=y"))
        self.assertEqual(self.scanned(), [])
        self.collect(PUT_URL=url.replace("/archive", "/other-store/archive"))
        self.assertEqual(len(self.scanned()), 3)

    def test_nothing_secret_leaves_the_host(self):
        self.assertEqual(self.collect(FAKE_BROKEN=IMAGES[1]).returncode, 0)
        files = self.archive()
        for name, text in files.items():
            for secret in (BUILT_IN, "password", "token"):
                self.assertNotIn(secret, text, name)
        self.assertIn("https://packages.example.org stable main", files["apt-sources.txt"])
        sbom = json.loads(files[f"images/{'a' * 64}.syft.json"])
        self.assertEqual(sbom["source"]["metadata"], {"imageID": "docker:" + IMAGES[0]})
        self.assertEqual(sbom["artifacts"], [{"name": "a", "metadata": {"kept": 1}}])
        # Without a reduced SBOM there is none, and the timings say so.
        self.assertNotIn(f"images/{'b' * 64}.syft.json", files)
        self.assertRegex(files["timings.tsv"], r"image:b{64}\t[\d.]+\treduce-failed\t")

    def test_image_that_a_deploy_removed_does_not_cost_the_others(self):
        self.assertEqual(self.collect(FAKE_GONE=IMAGES[0]).returncode, 0)
        files = self.archive()
        self.assertEqual(len([name for name in files if name.startswith("images/")]), 2)
        self.assertIn(f"image:{'a' * 64}\t0\timage-gone", files["timings.tsv"])

    def test_image_rebuilt_without_a_change(self):
        # Docker knows it by another ID only, and its container runs on.
        self.assertEqual(self.collect(FAKE_REBUILT=IMAGES[1]).returncode, 0)
        self.assertIn("docker:new-id-of-app-1", self.scanned())
        files = self.archive()
        # The record keeps the ID that the container has.
        self.assertIn(f"images/{'b' * 64}.syft.json", files)
        self.assertIn({"image_id": IMAGES[1], "read_from": "new-id-of-app-1"},
                      [json.loads(line) for line in files["images.jsonl"].splitlines()])
        self.assertEqual(files["images-missing.txt"], "")
        self.assertEqual(self.collect(FAKE_REBUILT=IMAGES[1]).returncode, 0)
        self.assertEqual(self.scanned(), [])

    def test_tag_with_other_content_does_not_speak_for_the_container(self):
        self.assertEqual(self.collect(FAKE_REBUILT=IMAGES[1], FAKE_TAG_MANIFEST="other").returncode, 0)
        files = self.archive()
        self.assertEqual(len(self.scanned()), 2)
        self.assertNotIn(f"images/{'b' * 64}.syft.json", files)
        self.assertEqual(files["images-missing.txt"], IMAGES[1] + "\n")
        self.assertIn(f"image:{'b' * 64}\t0\timage-gone", files["timings.tsv"])

    def test_killed_syft_leaves_nothing_behind(self):
        self.assertEqual(self.collect(FAKE_KILLED=IMAGES[0]).returncode, 0)
        self.assertEqual(list((self.work / "tmp").iterdir()), [])
        self.assertEqual(len([name for name in self.archive() if name.startswith("images/")]), 2)
        self.collect(FAKE_KILLED=IMAGES[0])
        self.assertEqual(self.scanned(), ["docker:" + IMAGES[0]])

    def test_only_a_200_is_an_upload(self):
        for answer in (307, 403):
            self.answer = answer
            result = self.collect()
            self.assertEqual(result.returncode, 5, result.stderr)
            self.assertIn(f"answered {answer}", result.stderr)
            self.assertNotIn("signature", result.stdout + result.stderr)
        self.answer = 200
        self.assertEqual(self.collect().returncode, 0)
        self.assertEqual(len(self.scanned()), 3)

    def test_no_scan_without_an_upload_url(self):
        result = self.collect(PUT_URL="", GATEWAY_URL="http://127.0.0.1:1", GATEWAY_USER="u", GATEWAY_PASSWORD="p")
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(self.log.read_text(), "")

    def test_unknown_updates_are_not_an_empty_list(self):
        (self.host / "etc/apt/sources.list").write_text("deb broken https://user:password@example.org\n")
        self.assertEqual(self.collect().returncode, 0)
        self.assertNotIn("apt-upgradable.txt", self.archive())
        self.assertIn("apt list failed", self.archive()["errors.txt"])
        shutil.rmtree(self.host / "var/lib/apt/lists")
        self.assertEqual(self.collect().returncode, 0)
        self.assertIn("no package lists", self.archive()["errors.txt"])

    def test_one_run_at_a_time(self):
        self.work.mkdir()
        with open(self.work / "lock", "w") as lock:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX)
            result = self.collect()
        self.assertEqual((result.returncode, self.uploads), (4, []), result.stderr)

    def test_entrypoint_looks_again_for_a_credential(self):
        # The credential appears after the third try, as when the metadata service answers late.
        (self.bin / "sleep").write_text('#!/bin/sh\necho "sleep $1" >> "$FAKE_LOG"\n'
                                        '[ "$1" != 7 ] || kill "$PPID"\n')
        (self.bin / "python3").write_text(
            f'#!/bin/sh\ncase "$*" in *"presign.py check") n=$(cat "$WORK.n" 2> /dev/null || echo 0); echo $((n + 1)) > "$WORK.n"\n'
            f'[ "$n" -ge 3 ] && echo "store" && exit 0; echo "presign: no credential"; exit 1;; esac\nexec {sys.executable} "$@"\n')
        for name in ("sleep", "python3"):
            (self.bin / name).chmod(0o755)
        upload = self.env.pop("PUT_URL")
        result = self.collect("entrypoint.sh", RETRY="5", START_DELAY="7", SPREAD="0")
        self.assertEqual(self.log.read_text().split("\n")[:4], ["sleep 10", "sleep 10", "sleep 5", "sleep 7"], result.stderr)
        self.assertIn("not configured, idle: no credential", result.stderr)
        # A single run does not wait.
        Path(str(self.work) + ".n").write_text("0")
        self.assertEqual(self.collect("entrypoint.sh", RUN_ONCE="1").returncode, 3)
        self.assertEqual(self.collect("entrypoint.sh", RUN_ONCE="1", PUT_URL=upload).returncode, 0)


if __name__ == "__main__":
    unittest.main()
