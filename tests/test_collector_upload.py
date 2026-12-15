"""Tests of the collector's upload: presign.py, its signer for a gateway, and the list of uploaded SBOMs."""

import base64
import os
import re
import subprocess
import sys
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

COLLECTOR = Path(__file__).resolve().parent.parent / "collector"
sys.path.insert(0, str(COLLECTOR))
import presign  # noqa: E402

NAME = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ.tar.gz")
LOGIN = "rt|server_group=rt_rat;env=prod"
STORE = {"BUCKET": "store", "AWS_DEFAULT_REGION": "eu-central-1", "AWS_ACCESS_KEY_ID": "AKIDEXAMPLE",
         "AWS_SECRET_ACCESS_KEY": "secret", "AWS_SESSION_TOKEN": "token"}


def run(*args, **env):
    return subprocess.run([sys.executable, str(COLLECTOR / "presign.py"), *args], capture_output=True, text=True,
                          env={"PATH": os.environ["PATH"], **env}, check=False)


def serve(test, handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    test.addCleanup(server.server_close)
    test.addCleanup(server.shutdown)
    return f"http://127.0.0.1:{server.server_port}"


class OwnCredentialTest(unittest.TestCase):
    def test_url(self):
        result = run("url", NAME, HOST_ID="runner", **STORE)
        self.assertRegex(result.stdout, r"^https://store\.s3\.eu-central-1\.amazonaws\.com/hosts/runner/runs/"
                         + re.escape(NAME) + r"\?.*X-Amz-Security-Token=token.*X-Amz-Signature=[0-9a-f]{64}\n$")

    def test_missing_configuration(self):
        self.assertIn("no store: BUCKET", run("check").stderr)
        self.assertIn("HOST_ID is not set", run("url", NAME, **STORE).stderr)


class SignerTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.dict(os.environ, STORE))
        self.enterContext(mock.patch("builtins.print"))
        self.url = serve(self, presign.Signer)

    def ask(self, login, path="/" + NAME):
        request = urllib.request.Request(self.url + path, method="POST",
                                         headers={"X-Gateway-Login": login} if login else {})
        try:
            return 200, urllib.request.urlopen(request).read().decode()
        except urllib.error.HTTPError as error:
            return error.code, error.read().decode()

    def test_login_decides_the_prefix(self):
        status, url = self.ask(LOGIN, "/rt-security/upload-url/" + NAME)
        self.assertEqual(status, 200)
        self.assertTrue(url.startswith(
            f"https://store.s3.eu-central-1.amazonaws.com/hosts/rt_rat%40prod/runs/{NAME}?"), url)

    def test_refusals(self):
        for login in (None, "", "someone", "rt|reader=x", "rt|server_group=../other;env=prod",
                      "rt|server_group=a@b;env=prod", LOGIN + ";x=y"):
            self.assertEqual(self.ask(login)[0], 400, login)
        for name in ("/", "/other.tar.gz", "/..%2F" + NAME, "/" + NAME + "?x=y"):
            self.assertEqual(self.ask(LOGIN, name)[0], 400, name)

    def test_only_names_close_to_now(self):
        now = datetime.now(timezone.utc)
        for hours, status in ((-100, 400), (-13, 400), (-11, 200), (0, 200), (2, 400)):
            name = (now + timedelta(hours=hours)).strftime("/%Y%m%dT%H%M%SZ.tar.gz")
            self.assertEqual(self.ask(LOGIN, name)[0], status, hours)
        self.assertEqual(self.ask(LOGIN, "/99999999T999999Z.tar.gz")[0], 400)

    def test_no_credential(self):
        with mock.patch.object(presign, "credential", return_value=None):
            self.assertEqual(self.ask(LOGIN)[0], 503)


class GatewayTest(unittest.TestCase):
    def test_asks_with_the_login(self):
        seen = []

        class Gateway(BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append((self.path, base64.b64decode(self.headers["Authorization"].split()[1]).decode()))
                self.send_response(200 if len(seen) == 1 else 401)
                self.end_headers()
                self.wfile.write(b"https://store.example/upload")

            def log_message(self, *args):
                pass

        env = {"GATEWAY_URL": serve(self, Gateway) + "/upload/", "GATEWAY_USER": LOGIN, "GATEWAY_PASSWORD": "a:b"}
        self.assertEqual(run("url", NAME, **env).stdout, "https://store.example/upload\n")
        self.assertEqual(seen, [("/upload/" + NAME, LOGIN + ":a:b")])
        refused = run("url", NAME, **env)
        self.assertEqual(refused.returncode, 1)
        self.assertIn("401", refused.stderr)
        self.assertNotIn("a:b", refused.stderr)

    def test_check(self):
        self.assertIn("GATEWAY_PASSWORD is not set", run("check", GATEWAY_URL="https://g", GATEWAY_USER=LOGIN).stderr)
        self.assertEqual(run("check", GATEWAY_URL="https://g", GATEWAY_USER=LOGIN, GATEWAY_PASSWORD="p").stdout,
                         f"https://g as {LOGIN}\n")


class UploadedListTest(unittest.TestCase):
    def test_each_destination_has_its_own_list(self):
        script = (COLLECTOR / "collector.sh").read_text()
        assignment = re.search(r'^STATE="\$WORK.*?\.tsv"$', script, re.MULTILINE | re.DOTALL)[0]

        def state(**env):
            return subprocess.run(["bash", "-euc", assignment + '\necho "$STATE"'], env={"PATH": os.environ["PATH"],
                                  "WORK": "/w", **env}, capture_output=True, text=True, check=True).stdout

        one = state(HOST_ID="a", BUCKET="b")
        self.assertEqual(one, state(HOST_ID="a", BUCKET="b"))
        others = [state(HOST_ID="renamed", BUCKET="b"), state(HOST_ID="a", BUCKET="new"),
                  state(HOST_ID="a", GATEWAY_URL="https://g", GATEWAY_USER="a"),
                  state(HOST_ID="a", BUCKET="b", AWS_DEFAULT_REGION="us-east-1")]
        self.assertEqual(len({one, *others}), 5)


if __name__ == "__main__":
    unittest.main()
