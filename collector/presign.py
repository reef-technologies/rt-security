#!/usr/bin/env python3
"""Pre-signed S3 PUT URLs for the collector's upload (SigV4 query-string authentication).

  presign.py check      exit 0 when an upload is configured, and say which
  presign.py url NAME   print a pre-signed PUT URL for the archive NAME, valid for 15 minutes
  presign.py serve      sign URLs for other hosts, behind a gateway that checks their logins

With GATEWAY_URL the URL comes from such a gateway, which is asked with the host's login there,
GATEWAY_USER and GATEWAY_PASSWORD. The login decides where the host may write. The host holds
no credential of the store.

Without GATEWAY_URL the URL is signed here, for hosts/HOST_ID/runs/NAME. The store is BUCKET in
AWS_DEFAULT_REGION. The credential is AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (with AWS_SESSION_TOKEN, if any) from the environment or, without them,
the EC2 instance role from the instance metadata service (IMDSv2). The role needs only
s3:PutObject on hosts/<host-id>/* of the store. A container reaches the metadata service
when the instance's hop limit for it is 2, the default of current Ubuntu AMIs.

serve listens on PORT (8080) and answers "POST /<NAME>" with a URL for the host whose login is
in the header X-Gateway-Login. It checks no password: only the gateway may reach it, and the
gateway must set that header itself. A login has the form of the monitoring gateway,
"<tenant>|server_group=<group>;env=<env>", and its host ID is "<group>@<env>".
"""
import base64
import datetime
import hashlib
import hmac
import http.client
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# "@" is in neither part, so only logins that differ in the tenant alone share a host ID. They are one
# deployment: the gateway's server groups are unique across tenants, and a move to another tenant adds a login.
LOGIN = re.compile(r"[\w.-]{1,64}\|server_group=([\w.-]{1,128});env=([\w.-]{1,64})", re.ASCII)
ARCHIVE = re.compile(r"\d{8}T\d{6}Z\.tar\.gz", re.ASCII)
# The collector asks at the end of a run too, for the archive named at its start.
OLDEST, NEWEST = datetime.timedelta(hours=-12), datetime.timedelta(hours=1)
IMDS = "http://169.254.169.254/latest"


def instance_role():
    """(key id, secret, session token, role name) of the EC2 instance role, or None."""
    try:
        request = urllib.request.Request(f"{IMDS}/api/token", method="PUT",
                                         headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"})
        headers = {"X-aws-ec2-metadata-token": urllib.request.urlopen(request, timeout=2).read().decode()}

        def get(path):
            request = urllib.request.Request(f"{IMDS}/meta-data/iam/security-credentials/{path}", headers=headers)
            return urllib.request.urlopen(request, timeout=2).read().decode()

        role = get("").split()[0]
        data = json.loads(get(role))
        if data.get("Code", "Success") != "Success":
            return None
        return data["AccessKeyId"], data["SecretAccessKey"], data.get("Token"), role
    except (OSError, ValueError, IndexError, KeyError, urllib.error.URLError, http.client.HTTPException):
        return None


def credential():
    """(key id, secret, session token, description) from the environment or the instance role."""
    if os.environ.get("AWS_ACCESS_KEY_ID"):
        return (os.environ["AWS_ACCESS_KEY_ID"], os.environ.get("AWS_SECRET_ACCESS_KEY", ""),
                os.environ.get("AWS_SESSION_TOKEN") or None, "the access key from the environment")
    role = instance_role()
    return role[:3] + (f"the instance role {role[3]}",) if role else None


def presign(key, key_id, secret, token):
    bucket, region = os.environ["BUCKET"], os.environ["AWS_DEFAULT_REGION"]
    host = f"{bucket}.s3.{region}.amazonaws.com"
    moment = datetime.datetime.now(datetime.timezone.utc)
    amz_date, day = moment.strftime("%Y%m%dT%H%M%SZ"), moment.strftime("%Y%m%d")
    scope = f"{day}/{region}/s3/aws4_request"
    uri = "/" + urllib.parse.quote(key, safe="/~")
    params = {
        "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
        "X-Amz-Credential": f"{key_id}/{scope}",
        "X-Amz-Date": amz_date,
        "X-Amz-Expires": "900",
        "X-Amz-SignedHeaders": "host",
    }
    if token:
        params["X-Amz-Security-Token"] = token
    query = "&".join(f"{urllib.parse.quote(k, safe='')}={urllib.parse.quote(v, safe='')}"
                     for k, v in sorted(params.items()))
    request = "\n".join(["PUT", uri, query, f"host:{host}\n", "host", "UNSIGNED-PAYLOAD"])
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(request.encode()).hexdigest()])
    signing = ("AWS4" + secret).encode()
    for part in (day, region, "s3", "aws4_request"):
        signing = hmac.new(signing, part.encode(), hashlib.sha256).digest()
    signature = hmac.new(signing, to_sign.encode(), hashlib.sha256).hexdigest()
    return f"https://{host}{uri}?{query}&X-Amz-Signature={signature}"


def ask_gateway(name):
    """A pre-signed URL for the archive from the gateway."""
    login = f"{os.environ['GATEWAY_USER']}:{os.environ['GATEWAY_PASSWORD']}".encode()
    request = urllib.request.Request(f"{os.environ['GATEWAY_URL'].rstrip('/')}/{name}", method="POST",
                                     headers={"Authorization": "Basic " + base64.b64encode(login).decode()})
    try:
        url = urllib.request.urlopen(request, timeout=30).read().decode().strip()
    except (OSError, ValueError, http.client.HTTPException) as error:
        sys.exit(f"presign: the gateway gave no upload URL: {error}")
    if not url.startswith("https://"):
        sys.exit("presign: the gateway's answer is not an upload URL")
    return url


def host_of(login):
    """The host ID of a gateway login, or None."""
    match = LOGIN.fullmatch(login or "")
    return f"{match[1]}@{match[2]}" if match else None


def is_current(name):
    """Whether the archive's name has a time close to now: no host may overwrite old records or name future ones."""
    if not ARCHIVE.fullmatch(name):
        return False
    try:
        named = datetime.datetime.strptime(name, "%Y%m%dT%H%M%SZ.tar.gz").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return False
    return OLDEST <= named - datetime.datetime.now(datetime.timezone.utc) <= NEWEST


class Signer(BaseHTTPRequestHandler):
    def do_POST(self):
        host, name = host_of(self.headers.get("X-Gateway-Login")), self.path.rpartition("/")[2]
        valid = host and is_current(name)
        found = credential() if valid else None
        if found:
            status, body = 200, presign(f"hosts/{host}/runs/{name}", *found[:3])
        elif valid:
            status, body = 503, "no credential for the store"
        else:
            status, body = 400, "unknown form of login or archive name, or its time is not close to now"
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())
        print(f"signer: {status} {host} {name if status == 200 else ''}", flush=True)

    def log_message(self, *args):
        """do_POST logs each request itself, without anything the client could forge."""


def main(args):
    if args not in (["check"], ["serve"]) and not (len(args) == 2 and args[0] == "url"):
        sys.exit(__doc__)
    if os.environ.get("GATEWAY_URL") and args[0] != "serve":
        if not (os.environ.get("GATEWAY_USER") and os.environ.get("GATEWAY_PASSWORD")):
            sys.exit("presign: GATEWAY_USER or GATEWAY_PASSWORD is not set")
        print(f"{os.environ['GATEWAY_URL']} as {os.environ['GATEWAY_USER']}" if args[0] == "check"
              else ask_gateway(args[1]))
        return
    missing = [name for name in ("BUCKET", "AWS_DEFAULT_REGION") if not os.environ.get(name)]
    if missing:
        sys.exit(f"presign: no store: {' and '.join(missing)} not set")
    found = credential()
    if not found:
        sys.exit("presign: no credential: no AWS_ACCESS_KEY_ID and no EC2 instance role")
    if args[0] == "check":
        print(f"{os.environ['BUCKET']} with {found[3]}")
    elif args[0] == "serve":
        print(f"signer: {os.environ['BUCKET']} with {found[3]}", flush=True)
        ThreadingHTTPServer(("", int(os.environ.get("PORT") or 8080)), Signer).serve_forever()
    else:
        if not os.environ.get("HOST_ID"):
            sys.exit("presign: HOST_ID is not set")
        print(presign(f"hosts/{os.environ['HOST_ID']}/runs/{args[1]}", *found[:3]))


if __name__ == "__main__":
    main(sys.argv[1:])
