#!/usr/bin/env python3
"""Pre-signed S3 PUT URLs for the collector's upload (SigV4 query-string authentication).

  presign.py check      exit 0 when the store and a credential are known, and name the credential
  presign.py url KEY    print a pre-signed PUT URL for KEY in BUCKET, valid for 15 minutes

The store is BUCKET in AWS_DEFAULT_REGION. The credential is AWS_ACCESS_KEY_ID and
AWS_SECRET_ACCESS_KEY (with AWS_SESSION_TOKEN, if any) from the environment or, without them,
the EC2 instance role from the instance metadata service (IMDSv2). The role needs only
s3:PutObject on hosts/<host-id>/* of the store. A container reaches the metadata service
when the instance's hop limit for it is 2, the default of current Ubuntu AMIs.
"""
import datetime
import hashlib
import hmac
import http.client
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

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


def main(args):
    if args not in (["check"],) and not (len(args) == 2 and args[0] == "url"):
        sys.exit(__doc__)
    missing = [name for name in ("BUCKET", "AWS_DEFAULT_REGION") if not os.environ.get(name)]
    if missing:
        sys.exit(f"presign: no store: {' and '.join(missing)} not set")
    found = credential()
    if not found:
        sys.exit("presign: no credential: no AWS_ACCESS_KEY_ID and no EC2 instance role")
    if args[0] == "check":
        print(f"{os.environ['BUCKET']} with {found[3]}")
    else:
        print(presign(args[1], *found[:3]))


if __name__ == "__main__":
    main(sys.argv[1:])
