# Host collector

The collector of the vulnerability scanning (RT-135). Once a day it records what runs on a
host and uploads it to the SBOM store:

- the host record: OS release, running and installed kernel, whether a reboot is needed,
  pending `apt` updates, the state of automatic updates, and every running container with
  its image;
- an SBOM of the host's package database;
- an SBOM of every running image that it has not uploaded in the last 7 days.

A container can run an image that Docker no longer has under the container's image ID. With Docker's
containerd image store that happens after every build that changes nothing. The collector then finds
the image through its tag, when the tag still has the same content. Otherwise there is no SBOM, and
`timings.tsv` says `image-gone`.

The SBOMs are Syft's JSON without the lists of files each package owns and without the image's
configuration. On a host those lists are over 90 % of the SBOM. The configuration has the image's
environment and build arguments, where a secret may be. Grype finds the same vulnerabilities
without them. A day's
upload from a host is then a few hundred KB, more when it carries image SBOMs.

It holds no policy, no vulnerability database and no secrets of its own. The central scan,
in the private `rt-security-state`, matches the SBOMs against the vulnerability database.
This directory is public because every host pulls the image from here.

## Image

`ghcr.io/reef-technologies/rt-security-collector:<version>`, built from this directory by
`.github/workflows/collector.yml` when a `collector-v<version>` tag is pushed. It contains
Syft, the Docker CLI and the two scripts, on Ubuntu 24.04, for `amd64` only so far.

## Running it

It runs as a Compose service next to the project's containers:

- **Template projects**, both deployment types, carry the service in their compose files and
  receive it with the template. On `direct` hosts it starts with the next deploy; on `aws`
  hosts with the next instance refresh.
- **Other hosts** run `docker-compose.yml` from this directory on its own.

[`docker-compose.yml`](docker-compose.yml) is the reference service definition. The
container needs the Docker socket and reads a few host paths, all read-only:

| Mount | For |
|---|---|
| `/var/lib/dpkg`, `/etc/os-release`, `/usr/lib/os-release` under `/hostpkg` | The SBOM of the host's packages; Syft catalogs only this directory. |
| `/etc/apt`, `/var/lib/apt` under `/host` | Pending updates, read with the host's own `apt` configuration and lists. |
| `/etc/systemd/system`, `/var/log` under `/host` | Whether automatic updates are enabled, and when they last ran. |
| `/run` under `/host` | Whether the host needs a reboot. |
| `/usr/local` under `/host` | AWS CLI v2 and its certificate bundle, which no package database lists. |

It runs first 5 to 10 minutes after the container starts, so a deploy has started the project's
containers by then, and then every 24 hours; after a failed run it tries again in an hour. One
collector per host is enough. A second one, of another project on the host, does no harm to the
first: with the same login or host ID it uploads the same record again, and with another one the
host appears twice in the store.

Pin the image by digest where a host runs it: a tag can be moved, and the Docker socket is
equivalent to root on the host. The publishing workflow prints the digest in its summary.

## Configuration

The collector uploads in one of two ways:

- **With the host's login on the monitoring gateway,** the one its logs already use. The gateway
  answers with a URL that is valid for 15 minutes and for one archive, and the login decides the
  host's prefix in the store: `rt|server_group=rt_rat;env=prod` writes under `hosts/rt_rat@prod/`.
  The tenant, here `rt`, is not part of it: a deployment that moves to another keeps its prefix.
  The host needs no new secret, no host ID and no AWS account that the store knows. The machines of
  one server group and environment can share a login: the central scan tells them apart by the ID of
  their Docker. Production and staging each need one of their own, or they count as one host.
- **With a credential of the store,** for a host without such a login.

| Compose variable | Collector variable | Value |
|---|---|---|
| `RT_SECURITY_GATEWAY_URL` | `GATEWAY_URL` | Where the gateway gives out upload URLs. When it is set, the variables of the store are not used. |
| `RT_SECURITY_GATEWAY_USER`, `RT_SECURITY_GATEWAY_PASSWORD` | `GATEWAY_USER`, `GATEWAY_PASSWORD` | The host's login on the gateway. |
| `RT_SECURITY_HOST_ID` | `HOST_ID` | The host's CADM name; for an `aws` deployment, its name, such as `project-prod`. Its prefix in the store. |
| `RT_SECURITY_BUCKET` | `BUCKET` | The store's bucket. |
| `RT_SECURITY_REGION` | `AWS_DEFAULT_REGION` | The bucket's region. |
| `RT_SECURITY_ACCESS_KEY_ID`, `RT_SECURITY_SECRET_ACCESS_KEY` | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | A credential that can only write under `hosts/<host-id>/`. Not needed on an EC2 instance whose role can. |

An EC2 instance role needs `s3:PutObject` on `hosts/<host-id>/*` of the store, and the collector
reads its temporary credential from the instance metadata service (IMDSv2). A container reaches
that service when the instance's hop limit is 2, the default of current Ubuntu AMIs. From another
AWS account than the store's it also needs a bucket policy there.

Without a gateway login, or a host ID, a store and a credential, the collector stays idle and says
so in its log, so a project can take the template change before its host is set up. It looks every
hour whether the EC2 instance has got a role by then.

For a test, `RUN_ONCE=1` runs it once and exits, and `DRY_RUN=1` stops before the upload
and leaves the archive in `/var/lib/rt-security-collector`.

## What it changes on the host

Nothing outside its container and its volume. It does not install packages, run `apt
update` or touch Docker's images; Syft reads images through the Docker API.

## The signer behind the gateway

`presign.py serve`, in the same image, signs the URLs. It runs next to the gateway, with the only
credential that may write under `hosts/` of the store, and checks no password: the gateway does,
and then names the login in `X-Gateway-Login`. Only the gateway may reach its port. It signs only
names of archives from the last 12 hours, so a host whose clock is wrong cannot upload.

```yaml
  rt-security-signer:
    image: ghcr.io/reef-technologies/rt-security-collector:1.1.2
    entrypoint: ["python3", "/usr/local/bin/presign.py", "serve"]
    init: true
    restart: unless-stopped
    environment:
      - BUCKET=${RT_SECURITY_BUCKET}
      - AWS_DEFAULT_REGION=${RT_SECURITY_REGION}
      - AWS_ACCESS_KEY_ID=${RT_SECURITY_ACCESS_KEY_ID}
      - AWS_SECRET_ACCESS_KEY=${RT_SECURITY_SECRET_ACCESS_KEY}
```

```nginx
    location /rt-security/upload-url/ {
        limit_except POST { deny all; }
        auth_basic "Restricted access";
        auth_basic_user_file /etc/nginx/.htpasswd;

        proxy_set_header Authorization "";
        proxy_set_header X-Gateway-Login $remote_user;

        # A variable, so that nginx starts while the signer is down: it resolves a literal name once,
        # at startup, and refuses to start without an answer. 127.0.0.11 is Docker's DNS.
        resolver 127.0.0.11 valid=10s ipv6=off;
        set $rt_security_signer http://rt-security-signer:8080;
        proxy_pass $rt_security_signer;
    }
```
