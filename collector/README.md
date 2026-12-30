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

## Installing it

Once on each host. The host needs Ubuntu or Debian on `amd64`, systemd and Docker, and you need root on it.
Where the deploy of a project installs the collector already, there is nothing to do.

**1. Get the login.** The collector uploads with the login that the host's logs use on our monitoring gateway.
A project that sends its logs there has it in its `.env`, as `LOKI_USER` and `LOKI_PASSWORD`. For any other host,
ask whoever sent you this page: `scripts/add_loki_target.sh SERVER_GROUP ENVIRONMENT` on the monitoring server
creates one.

**2. Download the installer.**

```bash
curl -fsSLo rt-security-collector.sh https://raw.githubusercontent.com/reef-technologies/rt-security/master/collector/rt-security-collector.sh
```

**3. Install it.** With the login in the `.env` of a project:

```bash
sudo bash rt-security-collector.sh install --login-file /root/domains/PROJECT/.env
```

Without such a file, first create the collector's own configuration:

```bash
sudo install -d -m 0700 /etc/rt-security-collector
sudo nano /etc/rt-security-collector/config
```

with these two lines, in single quotes as here:

```
LOKI_USER='rt|server_group=SERVER_GROUP;env=ENVIRONMENT'
LOKI_PASSWORD='PASSWORD'
```

and then install it:

```bash
sudo bash rt-security-collector.sh install
```

**4. Check it.** The first run starts at once and takes a few minutes. It worked when its last lines have the word
`uploaded`:

```bash
sudo journalctl -u rt-security-collector
```

That is all. From now on it runs every night and updates itself, and the next morning's scan has the host.

- **The login** is read from its file at each run, so a new password needs no action here, and the file has to
  stay. A file whose `LOKI_URL` names another server than `loki.reef.pl` is refused: its login is not for us.
- **To run it now** and see what it does: `sudo rt-security-collector run`.
- **To remove it:** `sudo rt-security-collector remove`.

`install` can run again at any time. It changes nothing where the collector works, also when another
project of the host installed it, so a project can call it in each deploy.

| Option of `install` | Line in the configuration | Meaning |
|---|---|---|
| `--login-file FILE` | `LOGIN_FILE` | The file with the login. The first one stays, as long as it has a login. |
| `--owner LOGIN` | `OWNER` | GitHub login of the person who answers for the host. It is part of the host record. |
| `--min-age-hours N` | `MIN_AGE_HOURS` | How old a release has to be, 24 by default. With 0 the host tests new releases for the others. |

The login decides the host's prefix in the store: `rt|server_group=rt_rat;env=prod` writes under
`hosts/rt_rat@prod/`. The tenant, here `rt`, is not part of it: a deployment that moves to another keeps
its prefix. The host needs no new secret, no host ID and no AWS account that the store knows. The machines
of one server group and environment can share a login: the central scan tells them apart by the ID of
their Docker. Production and staging each need one of their own, or they count as one host.

## How it runs and updates

Nothing runs all the time. A systemd timer starts [`rt-security-collector.sh`](rt-security-collector.sh)
once a day, between 00:00 and 03:00 UTC, and again an hour after a run that failed. Each run

1. asks the registry for the release that has the tag `1`,
2. takes it when it is signed and at least 24 hours old, and else the last one that worked. A newer release does
   not start this wait again: the host takes the one it has waited for, and then waits for the next,
3. runs it once, as `docker run --rm`,
4. runs the last one that worked, when a new release fails or takes longer than 3 hours.

A release that has worked replaces the script on the host with its own. So a release can also change how
it is run, and nobody has to visit the hosts. The host record tells what happened, in the line `update=`
(`current`, `updated`, `waiting`, `refused`, `failed` or `unreachable`), and when the release that ran was
built, in `collector_created=`.

The Docker socket is equivalent to root on the host, so the tag alone must not decide what runs there. The
host accepts an image only with a [Sigstore](https://docs.sigstore.dev/) signature of the workflow
`collector.yml` of this repository on `master`. `cosign` checks it, in a container that the script pins by
digest. An image that somebody else built is refused, also when the tag points to it. This does not stop a
bad change that is merged to `master`, nor a tag that somebody with write access to the package points back
to an earlier release of ours.

## Releasing

`.github/workflows/collector.yml` releases what is merged to `master` and changes this directory: it tests
and builds the image, signs it, checks the signature as a host does, and moves the tag `1`. The version is
`VERSION` and the number of the workflow run.

- **Every Monday** it builds the image again, for the fixes of the packages in it.
- **Dependabot** proposes new versions of the base image, Syft and the Docker CLI. `cosign` in
  `rt-security-collector.sh` is raised by hand, there and in the workflow.
- **To go back,** run the workflow by hand with the digest of an earlier signed release. Hosts take it with
  their next run, and no longer wait for the later one. Give them a day for that. Then fix or revert the
  change on `master`: the next build moves the tag again. A host that has not seen the tag go back still
  takes the release it waits for, a day before the one with the fix.
- **A change of `rt-security-collector.sh`** also raises `LAUNCHER` in it: `install` replaces the script on a
  host only by a newer one. That also repairs a host whose script no longer accepts any release. For the same
  reason a fault in the script needs a release with a higher number. Going back does not last where a project
  has the newer copy, as its next deploy installs it again.

The image is `ghcr.io/reef-technologies/rt-security-collector`: Syft, the Docker CLI and the scripts, on
Ubuntu 24.04, for `amd64` only so far.

## The container

`rt-security-collector.sh` gives the container the Docker socket and a few host paths, all read-only:

| Mount | For |
|---|---|
| `/var/lib/dpkg`, `/etc/os-release`, `/usr/lib/os-release` under `/hostpkg` | The SBOM of the host's packages; Syft catalogs only this directory. |
| `/etc/apt`, `/var/lib/apt` under `/host` | Pending updates, read with the host's own `apt` configuration and lists. |
| `/etc/systemd/system`, `/var/log` under `/host` | Whether automatic updates are enabled, and when they last ran. |
| `/run` under `/host` | Whether the host needs a reboot. |
| `/usr/local` under `/host` | AWS CLI v2 and its certificate bundle, which no package database lists. |

It asks the gateway for an upload URL with the login. The URL is valid for 15 minutes and for one archive.

Up to version 1.1.2 the container was a service in a project's Compose file, and ran all the time. That
still works: without `RUN_ONCE=1` it runs 5 to 10 minutes after it starts and then every 24 hours. It then
stays at the version in the Compose file. During a move both can run: with the same login they upload the
same record. It can also upload with a credential of the store instead of a login, from `HOST_ID`,
`BUCKET`, `AWS_DEFAULT_REGION` and `AWS_ACCESS_KEY_ID` with `AWS_SECRET_ACCESS_KEY`, or the role of the
EC2 instance. `rt-security-collector.sh` does not offer that.

`DRY_RUN=1` stops before the upload and leaves the archive in `/var/lib/rt-security-collector`.

## What it changes on the host

The script, its configuration, its state in `/var/lib/rt-security-collector`, two systemd units, and in
Docker a volume and the images of the collector and of `cosign`. It does not install packages, run `apt
update` or touch other images; Syft reads images through the Docker API. `remove` takes all of it away but
the image of `cosign`.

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
