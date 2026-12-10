# rt-security

Shared security tooling of Reef Technologies.
The repository is public so that repositories in every organisation can call its workflow.
It holds no data and no secrets.

## Advisory check

A reusable workflow for pull requests and pushes to the default branch:

1. Syft lists the dependencies declared in the repository's lockfiles and manifests
   (`uv.lock`, `requirements*.txt`, `package-lock.json`, GitHub Actions workflows and others),
   and Grype matches them against its vulnerability database.
2. gitleaks scans the new commits for secrets.
3. The policy step applies the repository's exceptions and turns the check red if it finds:
   - a vulnerability in CISA's Known Exploited Vulnerabilities catalogue, with or without a fix;
   - a critical or high severity vulnerability that has a fix;
   - a possible secret in the new commits.

On a pull request a vulnerability turns the check red only if the pull request adds it.
The check also scans the pull request's base commit, applying that commit's own `.vex/`,
and lists the vulnerabilities it finds there as warnings: the pull request did not add them.
Moving a package to another version that has the same vulnerability does not add it either.
A push to the default branch counts every vulnerability, so the branch shows the state of the project.

The check is advisory: it is not meant to be a required check and it does not gate deploys.
It needs no secrets and uploads nothing, so it also runs on pull requests opened by Dependabot and from forks.
The job summary lists each dependency that turned the check red, with the lowest version that fixes all its
vulnerabilities, followed by the full list of those vulnerabilities; other findings are only counted.
The most urgent findings, at most 10, are also shown as annotations.

### Use

Add `.github/workflows/security.yml`:

```yaml
name: Security

on:
  pull_request:
  push:
    branches: [master, main]

permissions:
  contents: read

jobs:
  advisory:
    uses: reef-technologies/rt-security/.github/workflows/advisory.yml@v1
```

Projects generated from `cookiecutter-rt-django` receive this file with a template update.

If an organisation allows only selected actions and reusable workflows,
add `reef-technologies/rt-security/.github/workflows/advisory.yml@*` to the allowed list.

### When the check is red

- **Vulnerable dependency:** upgrade to the version under "Upgrade to at least".
  Dependabot security updates often have a pull request ready.
  On a pull request, it is a vulnerability the pull request adds, for example with a new dependency.
- **Possible secret:** if it is real, treat it as leaked. Rotate it first, then remove it from the code.
  Deleting the commit is not enough; it stays reachable on GitHub.
- **False positive or accepted risk in a dependency:** add an exception to `.vex/`, as described below.
- **False positive for a secret:** add the fingerprint from the job summary to `.gitleaksignore`,
  or end the line with a `gitleaks:allow` comment.

### Exceptions

Exceptions live in the repository, as [OpenVEX](https://github.com/openvex/spec) documents:
any `*.json` file under `.vex/`, subdirectories included.
They are reviewed in pull requests like any other change.
Later, the central scan of running hosts will apply the same files to the images built from the repository.

Each statement needs:

- `vulnerability.name`: the GHSA or the CVE identifier. Either one also covers the same vulnerability
  reported under the other; `aliases` may list more identifiers.
- `products`: the package URL of the affected package, as shown in the Package URL column of the job summary.
  A package URL without a version, such as `pkg:pypi/pyyaml`, covers every version.
- `status`, with the reason that status requires:

  | Status | When | Reason |
  |---|---|---|
  | `not_affected` | The vulnerable code is not present, not used or mitigated. | `justification`, one of the five labels OpenVEX defines, or `impact_statement`; ideally both. |
  | `fixed` | The fix is in place but the scanner cannot see it, for example a backported patch. | `status_notes`, saying where the fix is. |
  | `affected` | The vulnerability applies and the risk is accepted until a date. | `action_statement`: why, and what happens next. |

  A statement with the status `under_investigation` hides nothing.
- `expires`: a date in `YYYY-MM-DD` format, at most 90 days after the statement's `last_updated` or `timestamp`
  (taken from the document when the statement has neither). The exception applies through that day;
  after it, the vulnerability counts again. To renew an exception, update `expires` and `last_updated`
  in a pull request.

`expires` is our addition: OpenVEX has no expiry date, and tools that do not know the field ignore it.
The document itself needs the fields OpenVEX requires: `@context`, `@id`, `author`, `timestamp` and `version`.

Example, `.vex/pyyaml.json`:

```json
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://github.com/reef-technologies/example/blob/master/.vex/pyyaml.json",
  "author": "Example team",
  "timestamp": "2026-12-10T09:00:00Z",
  "version": 1,
  "statements": [
    {
      "vulnerability": {"name": "CVE-2020-1747"},
      "products": [{"@id": "pkg:pypi/pyyaml@5.3"}],
      "status": "affected",
      "action_statement": "Only trusted configuration is loaded; upgrade with the next release.",
      "expires": "2027-01-31"
    },
    {
      "vulnerability": {"name": "GHSA-8q59-q68h-6hv4"},
      "products": [{"@id": "pkg:pypi/pyyaml"}],
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path",
      "impact_statement": "The code calls yaml.safe_load only.",
      "expires": "2027-01-31"
    }
  ]
}
```

The job summary lists every statement: what it hides, or why it is not applied.
A statement that is incomplete or expired gets a warning, and the vulnerability it was meant to hide counts again.
A file that is not valid JSON or not an OpenVEX document turns the check red.
A statement about a package the check cannot see, such as a Debian package of the base image,
shows "No match in this scan".

The check does not read `.grype.yaml`: Grype runs outside the repository, so the exceptions in `.vex/`
are the only ones.

### Versions

Callers reference the `v1` tag.
It is moved to a new release only after that release has passed on a test repository.
A caller that wants to review every change can reference a commit instead.

- `v1.1.0`: on a pull request, only vulnerabilities that the pull request adds turn the check red.
- `v1.0.0`: first release.

Syft, Grype and gitleaks are installed at fixed versions, and their archives are verified against checksums
recorded in the workflow. The vulnerability database is downloaded fresh on every run.

## Host collector

`collector/collector.sh` runs on a host once a day. It writes a host record and the SBOMs of the running images
into one archive and uploads it as `hosts/<host-id>/runs/<time>.tar.gz` to the store, a private bucket.
It holds no policy, no vulnerability database and no scanner: Syft runs in a container pinned by digest.

The host record has the OS release, the running and the installed kernels, whether a reboot is required,
the upgradable packages as `apt` lists them, the state of `unattended-upgrades`, and every running container
with its Compose project, image, labels and the deployed commit (`DEPLOY_SHA`) where the image has one.
It reads nothing else from the containers' or the images' environment.
An image's SBOM is uploaded again only after 7 days; the central scan looks 8 days back for it.

It changes nothing on the host except its work directory and the Syft image, and it needs the Docker socket,
which is equivalent to root on the host.

Install, as root on the host, from a copy of `collector/`:

1. Create `/etc/rt-security-collector/env`, owned by root with mode 600, with `HOST_ID`, `SYFT_IMAGE`, `BUCKET`,
   `AWS_DEFAULT_REGION` and the host's credential (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`).
   The credential may only write under `hosts/<host-id>/`; the collector signs its upload with it.
2. Run `./install.sh`. It installs the script and a daily systemd timer. `./install.sh remove` undoes it.

Run once without installing, for example over SSH, by giving it `PUT_URL`: a pre-signed URL made elsewhere.
The host then gets no credential at all.

## Central scan

`scan/central_scan.py` runs daily from `rt-security-state`. For every host whose newest record is at most
48 hours old, it scans the host's packages and the SBOMs of the images it runs with Grype and applies
exceptions with the advisory check's own policy code, which it loads from `.github/workflows/advisory.yml`.

- **Exceptions:** an image takes the `.vex/` of the repository its Compose project comes from, read from that
  repository's default branch; host packages take `vex/<host-id>/` of `rt-security-state`; every asset takes
  `vex/global/`.
- **Classes:** A for a known exploited vulnerability or a critical one with a fix, B for a high one with a fix,
  C for any other with a fix and for a security update that `apt` has pending, D for the rest.
- **Kernel:** one finding per host, from the modules package of the running kernel; Grype repeats every kernel
  vulnerability for each installed kernel package, so the others are left out of the scan.
- **Where the fix is:** an image's `org.opencontainers.image.source` and `org.opencontainers.image.revision`
  labels, or `DEPLOY_SHA`, name the repository and the commit it was built from. A package that the lockfiles
  of that commit have at the same version is a dependency, which the default branch has either fixed without
  a deploy or not fixed yet. Anything else in an image of ours, a package of the base image, a copy vendored
  inside another package or a downloaded binary, needs a rebuild with `--pull`, and a third-party image needs
  a new pin. Without the commit only the default branch can tell, so a fix that is merged but not deployed is
  not told from a missing one.
- **State:** a finding keeps the date it was first seen, also through upgrades that do not fix it. It closes
  when a fresh record of its host no longer has it, and freezes while its host is silent.

It writes `current.json`, `state.json` and `summary.md`. The asset map, `assets.json`, names the owners and the
repository of each Compose project.

## Development

The tests extract the steps of the workflow and run them.

- `python3 tests/test_policy.py` tests the policy step, exceptions included, on synthetic scan results.
- `python3 tests/test_secret_scan.py` runs the secret scan step on throwaway repositories. It needs `gitleaks` on `PATH`.
- `python3 tests/test_dependency_scan.py` runs the dependency scan and the policy on a repository that pins
  a vulnerable PyYAML, and on pull requests that add PyYAML or leave it as it was.
  It needs `syft` and `grype` on `PATH` and downloads the vulnerability database
  unless `GRYPE_DB_CACHE_DIR` points at one.
- `python3 tests/test_central_scan.py` runs the central scan on synthetic collector archives, with stand-ins
  for Grype and Syft.
- The Self-test workflow runs them all with the scanners at the pinned versions, and the advisory check
  on this repository.
