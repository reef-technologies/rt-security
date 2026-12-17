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
The check also scans the commit of the base branch that GitHub merged the pull request with, applying
that commit's own `.vex/`,
and lists the vulnerabilities it finds there as warnings: the pull request did not add them.
Moving a package to another version that has the same vulnerability does not add it either,
and neither does another copy of it in a second lockfile.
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
The central scan of running hosts applies the same files to the images of the project.

Each statement needs:

- `vulnerability.name`: the GHSA or the CVE identifier. Either one also covers the same vulnerability
  reported under the other; `aliases` may list more identifiers.
- `products`: the package URL of the affected package, as shown in the Package URL column of the job summary.
  A package URL without a version, such as `pkg:pypi/pyyaml`, covers every version.
  A package that counts only in one image is a subcomponent of that image:
  `{"@id": "pkg:oci/postgres?repository_url=docker.io/library/postgres", "subcomponents": [{"@id": "pkg:golang/stdlib@1.24.6"}]}`.
  Such a statement covers the package in running containers of that image. It hides nothing in this check, whose
  lockfiles belong to no image.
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

The check does not read the repository's `.grype.yaml`, `.syft.yaml` or `.gitleaks.toml`, and `.gitattributes`
hides no file from the secret scan. The exceptions in `.vex/` are the only ones for dependencies, and
`.gitleaksignore` and `gitleaks:allow` the only ones for secrets.

Call it on `pull_request`, not on `pull_request_target`: that event checks out the base branch, so the check
refuses it.

### Versions

Callers reference the `v1` tag.
It is moved to a new release only after that release has passed on a test repository.
A caller that wants to review every change can reference a commit instead.

- `v1.1.1`: files in the repository can no longer switch the check off: a `.syft.yaml`, a `.gitleaks.toml`,
  a `.gitattributes`, or a Python module named like one that the policy imports. A pull request is compared
  with the commit it was merged with, also when the base branch has moved on. Secrets added while resolving a
  merge conflict are found. The suggested upgrade fixes every vulnerability on its release line. The check
  refuses `pull_request_target`.
- `v1.1.0`: on a pull request, only vulnerabilities that the pull request adds turn the check red.
- `v1.0.0`: first release.

Syft, Grype and gitleaks are installed at fixed versions, and their archives are verified against checksums
recorded in the workflow. The vulnerability database is downloaded fresh on every run.

## Development

The tests extract the steps of the workflow and run them.

- `python3 tests/test_policy.py` tests the policy step, exceptions included, on synthetic scan results.
- `python3 tests/test_secret_scan.py` runs the secret scan step on throwaway repositories. It needs `gitleaks` on `PATH`.
- `python3 tests/test_dependency_scan.py` runs the dependency scan and the policy on a repository that pins
  a vulnerable PyYAML, and on pull requests that add PyYAML or leave it as it was.
  It needs `syft` and `grype` on `PATH` and downloads the vulnerability database
  unless `GRYPE_DB_CACHE_DIR` points at one.
- The Self-test workflow runs all three with the scanners at the pinned versions, and the advisory check
  on this repository.
