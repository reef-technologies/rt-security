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
3. The policy step turns the check red if it finds:
   - a vulnerability in CISA's Known Exploited Vulnerabilities catalogue, with or without a fix;
   - a critical or high severity vulnerability that has a fix;
   - a possible secret in the new commits.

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

- **Vulnerable dependency:** upgrade to a version listed under "Fixed in".
  Dependabot security updates often have a pull request ready.
- **Possible secret:** if it is real, treat it as leaked. Rotate it first, then remove it from the code.
  Deleting the commit is not enough; it stays reachable on GitHub.
- **False positive:**
  - for a secret, add its fingerprint from the job summary to `.gitleaksignore`,
    or end the line with a `gitleaks:allow` comment;
  - for a vulnerability, add an ignore rule with a reason to `.grype.yaml` in the repository root.
    The job summary reports how many matches were ignored.

### Versions

Callers reference the `v1` tag.
It is moved to a new release only after that release has passed on a test repository.
A caller that wants to review every change can reference a commit instead.

Syft, Grype and gitleaks are installed at fixed versions, and their archives are verified against checksums
recorded in the workflow. The vulnerability database is downloaded fresh on every run.

## Development

- `python3 tests/test_policy.py` tests the policy step, which is embedded in the workflow.
- The Self-test workflow runs these tests and the advisory check on this repository.
