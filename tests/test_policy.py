"""Tests for the policy step of .github/workflows/advisory.yml.

The policy is embedded in the workflow so that the workflow is self-contained.
These tests extract it and run it on synthetic scan results and exceptions.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from workflow import extract_policy

POLICY = extract_policy()
SBOM = {"artifacts": [{"name": "example", "version": "1.0.0", "locations": [{"path": "/uv.lock"}]}]}
# Low-entropy placeholder, so that gitleaks does not flag this file itself.
SECRET = "zzzzzzzzzzzzzzzz"
TODAY = datetime.now(timezone.utc).date()
ACTION = "Upgrade blocked until the next release; the endpoint is internal."


def day(offset):
    return (TODAY + timedelta(days=offset)).isoformat()


def match(vuln_id="GHSA-aaaa-bbbb-cccc", cve="CVE-2026-0001", severity="High", fix_state="fixed",
          versions=("2.0.0",), kev=False, related_kev=False, name="example", version="1.0.0", path="/uv.lock"):
    vulnerability = {
        "id": vuln_id,
        "severity": severity,
        "dataSource": f"https://example.org/{vuln_id}",
        "fix": {"state": fix_state, "versions": list(versions)},
    }
    if kev:
        vulnerability["knownExploited"] = [{"cve": cve}]
    related = {"id": cve}
    if related_kev:
        related["knownExploited"] = [{"cve": cve}]
    return {
        "vulnerability": vulnerability,
        "relatedVulnerabilities": [related],
        "artifact": {"name": name, "version": version, "purl": f"pkg:pypi/{name}@{version}",
                     "locations": [{"path": path}]},
    }


def leak(rule="generic-api-key", path="config.py", line=3):
    return {
        "RuleID": rule,
        "File": path,
        "StartLine": line,
        "Commit": "0123456789abcdef0123456789abcdef01234567",
        "Secret": SECRET,
        "Match": f"token = {SECRET}",
        "Fingerprint": f"0123456789abcdef0123456789abcdef01234567:{path}:{rule}:{line}",
    }


def statement(vulnerability="CVE-2026-0001", purl="pkg:pypi/example@1.0.0", status="affected",
              expires=30, timestamp=0, **fields):
    """An OpenVEX statement; expires and timestamp are days from today, or expires is used as given."""
    result = {
        "vulnerability": {"name": vulnerability},
        "products": [{"@id": purl}],
        "status": status,
        "timestamp": f"{day(timestamp)}T09:00:00Z",
    }
    if status == "affected":
        result["action_statement"] = ACTION
    if expires is not None:
        result["expires"] = expires if isinstance(expires, str) else day(expires)
    result.update(fields)
    return result


def document(*statements):
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.org/vex/test",
        "author": "Test",
        "timestamp": f"{day(0)}T09:00:00Z",
        "version": 1,
        "statements": list(statements),
    }


class PolicyTestCase(unittest.TestCase):
    def run_policy(self, grype=None, sbom=SBOM, leaks=(), vex=None, grype_yaml=False,
                   event=None, base_grype=None, base_vex=None):
        """Run the policy; vex and base_vex map file names under .vex/ to documents or raw text.

        base_grype and base_vex stand for the scan of a pull request's base commit.
        """
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "advisory"
            out.mkdir()
            for name, data in (("sbom.json", sbom), ("grype.json", grype), ("gitleaks.json", leaks),
                               ("base-grype.json", base_grype)):
                if data is not None:
                    (out / name).write_text(json.dumps(list(data) if name == "gitleaks.json" else data))
            (out / "gitleaks-scope.txt").write_text("commits aaaaaaaaaaaa..bbbbbbbbbbbb")
            root, base = Path(tmp) / "repo", Path(tmp) / "base"
            for directory, files in ((root, vex), (base, base_vex)):
                (directory / ".vex").mkdir(parents=True)
                for name, content in (files or {}).items():
                    path = directory / ".vex" / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(content if isinstance(content, str) else json.dumps(content))
            if grype_yaml:
                (root / ".grype.yaml").write_text("ignore: []\n")
            summary = Path(tmp) / "summary.md"
            env = {key: value for key, value in os.environ.items() if key != "EVENT_NAME"}
            env["GITHUB_STEP_SUMMARY"] = str(summary)
            if event:
                env["EVENT_NAME"] = event
            result = subprocess.run(
                [sys.executable, "-", str(out), str(root), str(base)],
                input=POLICY,
                text=True,
                capture_output=True,
                env=env,
                check=False,
            )
            self.assertEqual(result.stderr, "")
            return result.returncode, result.stdout, summary.read_text() if summary.exists() else ""


class PolicyTest(PolicyTestCase):
    def test_nothing_to_fix(self):
        grype = {"matches": [
            match(severity="Medium"),
            match(vuln_id="GHSA-2", cve="CVE-2026-0002", severity="High", fix_state="not-fixed", versions=()),
        ]}
        code, stdout, summary = self.run_policy(grype)
        self.assertEqual(code, 0)
        self.assertIn("nothing to fix", summary)
        self.assertIn("1 package from `uv.lock`", summary)
        self.assertIn("high 1, medium 1 (1 with a fix)", summary)
        self.assertIn("No secrets found in commits aaaaaaaaaaaa..bbbbbbbbbbbb.", summary)
        self.assertNotIn("<details>", summary)
        self.assertNotIn("#### Exceptions", summary)
        self.assertNotIn("::", stdout)

    def test_fixable_high_turns_red(self):
        code, stdout, summary = self.run_policy({"matches": [match()]})
        self.assertEqual(code, 1)
        self.assertIn("- 1 vulnerability in 1 dependency", summary)
        self.assertIn("| example | 1.0.0 | 0 | 1 | 0 | 2.0.0 | `uv.lock` |", summary)
        self.assertIn("<details><summary>All 1 vulnerability</summary>", summary)
        self.assertIn("| example | 1.0.0 | [GHSA-aaaa-bbbb-cccc](https://example.org/GHSA-aaaa-bbbb-cccc) (CVE-2026-0001)"
                      " | High | no | 2.0.0 | `pkg:pypi/example@1.0.0` |", summary)
        self.assertIn("::error file=uv.lock,title=example 1.0.0::1 vulnerability (1 high). Upgrade to at least 2.0.0."
                      " See the job summary.", stdout)

    def test_known_exploited_without_fix_turns_red(self):
        grype = {"matches": [match(severity="Medium", fix_state="not-fixed", versions=(), related_kev=True)]}
        code, stdout, summary = self.run_policy(grype)
        self.assertEqual(code, 1)
        self.assertIn("| example | 1.0.0 | 0 | 0 | 1 | no fix yet | `uv.lock` |", summary)
        self.assertIn("1 vulnerability (1 medium), 1 known exploited. No fix yet.", stdout)

    def test_same_cve_from_two_sources_is_one_finding(self):
        grype = {"matches": [
            match(vuln_id="GHSA-aaaa-bbbb-cccc", severity="High", versions=("4.2.17",)),
            match(vuln_id="CVE-2026-0001", severity="Critical", versions=("5.0.10", "4.2.17")),
        ]}
        code, _, summary = self.run_policy(grype)
        self.assertEqual(code, 1)
        self.assertIn("- 1 vulnerability in 1 dependency", summary)
        self.assertIn("| example | 1.0.0 | 1 | 0 | 0 | 4.2.17 |", summary)
        self.assertIn("(CVE-2026-0001) | Critical | no | 4.2.17, 5.0.10 |", summary)

    def test_upgrade_target_stays_on_the_current_release_line(self):
        grype = {"matches": [
            match(vuln_id="GHSA-1", cve="CVE-2026-0001", version="5.1.2", versions=("4.2.17", "5.0.10", "5.1.4")),
            match(vuln_id="GHSA-2", cve="CVE-2026-0002", version="5.1.2", versions=("5.1.6",)),
            match(vuln_id="GHSA-3", cve="CVE-2026-0003", version="5.1.2", severity="Medium", fix_state="not-fixed",
                  versions=(), kev=True),
        ]}
        code, stdout, summary = self.run_policy(grype)
        self.assertEqual(code, 1)
        self.assertIn("| example | 5.1.2 | 0 | 2 | 1 | 5.1.6 (1 without a fix) |", summary)
        self.assertIn("Upgrade to at least 5.1.6. 1 of them has no fix yet.", stdout)

    def test_upgrade_target_fixes_every_vulnerability_on_its_release_line(self):
        # 2.0.4 is above 1.8.9, but the first one is fixed in 2.0.7 on that line.
        grype = {"matches": [
            match(vuln_id="GHSA-1", cve="CVE-2026-0001", version="1.8.2", versions=("1.8.9", "2.0.7")),
            match(vuln_id="GHSA-2", cve="CVE-2026-0002", version="1.8.2", versions=("2.0.4",)),
            match(name="other", vuln_id="GHSA-3", cve="CVE-2026-0003", version="4.2.1", versions=("4.2.16", "5.0.9")),
            match(name="other", vuln_id="GHSA-4", cve="CVE-2026-0004", version="4.2.1", versions=("4.2.20", "5.0.12")),
        ]}
        _, _, summary = self.run_policy(grype)
        self.assertIn("| example | 1.8.2 | 0 | 2 | 0 | 2.0.7 |", summary)
        self.assertIn("| other | 4.2.1 | 0 | 2 | 0 | 4.2.20 |", summary)

    def test_upgrade_target_prefers_final_releases(self):
        grype = {"matches": [
            match(name="alpha", vuln_id="GHSA-1", cve="CVE-2026-0001", versions=("2.0.0rc1", "2.0.0")),
            match(name="beta", vuln_id="GHSA-2", cve="CVE-2026-0002", versions=("3.0.0rc1",)),
            match(name="gamma", vuln_id="GHSA-3", cve="CVE-2026-0003", version="5.2", versions=("5.2.0", "5.2.8")),
        ]}
        _, _, summary = self.run_policy(grype)
        self.assertIn("| alpha | 1.0.0 | 0 | 1 | 0 | 2.0.0 |", summary)
        self.assertIn("| beta | 1.0.0 | 0 | 1 | 0 | 3.0.0rc1 |", summary)
        self.assertIn("| gamma | 5.2 | 0 | 1 | 0 | 5.2.8 |", summary)
        self.assertIn("| alpha | 1.0.0 | [GHSA-1](https://example.org/GHSA-1) (CVE-2026-0001) | High | no | 2.0.0rc1, 2.0.0 |",
                      summary)

    def test_known_exploited_comes_first(self):
        grype = {"matches": [
            match(name="alpha", vuln_id="GHSA-critical", cve="CVE-2026-0001", severity="Critical"),
            match(name="zeta", vuln_id="GHSA-kev", cve="CVE-2026-0002", severity="Low", kev=True),
            match(name="zeta", vuln_id="GHSA-high", cve="CVE-2026-0003", severity="High"),
        ]}
        _, stdout, summary = self.run_policy(grype)
        self.assertLess(summary.index("| zeta |"), summary.index("| alpha |"))
        self.assertLess(summary.index("GHSA-kev"), summary.index("GHSA-high"))
        self.assertLess(summary.index("GHSA-high"), summary.index("GHSA-critical"))
        self.assertLess(stdout.index("title=zeta"), stdout.index("title=alpha"))

    def test_one_annotation_per_dependency_and_file(self):
        grype = {"matches": [
            match(vuln_id="GHSA-1", cve="CVE-2026-0001", severity="Critical"),
            match(vuln_id="GHSA-2", cve="CVE-2026-0002"),
            match(vuln_id="GHSA-3", cve="CVE-2026-0003"),
            match(vuln_id="GHSA-3", cve="CVE-2026-0003", path="/backend/requirements.txt"),
        ]}
        code, stdout, summary = self.run_policy(grype)
        self.assertEqual(code, 1)
        self.assertIn("- 3 vulnerabilities in 1 dependency", summary)
        self.assertIn("`backend/requirements.txt`, `uv.lock`", summary)
        self.assertEqual(stdout.count("::error"), 2)
        self.assertIn("title=example 1.0.0::3 vulnerabilities (1 critical, 2 high).", stdout)

    def test_annotations_are_capped_and_secrets_come_first(self):
        grype = {"matches": [match(name=f"package{i:02}", vuln_id=f"GHSA-{i}", cve=f"CVE-2026-{i:04}")
                             for i in range(12)]}
        code, stdout, summary = self.run_policy(grype, leaks=[leak()])
        self.assertEqual(code, 1)
        errors = [line for line in stdout.splitlines() if line.startswith("::error")]
        self.assertEqual(len(errors), 10)
        self.assertIn("Possible secret", errors[0])
        self.assertIn("::warning title=More findings::3 more annotations were left out.", stdout)
        self.assertIn("- 12 vulnerabilities in 12 dependencies", summary)

    def test_path_of_a_secret_in_a_merge_commit(self):
        _, stdout, summary = self.run_policy({"matches": []}, leaks=[leak(path="b/settings.py")])
        self.assertIn("::error file=settings.py,line=3,", stdout)
        self.assertIn("| generic-api-key | settings.py | 3 |", summary)
        # As gitleaks computes it, so that it works in .gitleaksignore.
        self.assertIn(":b/settings.py:generic-api-key:3 |", summary)

    def test_secret_turns_red_without_printing_it(self):
        code, stdout, summary = self.run_policy({"matches": []}, leaks=[leak()])
        self.assertEqual(code, 1)
        self.assertIn("1 possible secret in new commits", summary)
        self.assertIn(":config.py:generic-api-key:3", summary)
        self.assertIn("::error file=config.py,line=3,title=Possible secret (generic-api-key)::", stdout)
        self.assertNotIn(SECRET, stdout + summary)

    def test_missing_results_turn_red(self):
        code, _, summary = self.run_policy(grype=None, sbom=None, leaks=None)
        self.assertEqual(code, 1)
        self.assertIn("the dependency scan did not finish", summary)
        self.assertIn("the secret scan did not finish", summary)

    def test_built_in_ignore_rules_are_reported(self):
        code, _, summary = self.run_policy({"matches": [], "ignoredMatches": [match()]})
        self.assertEqual(code, 0)
        self.assertIn("1 vulnerability is ignored by Grype's built-in rules.", summary)

    def test_ignoring_one_identifier_hides_the_duplicate(self):
        # A built-in rule ignores the GHSA record; Grype still reports the NVD record of the same CVE.
        grype = {"matches": [match(vuln_id="CVE-2026-0001", severity="Critical")],
                 "ignoredMatches": [match(vuln_id="GHSA-aaaa-bbbb-cccc")]}
        code, _, summary = self.run_policy(grype)
        self.assertEqual(code, 0)
        self.assertIn("nothing to fix", summary)
        self.assertIn("1 vulnerability is ignored", summary)
        self.assertNotIn("Other findings", summary)

    def test_empty_repository(self):
        code, _, summary = self.run_policy({"matches": []}, sbom={"artifacts": []})
        self.assertEqual(code, 0)
        self.assertIn("No lockfile or dependency manifest was found.", summary)

    def test_grype_yaml_is_not_used(self):
        code, stdout, summary = self.run_policy({"matches": []}, grype_yaml=True)
        self.assertEqual(code, 0)
        self.assertIn("This check does not read `.grype.yaml`.", summary)
        self.assertIn("::warning file=.grype.yaml,title=File not used::", stdout)


class ExceptionTest(PolicyTestCase):
    """Exceptions: OpenVEX statements in .vex/ with an expires date."""

    def test_accepted_risk_hides_a_finding(self):
        vex = {"example.json": document(statement())}
        code, stdout, summary = self.run_policy({"matches": [match()]}, vex=vex)
        self.assertEqual(code, 0)
        self.assertIn("nothing to fix", summary)
        self.assertIn("Exceptions in `.vex/` hide 1 vulnerability.", summary)
        self.assertIn(f"| CVE-2026-0001 | example 1.0.0 | affected | {ACTION} | {day(30)} | Hides 1 vulnerability"
                      " | `.vex/example.json` |", summary)
        self.assertNotIn("Other findings", summary)
        self.assertNotIn("::", stdout)

    def test_not_affected_and_fixed_statements_hide_findings(self):
        vex = {"example.json": document(
            statement(status="not_affected", justification="vulnerable_code_not_in_execute_path",
                      impact_statement="We never parse untrusted input."),
            statement(vulnerability="CVE-2026-0002", status="fixed", status_notes="Patched in our fork, commit abc123."),
        )}
        grype = {"matches": [match(), match(vuln_id="GHSA-2", cve="CVE-2026-0002")]}
        code, _, summary = self.run_policy(grype, vex=vex)
        self.assertEqual(code, 0)
        self.assertIn("| not_affected | vulnerable_code_not_in_execute_path: We never parse untrusted input. |", summary)
        self.assertIn("| fixed | Patched in our fork, commit abc123. |", summary)
        self.assertIn("Exceptions in `.vex/` hide 2 vulnerabilities.", summary)

    def test_expired_exception_brings_the_finding_back(self):
        vex = {"example.json": document(statement(timestamp=-30, expires=-1))}
        code, stdout, summary = self.run_policy({"matches": [match()]}, vex=vex)
        self.assertEqual(code, 1)
        self.assertIn("- 1 vulnerability in 1 dependency", summary)
        self.assertIn("1 exception in `.vex/` is not applied; the Exceptions section says why.", summary)
        self.assertIn(f"| Not applied: expired on {day(-1)} |", summary)
        self.assertIn(f"::warning file=.vex/example.json,title=Exception not applied::CVE-2026-0001: expired on {day(-1)}."
                      " See the job summary.", stdout)

    def test_exception_applies_on_its_expiry_date(self):
        vex = {"example.json": document(statement(timestamp=-30, expires=0))}
        code, _, _ = self.run_policy({"matches": [match()]}, vex=vex)
        self.assertEqual(code, 0)

    def test_expiry_is_at_most_90_days_after_the_timestamp(self):
        vex = {"example.json": document(
            statement(expires=91),
            statement(vulnerability="CVE-2026-0002", expires=60, timestamp=-31),
            statement(vulnerability="CVE-2026-0003", expires=90),
        )}
        grype = {"matches": [match(vuln_id=f"GHSA-{i}", cve=f"CVE-2026-000{i}") for i in (1, 2, 3)]}
        code, _, summary = self.run_policy(grype, vex=vex)
        self.assertEqual(code, 1)
        self.assertIn("- 2 vulnerabilities in 1 dependency", summary)
        self.assertEqual(summary.count("Not applied: expires is more than 90 days after the statement's timestamp"), 2)
        self.assertIn(f"| CVE-2026-0003 | example 1.0.0 | affected | {ACTION} | {day(90)} | Hides 1 vulnerability", summary)

    def test_last_updated_renews_an_exception(self):
        vex = {"example.json": document(statement(timestamp=-80, expires=30, last_updated=f"{day(-1)}T10:00:00Z"))}
        code, _, _ = self.run_policy({"matches": [match()]}, vex=vex)
        self.assertEqual(code, 0)

    def test_newer_statement_wins(self):
        vex = {
            "old.json": document(statement(timestamp=-60, expires=-1)),
            "new.json": document(statement(timestamp=-2, expires=30),
                                 statement(timestamp=-1, expires=20, action_statement="Renewed after a review.")),
        }
        code, _, summary = self.run_policy({"matches": [match()]}, vex=vex)
        self.assertEqual(code, 0)
        self.assertIn("| Renewed after a review. | " + day(20) + " | Hides 1 vulnerability | `.vex/new.json` |", summary)
        self.assertIn("| Superseded by a newer statement | `.vex/new.json` |", summary)
        self.assertIn("| Not applied: expired on " + day(-1) + " | `.vex/old.json` |", summary)

    def test_future_timestamp_does_not_extend_an_exception(self):
        vex = {"example.json": document(statement(timestamp=30, expires=100))}
        code, _, summary = self.run_policy({"matches": [match()]}, vex=vex)
        self.assertEqual(code, 1)
        self.assertIn(f"Not applied: its timestamp, {day(30)}, is in the future", summary)

    def test_missing_or_malformed_expiry_is_not_applied(self):
        vex = {"example.json": document(statement(expires=None),
                                        statement(vulnerability="CVE-2026-0002", expires="2027-02-30"),
                                        statement(vulnerability="CVE-2026-0003", expires="next spring"))}
        code, _, summary = self.run_policy({"matches": []}, vex=vex)
        self.assertEqual(code, 0)
        self.assertEqual(summary.count("Not applied: expires is missing or not a date in YYYY-MM-DD format"), 2)
        self.assertIn("Not applied: expires 2027-02-30 is not a valid date", summary)
        self.assertIn("3 exceptions in `.vex/` are not applied;", summary)

    def test_every_status_needs_a_reason(self):
        vex = {"example.json": document(
            statement(status="not_affected"),
            statement(vulnerability="CVE-2026-0002", status="fixed"),
            statement(vulnerability="CVE-2026-0003", action_statement=" "),
            statement(vulnerability="CVE-2026-0004", status="not_affected", justification="we_checked"),
            statement(vulnerability="CVE-2026-0005", status="accepted"),
        )}
        grype = {"matches": [match(vuln_id=f"GHSA-{i}", cve=f"CVE-2026-000{i}") for i in range(1, 6)]}
        code, stdout, summary = self.run_policy(grype, vex=vex)
        self.assertEqual(code, 1)
        self.assertIn("- 5 vulnerabilities in 1 dependency", summary)
        for text in ("a not_affected statement needs a justification or an impact_statement",
                     "a fixed statement needs status_notes", "an affected statement needs an action_statement",
                     "unknown justification we_checked", "unknown status accepted"):
            self.assertIn("Not applied: " + text, summary)
        self.assertEqual(stdout.count("::warning"), 5)

    def test_under_investigation_hides_nothing_quietly(self):
        vex = {"example.json": document(statement(status="under_investigation"))}
        code, stdout, summary = self.run_policy({"matches": [match()]}, vex=vex)
        self.assertEqual(code, 1)
        self.assertIn("Not applied: under investigation, which hides nothing", summary)
        self.assertNotIn("::warning", stdout)
        self.assertNotIn("is not applied", summary)

    def test_statement_matches_either_identifier(self):
        grype = {"matches": [
            match(vuln_id="GHSA-aaaa-bbbb-cccc", severity="High"),
            match(vuln_id="CVE-2026-0001", severity="Critical"),
            match(vuln_id="GHSA-2", cve="CVE-2026-0002"),
        ]}
        vex = {"example.json": document(statement(vulnerability="GHSA-aaaa-bbbb-cccc"),
                                        statement(vulnerability="CVE-2026-0002"))}
        code, _, summary = self.run_policy(grype, vex=vex)
        self.assertEqual(code, 0)
        self.assertIn("Exceptions in `.vex/` hide 2 vulnerabilities.", summary)

    def test_aliases_count_as_identifiers(self):
        aliased = statement(vulnerability="PYSEC-2026-1")
        aliased["vulnerability"]["aliases"] = ["CVE-2026-0001"]
        code, _, summary = self.run_policy({"matches": [match()]}, vex={"example.json": document(aliased)})
        self.assertEqual(code, 0)
        self.assertIn("| PYSEC-2026-1 | example 1.0.0 |", summary)

    def test_package_url_must_match_the_package(self):
        vex = {"example.json": document(
            statement(purl="pkg:pypi/example@2.0.0"),
            statement(vulnerability="CVE-2026-0002", purl="pkg:npm/example@1.0.0"),
        )}
        grype = {"matches": [match(), match(vuln_id="GHSA-2", cve="CVE-2026-0002")]}
        code, _, summary = self.run_policy(grype, vex=vex)
        self.assertEqual(code, 1)
        self.assertIn("- 2 vulnerabilities in 1 dependency", summary)
        self.assertEqual(summary.count("| No match in this scan |"), 2)

    def test_package_url_without_version_covers_every_version(self):
        vex = {"example.json": document(statement(purl="pkg:pypi/Example_Package"))}
        grype = {"matches": [match(name="example-package", version="3.1.0")]}
        code, _, summary = self.run_policy(grype, vex=vex)
        self.assertEqual(code, 0)
        self.assertIn("| example-package (any version) |", summary)

    def test_package_url_qualifiers_must_match(self):
        finding = match()
        finding["artifact"]["purl"] = "pkg:deb/debian/example@1.0.0?arch=amd64&distro=debian-12"
        vex = {"example.json": document(
            statement(purl="pkg:deb/debian/example@1.0.0?distro=debian-12"),
            statement(vulnerability="CVE-2026-0002", purl="pkg:deb/debian/example@1.0.0?distro=debian-11"),
        )}
        grype = {"matches": [finding, {**match(vuln_id="GHSA-2", cve="CVE-2026-0002"), "artifact": finding["artifact"]}]}
        code, _, summary = self.run_policy(grype, vex=vex)
        self.assertEqual(code, 1)
        self.assertIn("- 1 vulnerability in 1 dependency", summary)
        self.assertIn("| debian/example 1.0.0 | affected |", summary)

    def test_subcomponents_name_the_package(self):
        product = {"@id": "pkg:github/reef-technologies/example",
                   "subcomponents": [{"identifiers": {"purl": "pkg:pypi/example@1.0.0"}}]}
        vex = {"example.json": document(statement(products=[product]))}
        code, _, _ = self.run_policy({"matches": [match()]}, vex=vex)
        self.assertEqual(code, 0)

    def test_statement_about_one_image(self):
        policy = {"__name__": "advisory_policy"}
        exec(compile(POLICY, "advisory_policy", "exec"), policy)
        product = {"@id": "pkg:oci/postgres?repository_url=docker.io/library/postgres",
                   "subcomponents": [{"@id": "pkg:golang/stdlib@1.24.6"}]}
        about_image = policy["read_statement"](statement(products=[product]), document(), "gosu.json")
        everywhere = policy["read_statement"](statement(purl="pkg:golang/stdlib@1.24.6"), document(), "gosu.json")
        self.assertEqual((about_image["problem"], everywhere["problem"]), (None, None))
        self.assertEqual(about_image["purls"], ["pkg:golang/stdlib@1.24.6"])

        def covered(record, *images):
            finding = {"ids": {"CVE-2026-0001"}, "purls": {"pkg:golang/stdlib@1.24.6"}, "images": set(images)}
            return policy["covers"](record, finding)

        postgres = "pkg:oci/postgres@sha256%3Aabc?repository_url=docker.io/library/postgres&tag=17"
        self.assertTrue(covered(about_image, postgres))
        self.assertTrue(covered(about_image, "pkg:oci/app", postgres))
        for other in ("pkg:oci/alloy?repository_url=docker.io/grafana/alloy&tag=v1",
                      "pkg:oci/postgres?repository_url=ghcr.io/acme/postgres", "pkg:oci/postgres"):
            self.assertFalse(covered(about_image, other), other)
        self.assertFalse(covered(about_image))
        self.assertTrue(covered(everywhere, postgres) and covered(everywhere))

    def test_statement_about_one_image_hides_nothing_in_a_lockfile(self):
        product = {"@id": "pkg:oci/postgres", "subcomponents": [{"@id": "pkg:pypi/example@1.0.0"}]}
        vex = {"example.json": document(statement(products=[product]))}
        code, _, summary = self.run_policy({"matches": [match()]}, vex=vex)
        self.assertEqual(code, 1)
        self.assertIn("No match in this scan", summary)

    def test_products_must_be_package_urls(self):
        vex = {"example.json": document(statement(products=[{"@id": "https://example.org/product"}]))}
        code, _, summary = self.run_policy({"matches": [match()]}, vex=vex)
        self.assertEqual(code, 1)
        self.assertIn("Not applied: its products must be package URLs (pkg:...)", summary)

    def test_unreadable_files_turn_red(self):
        vex = {
            "broken.json": '{"@context": "https://openvex.dev/ns/v0.2.0",',
            "other.json": {"statements": []},
            "partial.json": {"@context": "https://openvex.dev/ns/v0.2.0", "statements": []},
            "notes.md": "Not read: only .json files are.",
        }
        code, stdout, summary = self.run_policy({"matches": []}, vex=vex)
        self.assertEqual(code, 1)
        self.assertIn("- 3 exception files could not be read", summary)
        self.assertIn("- `.vex/broken.json`: not valid JSON: ", summary)
        self.assertIn("- `.vex/other.json`: not an OpenVEX document", summary)
        self.assertIn("- `.vex/partial.json`: the OpenVEX document has no @id, author, timestamp, version", summary)
        self.assertIn("::error file=.vex/broken.json,title=Exception file not read::not valid JSON", stdout)

    def test_files_in_subdirectories_are_read(self):
        code, _, summary = self.run_policy({"matches": [match()]}, vex={"python/example.json": document(statement())})
        self.assertEqual(code, 0)
        self.assertIn("| Hides 1 vulnerability | `.vex/python/example.json` |", summary)

    def test_exception_warnings_are_capped(self):
        vex = {"example.json": document(*[statement(vulnerability=f"CVE-2026-1{i:03}", expires=None)
                                          for i in range(12)])}
        code, stdout, _ = self.run_policy({"matches": []}, vex=vex)
        self.assertEqual(code, 0)
        warnings = [line for line in stdout.splitlines() if line.startswith("::warning")]
        self.assertEqual(len(warnings), 10)
        self.assertIn("::warning title=More warnings::3 more warnings were left out.", stdout)


class PullRequestTest(PolicyTestCase):
    """On a pull request only vulnerabilities that the pull request adds turn the check red."""

    def test_vulnerability_on_the_base_branch_is_a_warning(self):
        grype = {"matches": [match()]}
        code, stdout, summary = self.run_policy(grype, event="pull_request", base_grype=grype)
        self.assertEqual(code, 0)
        self.assertIn("## Security advisory: nothing new to fix", summary)
        self.assertIn("1 vulnerability in 1 dependency is already on the base branch and does not turn this"
                      " pull request red.", summary)
        self.assertIn("#### Already on the base branch", summary)
        self.assertIn("| example | 1.0.0 | 0 | 1 | 0 | 2.0.0 | `uv.lock` |", summary)
        self.assertIn("<details><summary>All 1 vulnerability already on the base branch</summary>", summary)
        self.assertIn("::warning file=uv.lock,title=example 1.0.0::1 vulnerability (1 high). Upgrade to at least"
                      " 2.0.0. The base branch already has it, so it does not turn this pull request red.", stdout)
        self.assertNotIn("::error", stdout)
        self.assertIn("Result: nothing new to fix", stdout)

    def test_added_vulnerability_turns_red(self):
        old = match()
        new = match(name="other", vuln_id="GHSA-2", cve="CVE-2026-0002", severity="Critical")
        code, stdout, summary = self.run_policy({"matches": [old, new]}, event="pull_request",
                                                base_grype={"matches": [old]})
        self.assertEqual(code, 1)
        self.assertIn("- 1 vulnerability in 1 dependency added by this pull request", summary)
        self.assertLess(summary.index("#### Added by this pull request"),
                        summary.index("#### Already on the base branch"))
        self.assertIn("| other | 1.0.0 | 1 | 0 | 0 | 2.0.0 | `uv.lock` |", summary)
        self.assertEqual(stdout.count("::error"), 1)
        self.assertIn("::error file=uv.lock,title=other 1.0.0::", stdout)
        self.assertIn("::warning file=uv.lock,title=example 1.0.0::", stdout)

    def test_another_version_with_the_same_vulnerability_adds_nothing(self):
        code, _, summary = self.run_policy({"matches": [match(version="1.5.0")]}, event="pull_request",
                                           base_grype={"matches": [match()]})
        self.assertEqual(code, 0)
        self.assertIn("| example | 1.5.0 | 0 | 1 | 0 | 2.0.0 |", summary)

    def test_removing_an_exception_adds_the_vulnerability(self):
        grype = {"matches": [match()]}
        code, _, summary = self.run_policy(grype, event="pull_request", base_grype=grype,
                                           base_vex={"example.json": document(statement())})
        self.assertEqual(code, 1)
        self.assertIn("- 1 vulnerability in 1 dependency added by this pull request", summary)

    def test_exception_that_expired_on_both_sides_adds_nothing(self):
        grype = {"matches": [match()]}
        expired = {"example.json": document(statement(timestamp=-30, expires=-1))}
        code, _, summary = self.run_policy(grype, vex=expired, event="pull_request", base_grype=grype,
                                           base_vex=expired)
        self.assertEqual(code, 0)
        self.assertIn(f"| Not applied: expired on {day(-1)} |", summary)
        self.assertIn("#### Already on the base branch", summary)

    def test_without_a_base_scan_every_vulnerability_counts(self):
        code, _, summary = self.run_policy({"matches": [match()]}, event="pull_request")
        self.assertEqual(code, 1)
        self.assertIn("The base commit could not be scanned, so every vulnerability counts.", summary)
        self.assertIn("- 1 vulnerability in 1 dependency\n", summary)
        self.assertNotIn("####", summary)

    def test_push_counts_every_vulnerability(self):
        grype = {"matches": [match()]}
        code, _, summary = self.run_policy(grype, event="push", base_grype=grype)
        self.assertEqual(code, 1)
        self.assertIn("- 1 vulnerability in 1 dependency\n", summary)
        self.assertNotIn("base branch", summary)

    def test_secrets_still_turn_a_pull_request_red(self):
        grype = {"matches": [match()]}
        code, _, summary = self.run_policy(grype, leaks=[leak()], event="pull_request", base_grype=grype)
        self.assertEqual(code, 1)
        self.assertIn("- 1 possible secret in new commits", summary)
        self.assertNotIn("nothing new to fix", summary)

    def test_warnings_for_the_base_branch_come_last_and_are_capped(self):
        grype = {"matches": [match(name=f"package{i:02}", vuln_id=f"GHSA-{i}", cve=f"CVE-2026-{i:04}")
                             for i in range(12)]}
        vex = {"example.json": document(statement(vulnerability="CVE-2026-9999", expires=None))}
        code, stdout, _ = self.run_policy(grype, vex=vex, event="pull_request", base_grype=grype)
        self.assertEqual(code, 0)
        warnings = [line for line in stdout.splitlines() if line.startswith("::warning")]
        self.assertEqual(len(warnings), 10)
        self.assertIn("title=Exception not applied", warnings[0])
        self.assertIn("::warning title=More warnings::4 more warnings were left out. The job summary lists them all.",
                      stdout)


class ImportTest(unittest.TestCase):
    def test_functions_load_without_running_main(self):
        namespace = {"__name__": "advisory_policy"}
        exec(compile(POLICY, "advisory_policy", "exec"), namespace)
        for name in ("scan_findings", "read_exceptions", "apply_exceptions", "failing_keys", "is_failing",
                     "vulnerability_key", "upgrade_target"):
            self.assertTrue(callable(namespace[name]), name)


if __name__ == "__main__":
    unittest.main()
