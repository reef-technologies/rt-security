#!/usr/bin/env python3
"""Central scan of running hosts.

Every host collector uploads one archive per run under hosts/<host-id>/ in the
store. For each host whose newest record is at most 48 hours old, this program
scans the host's packages and the SBOMs of the images it runs with Grype,
applies exceptions with the advisory check's own policy code, sorts the findings
into the classes A to D of the rollout plan, tracks each finding between runs,
and writes a report.

Usage:
  central_scan.py --store DIR --assets FILE --out DIR
                  [--repos DIR] [--rules DIR] [--state FILE] [--now TIME]

  --store   a copy of the store's hosts/ prefix, with hosts/ at its top
  --assets  the asset map: owners, and the repository of each Compose project
  --repos   checkouts of the repositories' default branches, as <owner>/<name>/.
            Their .vex/ applies to the images of their Compose projects, and
            their lockfiles tell a fix that is merged but not deployed from a
            missing one.
  --rules   a checkout of rt-security-state, for vex/<host-id>/ and vex/global/
  --state   state.json of the previous run
  --now     the time of the run in ISO 8601; the current time by default
  --out     where current.json, state.json and summary.md are written

Grype and Syft run as the commands in GRYPE and SYFT (default: grype, syft).
Grype reads an SBOM on standard input; Syft writes one to standard output.
"""
import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "advisory.yml"
FRESH = timedelta(hours=48)
# A collector uploads the SBOM of an image at most once every 7 days.
SBOM_LOOKBACK = timedelta(days=8)
CLASSES = ("A", "B", "C", "D")
SOURCE_LABEL = "org.opencontainers.image.source"
REVISION_LABEL = "org.opencontainers.image.revision"
PROJECT_LABEL = "com.docker.compose.project"
SERVICE_LABEL = "com.docker.compose.service"
# Package types that come from a project's lockfiles rather than from its base image.
LOCKFILE_TYPES = {"pypi", "npm", "golang", "cargo", "gem", "maven", "composer", "nuget", "pub", "hex"}
# Source packages named linux* that are not the kernel.
NOT_KERNEL_SOURCES = {"linux-firmware", "linux-base", "linux-atm"}


def load_policy():
    """The policy functions of the advisory check, loaded from its workflow without running it."""
    lines = WORKFLOW.read_text().splitlines()
    start = next(i for i, line in enumerate(lines) if line.rstrip().endswith("<<'POLICY'"))
    indent = len(lines[start]) - len(lines[start].lstrip())
    body = []
    for line in lines[start + 1:]:
        if line.strip() == "POLICY":
            break
        body.append(line[indent:])
    namespace = {"__name__": "advisory_policy"}
    exec(compile("\n".join(body) + "\n", str(WORKFLOW), "exec"), namespace)  # noqa: S102 - our own code
    return namespace


P = load_policy()


def parse_time(value):
    try:
        moment = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def iso(moment):
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def shown(moment):
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def key_values(text):
    values = {}
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if separator and key.strip() not in values:
            values[key.strip()] = value.strip().strip('"')
    return values


def json_lines(text):
    rows = []
    for line in text.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def read_member(archive, name):
    """The bytes of a file in a collector archive, or None."""
    for candidate in ("./" + name, name):
        try:
            handle = archive.extractfile(candidate)
        except KeyError:
            continue
        if handle is not None:
            return handle.read()
    return None


def host_runs(store):
    """Each host's collector archives, newest first: {host_id: [(collected_at, path)]}."""
    hosts = Path(store) / "hosts"
    runs = {}
    for path in sorted(hosts.glob("*/**/*.tar.gz")):
        try:
            with tarfile.open(path) as archive:
                facts = key_values((read_member(archive, "facts.txt") or b"").decode(errors="replace"))
        except (OSError, tarfile.TarError, EOFError):
            continue
        collected = parse_time(facts.get("collected_at", ""))
        if collected:
            runs.setdefault(path.relative_to(hosts).parts[0], []).append((collected, path))
    for items in runs.values():
        items.sort(key=lambda item: item[0], reverse=True)
    return runs


def read_record(path):
    """The host record in a collector archive."""
    with tarfile.open(path) as archive:
        def text(name):
            data = read_member(archive, name)
            return data.decode(errors="replace") if data else ""
        return {
            "facts": key_values(text("facts.txt")),
            "os": key_values(text("os-release")),
            "kernel_packages": text("kernel-packages.txt"),
            "apt_upgradable": text("apt-upgradable.txt"),
            "containers": json_lines(text("containers.jsonl")),
            "images": {row.get("image_id"): row for row in json_lines(text("images.jsonl"))},
        }


def find_sbom(runs, name, newest):
    """The newest copy of an SBOM among a host's archives of the last 8 days, or None."""
    for collected, path in runs:
        if newest - collected > SBOM_LOOKBACK:
            break
        try:
            with tarfile.open(path) as archive:
                data = read_member(archive, name)
        except (OSError, tarfile.TarError, EOFError):
            continue
        if data:
            return data
    return None


def progress(message):
    print(f"central scan: {message}", file=sys.stderr, flush=True)


def tool(variable, default):
    return shlex.split(os.environ.get(variable, default))


def grype(sbom, work):
    """Grype's JSON output for an SBOM given as bytes."""
    result = subprocess.run(tool("GRYPE", "grype") + ["--output", "json"], input=sbom, cwd=work,
                            capture_output=True, check=False)
    if result.returncode:
        raise RuntimeError("Grype failed: " + result.stderr.decode(errors="replace").strip()[-400:])
    return json.loads(result.stdout)


def syft(directory, work):
    """A Syft SBOM of the lockfiles and manifests in a directory, as the advisory check scans them."""
    result = subprocess.run(tool("SYFT", "syft") + [
        "scan", f"dir:{directory}", "--exclude", "./.git/**", "--exclude", "**/node_modules/**",
        "--exclude", "**/.venv/**", "--output", "syft-json", "--quiet"], cwd=work, capture_output=True, check=False)
    if result.returncode:
        raise RuntimeError("Syft failed: " + result.stderr.decode(errors="replace").strip()[-400:])
    return result.stdout


def git_head(checkout):
    result = subprocess.run(["git", "-C", str(checkout), "rev-parse", "HEAD"], capture_output=True, text=True,
                            check=False)
    return result.stdout.strip() if result.returncode == 0 else ""


def repository_name(url):
    """owner/name of a GitHub repository URL, in lower case, or an empty string."""
    match = re.match(r"(?:https?://|git@)github\.com[/:]([^/]+)/([^/#?]+?)(?:\.git)?/?$", url.strip())
    return f"{match.group(1)}/{match.group(2)}".lower() if match else ""


class Repositories:
    """What the default branch of each repository in the asset map says."""

    def __init__(self, checkouts, work):
        self.checkouts, self.work, self.cache = checkouts, work, {}

    def get(self, name):
        if not name or not self.checkouts:
            return None
        if name not in self.cache:
            checkout = Path(self.checkouts, name)
            info = None
            if checkout.is_dir():
                progress(f"default branch of {name}")
                exceptions, broken = P["read_exceptions"](checkout)
                for exception in exceptions:
                    exception["source"] = name
                findings, _ = P["scan_findings"](grype(syft(checkout, self.work), self.work))
                info = {"name": name, "exceptions": exceptions, "broken": broken, "head": git_head(checkout),
                        "keys": {P["vulnerability_key"](f) for f in findings}}
            self.cache[name] = info
        return self.cache[name]


def rule_exceptions(rules, name, work):
    """Statements in vex/<name>/ of rt-security-state."""
    directory = Path(rules, "vex", name) if rules else None
    if not directory or not directory.is_dir():
        return []
    root = Path(tempfile.mkdtemp(dir=work))
    (root / P["VEX_DIR"]).symlink_to(directory.resolve(), target_is_directory=True)
    exceptions, _ = P["read_exceptions"](root)
    for exception in exceptions:
        exception["file"] = f"vex/{name}/" + exception["file"].split("/", 1)[1]
        exception["source"] = "rt-security-state"
    return exceptions


def finding_class(finding):
    """The class of section 8.1 of the rollout plan."""
    if finding["kev"] or (finding["fixed"] and finding["severity"] == "Critical"):
        return "A"
    if finding["fixed"] and finding["severity"] == "High":
        return "B"
    return "C" if finding["fixed"] else "D"


def purl_of(finding):
    return next(iter(sorted(finding["purls"])), "")


def is_kernel(finding):
    parsed = P["parse_purl"](purl_of(finding))
    if not parsed or parsed[0] != "deb" or not finding["package"].startswith("linux-"):
        return False
    source = parsed[4].get("upstream", finding["package"]).split("@")[0]
    return source.startswith("linux") and source not in NOT_KERNEL_SOURCES


def kernel_version_key(name):
    return [int(number) for number in re.findall(r"\d+", name)]


def installed_kernels(record):
    """Installed kernel releases, oldest first, from the record's list of linux-image packages."""
    return sorted((line.split()[1].removeprefix("linux-image-") for line in record["kernel_packages"].splitlines()
                   if line.startswith("ii ") and len(line.split()) >= 2), key=kernel_version_key)


def without_other_kernels(sbom, record):
    """The host SBOM without the kernel packages that do not tell the host's exposure.

    Grype matches every kernel vulnerability once per kernel package; on a host
    with a few installed kernels that is tens of thousands of matches. Only the
    modules of the running kernel and of the newest installed one are kept.
    """
    document = json.loads(sbom)
    running = record["facts"].get("kernel_running", "")
    keep = {f"linux-modules-{release}" for release in [running] + installed_kernels(record)[-1:] if release}
    removed = set()
    artifacts = []
    for artifact in document.get("artifacts", []):
        finding = {"package": artifact.get("name", ""), "purls": {artifact.get("purl", "")}}
        if is_kernel(finding) and finding["package"] not in keep:
            removed.add(artifact.get("id"))
        else:
            artifacts.append(artifact)
    document["artifacts"] = artifacts
    document["artifactRelationships"] = [
        r for r in document.get("artifactRelationships", [])
        if r.get("parent") not in removed and r.get("child") not in removed]
    return json.dumps(document).encode()


def severity_counts(findings):
    parts = [f"{sum(f['severity'] == s for f in findings):,} {s.lower()}"
             for s in P["SEVERITIES"][:2] if any(f["severity"] == s for f in findings)]
    known = sum(f["kev"] for f in findings)
    if known:
        parts.append(f"{known} known exploited")
    return ", ".join(parts)


def kernel_finding(findings, record):
    """One finding for the running kernel, from the matches on its modules package.

    Grype repeats every kernel vulnerability for each installed kernel package,
    so only the modules of the running kernel count. Returns the finding, or
    None when the running kernel has no match, and the newest installed kernel.
    """
    running = record["facts"].get("kernel_running", "")
    installed = installed_kernels(record)
    newest = installed[-1] if installed else running
    current = [f for f in findings if f["package"] == f"linux-modules-{running}"]
    if not running or not current:
        return None, newest
    after = [f for f in findings if f["package"] == f"linux-modules-{newest}"] if newest != running else current
    worst = min(finding_class(f) for f in current)
    fixable = [f for f in current if finding_class(f) in ("A", "B")]
    if newest != running:
        remaining = [f for f in after if finding_class(f) in ("A", "B")]
        fix = f"reboot into {newest}"
        if remaining:
            fix += f", which still has {len(remaining):,} of class A or B"
    else:
        fix = "install a fixed kernel, then reboot"
    return {
        "asset": "host", "package": "kernel", "version": running, "vulnerability": "kernel",
        "display": f"{len(current):,} vulnerabilities ({severity_counts(current)})",
        "severity": "Critical" if any(f["severity"] == "Critical" for f in fixable) else "High",
        "kev": any(f["kev"] for f in current), "fixed": bool(fixable), "class": worst, "fix": fix,
        "upgrade": f"reboot into {newest}" if newest != running else "a fixed kernel",
        "count": len(current), "known_exploited": sum(f["kev"] for f in current),
    }, newest


def pending_security_updates(text):
    """Packages that apt can upgrade from a security pocket: [(package, version, fixed version)]."""
    updates = []
    for line in text.splitlines():
        match = re.match(r"^(\S+?)/(\S+) (\S+) \S+ \[upgradable from: ([^\]]+)\]", line)
        if match and "-security" in match.group(2):
            updates.append((match.group(1), match.group(4), match.group(3)))
    return updates


def fix_location(finding, ours, repository):
    """Where the fix of an image finding has to come from."""
    parsed = P["parse_purl"](purl_of(finding))
    if not ours:
        return "third-party image: bump its pin"
    if parsed and parsed[0] in LOCKFILE_TYPES:
        if repository is None:
            return "application dependency"
        if P["vulnerability_key"](finding) in repository["keys"]:
            return "not fixed on the default branch"
        return "fixed on the default branch, not deployed"
    return "base image: rebuild with --pull"


def entry(host, asset, finding, owner, **extra):
    """A finding as written to current.json."""
    return {
        "host": host, "asset": asset, "package": finding["package"], "version": finding["version"],
        "vulnerability": finding["key"][2], "ids": sorted(finding["ids"]), "severity": finding["severity"],
        "kev": finding["kev"], "fixed_in": sorted(finding["fixed_in"], key=P["version_key"]),
        "class": finding_class(finding), "owner": owner, **extra,
    }


def scan_host(host_id, runs, assets, repositories, rules, work):
    """The record of one host and its findings."""
    newest, path = runs[0]
    record = read_record(path)
    host_assets = assets.get("hosts", {}).get(host_id, {})
    plan_owner = assets.get("plan_owner", "the plan owner")
    host_owner = host_assets.get("owner") or plan_owner
    host_rules = rule_exceptions(rules, host_id, work)
    global_rules = rule_exceptions(rules, "global", work)
    findings, notes, images = [], [], []

    sbom = find_sbom(runs[:1], "host-packages.syft.json", newest)
    newest_kernel = record["facts"].get("kernel_running", "")
    if sbom is None:
        notes.append("The record has no SBOM of the host's packages.")
    else:
        progress(f"{host_id}: host packages")
        packages, _ = P["scan_findings"](grype(without_other_kernels(sbom, record), work))
        kernel, newest_kernel = kernel_finding([f for f in packages if is_kernel(f)], record)
        if kernel:
            findings.append({"host": host_id, "owner": host_owner, "ids": [], "fixed_in": [], **kernel})
        rest = [f for f in packages if not is_kernel(f)]
        # Marks each covered finding with the statement that hides it.
        P["apply_exceptions"](rest, host_rules + global_rules)
        for f in rest:
            extra = {"where": "host package", "fix": "unattended-upgrades"}
            if "exception" in f:
                extra.update(status="excepted", exception=f"rt-security-state:{f['exception']['file']}",
                             statement=f["exception"]["name"], expires=f["exception"]["expires"])
            findings.append(entry(host_id, "host", f, host_owner, **extra))
    for package, version, fixed in pending_security_updates(record["apt_upgradable"]):
        findings.append({"host": host_id, "asset": "host", "package": package, "version": version,
                         "vulnerability": "pending-security-update", "ids": [], "severity": "Unknown",
                         "kev": False, "fixed_in": [fixed], "class": "C", "owner": host_owner,
                         "where": "host package", "fix": f"unattended-upgrades to {fixed}"})

    containers = {}
    for container in record["containers"]:
        containers.setdefault(container.get("image_id", ""), []).append(container)
    for image_id, users in sorted(containers.items()):
        image = record["images"].get(image_id) or {}
        labels = image.get("labels") or {}
        container_labels = users[0].get("labels") or {}
        project = container_labels.get(PROJECT_LABEL) or users[0].get("compose_project") or ""
        service = container_labels.get(SERVICE_LABEL) or users[0].get("compose_service") or ""
        name = users[0].get("name", "").lstrip("/")
        asset = f"{project}/{service}" if project and service else name
        project_repository = host_assets.get("compose_projects", {}).get(project, "").lower()
        source = repository_name(labels.get(SOURCE_LABEL, ""))
        ours = PROJECT_LABEL in labels or source in assets.get("repositories", {})
        built_from = source if source in assets.get("repositories", {}) else project_repository if ours else ""
        repository = repositories.get(built_from) if ours else None
        revision = labels.get(REVISION_LABEL) or image.get("deploy_sha") or ""
        owner = (assets.get("repositories", {}).get(project_repository, {}).get("owner")
                 or assets.get("repositories", {}).get(built_from, {}).get("owner") or host_owner)
        exceptions = list(global_rules)
        for repo in sorted({project_repository, built_from} - {""}):
            info = repositories.get(repo)
            if info:
                exceptions += info["exceptions"]
        description = {"asset": asset, "image": (image.get("repo_tags") or [users[0].get("image_ref", "")])[0]
                       or image_id[:19], "image_id": image_id, "repository": project_repository or "-",
                       "built_from": built_from, "revision": revision, "ours": ours,
                       "default_branch": (repository or {}).get("head", "")}
        sbom = find_sbom(runs, f"images/{image_id.removeprefix('sha256:')}.syft.json", newest)
        if sbom is None:
            description["scanned"] = False
            notes.append(f"No SBOM of the image of {asset} in the last 8 days.")
            images.append(description)
            continue
        description["scanned"] = True
        images.append(description)
        progress(f"{host_id}: image of {asset}")
        image_findings, _ = P["scan_findings"](grype(sbom, work))
        P["apply_exceptions"](image_findings, exceptions)
        for f in image_findings:
            extra = {"where": fix_location(f, ours, repository), "image": description["image"],
                     "revision": revision}
            if "exception" in f:
                extra.update(status="excepted", exception=f"{f['exception'].get('source', '')}:"
                                                           f"{f['exception']['file']}",
                             statement=f["exception"]["name"], expires=f["exception"]["expires"])
            findings.append(entry(host_id, asset, f, owner, **extra))
    return {
        "host": host_id, "owner": host_owner, "collected_at": iso(newest), "os": record["os"].get("PRETTY_NAME", ""),
        "kernel_running": record["facts"].get("kernel_running", ""), "kernel_newest": newest_kernel,
        "reboot_required": record["facts"].get("reboot_required") == "yes", "images": images, "notes": notes,
    }, findings


def state_key(finding):
    return "|".join((finding["host"], finding["asset"], finding["package"], finding["version"],
                     finding["vulnerability"]))


def update_state(previous, findings, scanned, silent, now):
    """Carry every finding's first-seen date and status from run to run (section 5.4)."""
    state = {key: dict(value) for key, value in previous.items()}
    stamp = iso(now)
    for finding in findings:
        key = state_key(finding)
        known = state.get(key)
        if known is None or known.get("status") == "closed":
            known = {"first_seen": stamp}
        known.update(host=finding["host"], asset=finding["asset"], package=finding["package"],
                     version=finding["version"], vulnerability=finding["vulnerability"], cls=finding["class"],
                     owner=finding["owner"], status=finding.get("status", "open"), last_seen=stamp)
        known.pop("closed", None)
        state[key] = known
        finding["first_seen"] = known["first_seen"]
    current = {state_key(f) for f in findings}
    for key, known in state.items():
        if known["status"] == "closed":
            continue
        if known["host"] in scanned and key not in current:
            known["status"], known["closed"] = "closed", stamp
        elif known["host"] in silent:
            known["status"] = "frozen"
    return state


def dependency_rows(findings):
    """One row per asset, package and version, the most urgent first."""
    groups = {}
    for f in findings:
        groups.setdefault((f["asset"], f["package"], f["version"]), []).append(f)
    rows = []
    for (asset, package, version), items in groups.items():
        best = min(f["class"] for f in items)
        if package == "kernel":
            upgrade, count, known = items[0]["upgrade"], items[0]["count"], items[0]["known_exploited"]
            detail = items[0]["display"]
        else:
            targets = [{"fixed_in": set(f["fixed_in"])} for f in items]
            upgrade, unfixed = P["upgrade_target"](targets, version)
            upgrade = (upgrade + (f" ({unfixed} without a fix)" if unfixed else "")) if upgrade else "no fix yet"
            count, known = len(items), sum(f["kev"] for f in items)
            detail = ", ".join(sorted({f["vulnerability"] for f in items})[:3]) + (", …" if len(items) > 3 else "")
        where = items[0].get("fix") or items[0].get("where", "")
        since = min(f.get("first_seen", "") for f in items)[:10]
        rows.append((best, -known, asset, package, version, count, detail, upgrade, where, items[0]["owner"], since))
    rows.sort()
    return rows


def write_report(out, hosts, findings, state, silent, now):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    stamp = iso(now)
    (out / "current.json").write_text(json.dumps({"scanned_at": stamp, "hosts": hosts, "findings": findings},
                                                 indent=1, sort_keys=True) + "\n")
    (out / "state.json").write_text(json.dumps({"updated_at": stamp, "findings": state}, indent=1,
                                               sort_keys=True) + "\n")
    lines = ["## Central scan", "",
             f"Run at {shown(now)}: {P['plural'](len(hosts), 'host', 'hosts')} with a record from the last 48 hours"
             + (f", {P['plural'](len(silent), 'silent host', 'silent hosts')}" if silent else "") + ".",
             "", "| Host | Owner | Record | A | B | C | D | Excepted | New | Closed |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    for host in hosts:
        mine = [f for f in findings if f["host"] == host["host"]]
        open_ = [f for f in mine if f.get("status", "open") == "open"]
        counts = [sum(f["class"] == c for f in open_) for c in CLASSES]
        new = sum(f.get("first_seen") == stamp for f in open_)
        closed = sum(1 for s in state.values() if s["host"] == host["host"] and s.get("closed") == stamp)
        lines.append(P["row"]([host["host"], host["owner"], shown(parse_time(host["collected_at"])), *counts,
                               len(mine) - len(open_), new, closed]))
    for host_id, age in silent:
        lines.append(P["row"]([host_id, "", f"silent for {age}", "", "", "", "", "", "", ""]))
    for host in hosts:
        mine = [f for f in findings if f["host"] == host["host"]]
        kernel = (f"Running kernel {host['kernel_running']}"
                  + (f"; newest installed {host['kernel_newest']}" if host["kernel_newest"] != host["kernel_running"]
                     else "") + ("; a reboot is required." if host["reboot_required"] else "."))
        lines += ["", f"### {host['host']}", "", f"{host['os']}. {kernel}"]
        lines += [""] + [f"- {note}" for note in host["notes"]] if host["notes"] else []
        lines += ["", "| Asset | Image | Repository | Built from | Default branch |", "|---|---|---|---|---|"]
        for image in host["images"]:
            built = image["revision"][:12] if image["revision"] else ("-" if not image["ours"] else "unknown commit")
            lines.append(P["row"]([image["asset"], f"`{image['image']}`", image["repository"],
                                   (image["built_from"] + " " + built).strip() if image["ours"] else "third party",
                                   image["default_branch"][:12] or "-"]))
        urgent = [f for f in mine if f.get("status", "open") == "open" and f["class"] in ("A", "B")]
        if urgent:
            lines += ["", "#### Class A and B", "",
                      "| Class | Asset | Package | Version | Vulnerabilities | Known exploited | Upgrade to at least"
                      " | Where the fix is | Owner | Open since |", "|---|---|---|---|---|---|---|---|---|---|"]
            for best, known, asset, package, version, count, detail, upgrade, where, owner, since in \
                    dependency_rows(urgent):
                lines.append(P["row"]([best, asset, package, version, f"{count:,}: {detail}", -known, upgrade, where,
                                       owner, since]))
        excepted = [f for f in mine if f.get("status") == "excepted"]
        if excepted:
            lines += ["", "#### Hidden by exceptions", "", "| Asset | Package | Version | Vulnerability | Class | Statement"
                      " | Expires |", "|---|---|---|---|---|---|---|"]
            for f in sorted(excepted, key=lambda f: (f["class"], f["asset"], f["package"], f["vulnerability"])):
                lines.append(P["row"]([f["asset"], f["package"], f["version"], f["vulnerability"], f["class"],
                                       f"`{f['exception']}`", f.get("expires") or "-"]))
        closed = [s for s in state.values() if s["host"] == host["host"] and s.get("closed") == stamp]
        if closed:
            lines += ["", "#### Closed in this run", "", "| Asset | Package | Version | Vulnerability | Class | Open since |",
                      "|---|---|---|---|---|---|"]
            for s in sorted(closed, key=lambda s: (s["cls"], s["asset"], s["package"], s["vulnerability"])):
                lines.append(P["row"]([s["asset"], s["package"], s["version"], s["vulnerability"], s["cls"],
                                       s["first_seen"][:10]]))
    (out / "summary.md").write_text("\n".join(lines) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--store", required=True)
    parser.add_argument("--assets", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--repos")
    parser.add_argument("--rules")
    parser.add_argument("--state")
    parser.add_argument("--now")
    args = parser.parse_args()
    now = parse_time(args.now) if args.now else datetime.now(timezone.utc)
    assets = json.loads(Path(args.assets).read_text())
    previous = {}
    if args.state and Path(args.state).is_file():
        previous = json.loads(Path(args.state).read_text()).get("findings", {})
    with tempfile.TemporaryDirectory() as work:
        repositories = Repositories(args.repos, work)
        hosts, findings, silent = [], [], []
        for host_id, runs in sorted(host_runs(args.store).items()):
            age = now - runs[0][0]
            if age > FRESH:
                silent.append((host_id, f"{age.days} days" if age.days else f"{age.seconds // 3600} hours"))
                continue
            record, host_findings = scan_host(host_id, runs, assets, repositories, args.rules, work)
            hosts.append(record)
            findings += host_findings
    known_silent = {host for host, _ in silent}
    state = update_state(previous, findings, {h["host"] for h in hosts}, known_silent, now)
    write_report(args.out, hosts, findings, state, silent, now)
    print(f"central scan: {len(hosts)} hosts, {len(findings)} findings, {len(silent)} silent")


if __name__ == "__main__":
    main()
