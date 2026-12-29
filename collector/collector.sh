#!/usr/bin/env bash
# Host collector of the vulnerability scanning (RT-135), run in a container next to the
# project's other containers (see README.md).
#
# Writes a host record and the SBOMs of the running images into one archive and uploads it
# as hosts/<host-id>/runs/<time>.tar.gz to the store. It holds no policy and no
# vulnerability database: the central scan does the rest. It changes nothing on the host.
#
# The container sees the host through read-only mounts and the Docker socket:
#   /hostpkg  the package database and os-release, the only things Syft catalogs there
#   /host     apt state and configuration, systemd unit links, logs, /run and /usr/local
#
# For the upload, one of:
#   GATEWAY_URL, GATEWAY_USER and GATEWAY_PASSWORD
#               a gateway that gives the host a pre-signed URL; the login there decides the
#               host's prefix in the store
#   PUT_URL     a pre-signed URL for the archive, made by whoever runs the collector
#   HOST_ID, BUCKET, AWS_DEFAULT_REGION and a credential that can only write under
#               hosts/<HOST_ID>/, the host's prefix in the store: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, or else the EC2 instance role;
#               presign.py signs the upload with it
# Optional environment:
#   WORK           work directory, default /var/lib/rt-security-collector (a volume)
#   MAX_IMAGE_MB   images larger than this are not scanned, default 6000
#   REUPLOAD_DAYS  the SBOM of an image is uploaded again after this many days, default 7
#   SYFT_TIMEOUT   seconds for the SBOM of one image, default 1800
#   TEXTFILE_DIR   node-exporter textfile directory for the time of the last upload
#   DRY_RUN        when 1, build the archive and stop before the upload
#   HOST_DIR, PKG_DIR  where the host's paths are mounted, default /host and /hostpkg
set -euo pipefail
export LC_ALL=C

HOST_ID="${HOST_ID:-${GATEWAY_USER:?HOST_ID or GATEWAY_USER is required}}"
WORK="${WORK:-/var/lib/rt-security-collector}"
PUT_URL="${PUT_URL:-}"
MAX_IMAGE_MB="${MAX_IMAGE_MB:-6000}"
REUPLOAD_DAYS="${REUPLOAD_DAYS:-7}"
SYFT_TIMEOUT="${SYFT_TIMEOUT:-1800}"
TEXTFILE_DIR="${TEXTFILE_DIR:-}"
DRY_RUN="${DRY_RUN:-0}"
VERSION="${COLLECTOR_VERSION:-dev}"
HOST="${HOST_DIR:-/host}"
PKG="${PKG_DIR:-/hostpkg}"
PRESIGN="$(dirname "$(readlink -f "$0")")/presign.py"
# Syft: one worker, because its default of four per CPU exceeded 1 GB on a 1.6 GB image;
# no per-file records, which change nothing for matching.
export SYFT_CHECK_FOR_APP_UPDATE=false SYFT_PARALLELISM=1 SYFT_FILE_METADATA_SELECTION=none

if ! docker ps > /dev/null 2>&1; then
  echo "collector: no access to the Docker daemon; is /var/run/docker.sock mounted?" >&2
  exit 2
fi
if [ ! -s "$PKG/var/lib/dpkg/status" ]; then
  echo "collector: $PKG/var/lib/dpkg/status is missing; are the host paths mounted?" >&2
  exit 2
fi

EPOCH="$(date -u +%s)"
STAMP="$(date -u -d "@$EPOCH" +%Y%m%dT%H%M%SZ)"
OUT="$WORK/run"
NEW_IMAGES="$WORK/new-images.txt"
# Syft unpacks images here. When it is killed it leaves them behind, so this script removes them.
export TMPDIR="$WORK/tmp"
mkdir -p "$WORK"
exec 9> "$WORK/lock"
if ! flock -n 9; then
  echo "collector: another run is using $WORK" >&2
  exit 4
fi
# Ask before the work, not only after it: without an upload the SBOMs would be made in vain.
destination="${PUT_URL:-dry-run}"
if [ -z "$PUT_URL" ] && [ "$DRY_RUN" != "1" ] && ! destination="$(python3 "$PRESIGN" url "$STAMP.tar.gz")"; then
  echo "collector: no upload URL; README.md describes the configuration" >&2
  exit 3
fi
# What was uploaded counts only for the place it went to, the URL without the archive's name and the
# signature: after a change of the store or of the host's name there, all SBOMs are uploaded again.
destination="${destination%%\?*}"
STATE="$WORK/uploaded-images-$(printf '%s' "${destination%/*}" | sha256sum | cut -c1-16).tsv"
rm -rf "$OUT" "$TMPDIR" "$WORK"/*.tar.gz
mkdir -p "$TMPDIR"
mkdir -p "$OUT/images"
touch "$STATE"
: > "$NEW_IMAGES"
now() { date +%s.%N; }
elapsed() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.1f", b - a }'; }
T_START=$(now)

# --- host facts ----------------------------------------------------------------
# The container shares the host's kernel, so uname and /proc describe the host.
free_mb() { df -Pm "$TMPDIR" 2> /dev/null | awk 'NR==2 {print $4}'; }
{
  echo "host_id=$HOST_ID"
  echo "collected_at=$(date -u -d "@$EPOCH" +%FT%TZ)"
  # Docker's own ID of this machine: the central scan tells the machines of one login apart by it.
  echo "machine=$(docker info --format '{{.ID}}' 2> /dev/null || true)"
  echo "collector=rt-security $VERSION container"
  # There is a new release every week. An old one tells that the host, or the releasing, has stopped.
  echo "collector_created=${COLLECTOR_CREATED:-}"
  # From the host's rt-security-collector.sh: whether it follows the releases, and who gets the findings.
  echo "update=$(tr '\n' ' ' <<< "${UPDATE:-}")"
  echo "owner=$(tr -cd '[:alnum:]-' <<< "${OWNER:-}")"
  echo "kernel_running=$(uname -r)"
  echo "arch=$(uname -m)"
  echo "cpus=$(nproc)"
  echo "mem_total_mb=$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo)"
  echo "docker_root_free_mb=$(free_mb)"
  echo "reboot_required=$([ -e "$HOST/run/reboot-required" ] && echo yes || echo no)"
  # Software installed outside the package manager is invisible to the SBOM of the
  # package database; AWS CLI v2 and its certificate bundle are recorded by hand.
  current=$(readlink "$HOST/usr/local/aws-cli/v2/current" 2> /dev/null || true)
  echo "awscli_version=${current:+aws-cli/${current##*/}}"
  for bundle in "$HOST"/usr/local/aws-cli/v2/*/dist/awscli/botocore/cacert.pem; do
    [ -e "$bundle" ] || continue
    echo "awscli_ca_bundle=${bundle#"$HOST"} sha256=$(sha256sum "$bundle" | cut -c1-16) modified=$(date -u -r "$bundle" +%F)"
  done
} > "$OUT/facts.txt"

cp "$PKG/etc/os-release" "$OUT/os-release" 2> /dev/null || true
cat "$HOST/run/reboot-required.pkgs" > "$OUT/reboot-required.pkgs" 2> /dev/null || true
dpkg-query --admindir="$PKG/var/lib/dpkg" -W -f='${db:Status-Abbrev} ${Package} ${Version}\n' 'linux-image-*' \
  > "$OUT/kernel-packages.txt" 2> /dev/null || true
# The host's apt: its configuration, lists, package database and architectures, such as
# i386 added for multiarch. APT_CONFIG is read before apt.conf.d, so the host's apt.conf.d
# applies instead of the container's; the package caches would have to be written, so apt
# builds them in memory instead.
archs=("$(dpkg --print-architecture)")
if [ -s "$PKG/var/lib/dpkg/arch" ]; then mapfile -t archs < "$PKG/var/lib/dpkg/arch"; fi
cat > "$WORK/apt-host.conf" << EOF
Dir "$HOST/";
Dir::State::status "$PKG/var/lib/dpkg/status";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
APT::Architectures { $(printf '"%s"; ' "${archs[@]}")};
EOF
export APT_CONFIG="$WORK/apt-host.conf"
# An empty answer must not pass for an updated host: when apt fails or the host has no package
# lists, the record has no file, and the central scan knows that it cannot tell.
if ! compgen -G "$HOST/var/lib/apt/lists/*_Packages*" > /dev/null; then
  echo "apt list failed: the host has no package lists" >> "$OUT/errors.txt"
elif ! apt list --upgradable > "$OUT/apt-upgradable.txt" 2> "$WORK/apt.err"; then
  rm -f "$OUT/apt-upgradable.txt"
  # Not apt's own message: it may quote a source with a password.
  echo "apt list failed: run 'apt list --upgradable' on the host" >> "$OUT/errors.txt"
fi

# Package sources, only the server of each URL: a private one may have a token in its path.
grep -rhE '^(deb |URIs:|Suites:|Components:)' "$HOST/etc/apt/sources.list" "$HOST/etc/apt/sources.list.d/" 2> /dev/null \
  | sed -E 's#://([^/ ]*@)?([^/ ]+)[^ ]*#://\2#g' > "$OUT/apt-sources.txt" || true

# State of automatic updates. A container cannot ask the host's systemd whether a unit is
# active, so only whether it is enabled is read, from the links in /etc/systemd/system.
{
  echo "## packages"
  dpkg-query --admindir="$PKG/var/lib/dpkg" -W -f='${db:Status-Abbrev} ${Package} ${Version}\n' \
    unattended-upgrades needrestart 2> /dev/null || true
  echo "## systemd"
  for unit in unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer; do
    enabled=disabled
    compgen -G "$HOST/etc/systemd/system/*.wants/$unit" > /dev/null && enabled=enabled
    echo "$unit enabled=$enabled active=unknown"
  done
  echo "## apt-config"
  apt-config dump 2> /dev/null \
    | grep -E '^(APT::Periodic|Unattended-Upgrade::(Allowed-Origins|Origins-Pattern|Automatic-Reboot|Package-Blacklist))' || true
  echo "## unattended-upgrades log"
  log="$HOST/var/log/unattended-upgrades/unattended-upgrades.log"
  stat -c '%y' "$log" 2> /dev/null | sed "s#\$# ${log#"$HOST"}#" || true
  tail -n 5 "$log" 2> /dev/null || true
} > "$OUT/auto-updates.txt"

# --- running containers and their images: selected fields, no environment -------
docker version --format 'client={{.Client.Version}} server={{.Server.Version}}' > "$OUT/docker-version.txt" 2> /dev/null || true
# `index .Config "Labels"` rather than `.Config.Labels`: newer Docker versions
# leave the key out for images without labels.
docker ps -q | while read -r cid; do
  docker inspect --format \
    '{"name":{{json .Name}},"image_id":{{json .Image}},"image_ref":{{json .Config.Image}},"started_at":{{json .State.StartedAt}},"labels":{{json (index .Config "Labels")}}}' \
    "$cid" 2>> "$OUT/errors.txt" || echo "container inspect failed: $cid" >> "$OUT/errors.txt"
done > "$OUT/containers.jsonl"

# image_row <image ID of the container> <image>
# Of the image's environment only DEPLOY_SHA is read, which some deploys set to the deployed commit.
image_row() {
  docker image inspect --format \
    '{"image_id":"'"$1"'","repo_tags":{{json .RepoTags}},"repo_digests":{{json .RepoDigests}},"created":{{json .Created}},"size":{{json .Size}},"labels":{{json (index .Config "Labels")}},"deploy_sha":"{{range (index .Config "Env")}}{{if eq (index (split . "=") 0) "DEPLOY_SHA"}}{{index (split . "=") 1}}{{end}}{{end}}"}' \
    "$2" 2>> "$OUT/errors.txt"
}

# rebuilt_image <image ID of a container>
# The present ID of an image that Docker no longer knows by the ID its container has. In Docker's
# containerd image store the ID covers the provenance of the build, so a rebuild that changes
# nothing gives the tag a new ID, and Compose leaves the container as it is. The manifest of the
# platform stays the same, and both the container and the tag name it.
rebuilt_image() {
  local cid image ref manifest platform
  for cid in $(docker ps -q); do
    IFS='|' read -r image ref manifest platform < <(docker inspect --format \
      '{{.Image}}|{{.Config.Image}}|{{with index . "ImageManifestDescriptor"}}{{.digest}}|{{.platform.os}}/{{.platform.architecture}}{{with index .platform "variant"}}/{{.}}{{end}}{{end}}' \
      "$cid" 2> /dev/null) || continue
    if [ "$image" = "$1" ] && [ -n "$manifest" ] \
      && [ "$(docker image inspect --platform "$platform" --format '{{.Id}}' "$ref" 2> /dev/null)" = "$manifest" ]; then
      docker image inspect --format '{{.Id}}' "$ref" 2> /dev/null && return
    fi
  done
  return 1
}

# A container can outlive its image when the image was removed, or when its tag moved to one with
# other content; such images are listed as missing and cannot be scanned here.
IMAGE_IDS=""
declare -A PRESENT_ID
: > "$OUT/images-missing.txt"
# From the list above, not from a second `docker ps`: a deploy in between would make them differ.
mapfile -t used_images < <(sed -nE 's/^\{"name":"[^"]*","image_id":"([^"]+)".*/\1/p' "$OUT/containers.jsonl" | sort -u)
for iid in "${used_images[@]}"; do
  present="$iid"
  if row="$(image_row "$iid" "$present")" \
    || { present="$(rebuilt_image "$iid")" && row="$(image_row "$iid" "$present")"; }; then
    printf '%s\n' "$row"
    IMAGE_IDS="$IMAGE_IDS $iid"
    PRESENT_ID[$iid]="$present"
  else
    echo "$iid" >> "$OUT/images-missing.txt"
  fi
done > "$OUT/images.jsonl"

# --- SBOMs ------------------------------------------------------------------------
printf 'what\tseconds\texit\tbytes\tmax_rss_mb\n' > "$OUT/timings.tsv"
while read -r iid; do
  printf 'image:%s\t0\timage-gone\t0\t\n' "${iid#sha256:}" >> "$OUT/timings.tsv"
done < "$OUT/images-missing.txt"

# reduce_sbom <SBOM>
# Drops what the central scan does not need; Grype finds the same vulnerabilities without it:
# - The image's configuration and manifest. The configuration has the image's environment and
#   build arguments, so a secret that someone built into an image.
# - The list of files each package owns, with their digests: on a host over 90 % of the SBOM.
# On failure there is no SBOM, as the one Syft wrote must not leave the host.
reduce_sbom() {
  if python3 - "$1" "$1.tmp" << 'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as f:
    sbom = json.load(f)
if isinstance(sbom["source"].get("metadata"), dict):
    for field in ("config", "manifest"):
        sbom["source"]["metadata"].pop(field, None)
for artifact in sbom.get("artifacts", []):
    if isinstance(artifact.get("metadata"), dict):
        artifact["metadata"].pop("files", None)
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(sbom, f, ensure_ascii=False, separators=(",", ":"))
PYTHON
  then
    mv "$1.tmp" "$1"
  else
    rm -f "$1.tmp" "$1"
    return 1
  fi
}

# run_syft <label> <output file> <source>
# When Syft runs out of memory, the kernel kills it, not this script, and the run goes on.
# Its peak resident memory is recorded to size the container's memory limit.
run_syft() {
  local label="$1" outfile="$2" source="$3" t0 rc=0 rss_kb
  rm -rf "$TMPDIR"
  mkdir -p "$TMPDIR"
  t0=$(now)
  /usr/bin/time -f %M -o "$outfile.rss" timeout -k 30 "$SYFT_TIMEOUT" syft scan "$source" -o syft-json -q > "$outfile" 2> "$outfile.err" || rc=$?
  rss_kb=$(tail -n 1 "$outfile.rss" 2> /dev/null || true)
  rm -rf "$outfile.rss" "$TMPDIR"
  mkdir -p "$TMPDIR"
  if [ "$rc" = 0 ]; then
    reduce_sbom "$outfile" 2>> "$outfile.err" || rc=reduce-failed
  fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$label" "$(elapsed "$t0" "$(now)")" "$rc" \
    "$(stat -c %s "$outfile" 2> /dev/null || echo 0)" \
    "$([[ "$rss_kb" =~ ^[0-9]+$ ]] && echo $((rss_kb / 1024)))" >> "$OUT/timings.tsv"
  [ -s "$outfile.err" ] || rm -f "$outfile.err"
  [ "$rc" = 0 ]
}

# Whether the SBOM of an image was uploaded in the last REUPLOAD_DAYS days.
uploaded_recently() {
  awk -v id="$1" -v since="$((EPOCH - REUPLOAD_DAYS * 86400))" \
    '$1 == id && $2 >= since { found = 1 } END { exit !found }' "$STATE"
}

run_syft host-packages "$OUT/host-packages.syft.json" "dir:$PKG" || rm -f "$OUT/host-packages.syft.json"

for iid in $IMAGE_IDS; do
  short="${iid#sha256:}"
  if uploaded_recently "$iid"; then
    printf '%s\t0\tuploaded-recently\t0\t\n' "image:$short" >> "$OUT/timings.tsv"
    continue
  fi
  size=$(docker image inspect --format '{{.Size}}' "${PRESENT_ID[$iid]}" 2> /dev/null) || size=""
  if ! [[ "$size" =~ ^[0-9]+$ ]]; then
    # A deploy has removed it since the list was made.
    printf '%s\t0\timage-gone\t0\t\n' "image:$short" >> "$OUT/timings.tsv"
    continue
  fi
  size_mb=$((size / 1048576))
  free=$(free_mb)
  if [ "$size_mb" -gt "$MAX_IMAGE_MB" ] || [ "${free:-0}" -lt $((size_mb * 3)) ]; then
    printf '%s\t0\tskipped-size-%sMB\t0\t\n' "image:$short" "$size_mb" >> "$OUT/timings.tsv"
    continue
  fi
  if run_syft "image:$short" "$OUT/images/$short.syft.json" "docker:${PRESENT_ID[$iid]}" \
    && [ -s "$OUT/images/$short.syft.json" ]; then
    echo "$iid" >> "$NEW_IMAGES"
  else
    rm -f "$OUT/images/$short.syft.json"
  fi
done
echo "total_seconds=$(elapsed "$T_START" "$(now)")" >> "$OUT/facts.txt"

# --- upload -----------------------------------------------------------------------
ARCHIVE="$WORK/$STAMP.tar.gz"
tar -czf "$ARCHIVE" -C "$OUT" .
if [ "$DRY_RUN" = "1" ]; then
  echo "collector: host=$HOST_ID dry run, archive $ARCHIVE ($(stat -c %s "$ARCHIVE") bytes) not uploaded"
  exit 0
fi
if [ -z "$PUT_URL" ] && ! PUT_URL="$(python3 "$PRESIGN" url "$STAMP.tar.gz")"; then
  echo "collector: no upload URL" >&2
  exit 3
fi
# The URL is a credential, so curl reads it from stdin: the process list would show an argument.
# S3 redirects when the region is wrong, which curl does not take for a failure, hence the 200.
status=$(curl -sS --retry 3 --connect-timeout 30 --max-time 900 -X PUT --upload-file "$ARCHIVE" \
  --output /dev/null --write-out '%{http_code}' --config - <<< "url = \"$PUT_URL\"") || true
if [ "$status" != 200 ]; then
  echo "collector: the store answered $status to the upload" >&2
  exit 5
fi

# Only an uploaded SBOM counts as uploaded; entries older than REUPLOAD_DAYS are dropped.
while read -r iid; do printf '%s\t%s\n' "$iid" "$EPOCH"; done < "$NEW_IMAGES" >> "$STATE"
awk -v since="$((EPOCH - REUPLOAD_DAYS * 86400))" '$2 >= since' "$STATE" > "$STATE.tmp" && mv "$STATE.tmp" "$STATE"
if [ -n "$TEXTFILE_DIR" ] && [ -d "$TEXTFILE_DIR" ]; then
  {
    echo "# HELP rt_security_collector_last_upload_timestamp_seconds Time of the last upload of the host collector."
    echo "# TYPE rt_security_collector_last_upload_timestamp_seconds gauge"
    echo "rt_security_collector_last_upload_timestamp_seconds $(date +%s)"
  } > "$TEXTFILE_DIR/rt_security_collector.prom.tmp"
  mv "$TEXTFILE_DIR/rt_security_collector.prom.tmp" "$TEXTFILE_DIR/rt_security_collector.prom"
fi
echo "collector: host=$HOST_ID uploaded $STAMP.tar.gz ($(stat -c %s "$ARCHIVE") bytes, $(wc -l < "$NEW_IMAGES") new image SBOMs) in $(elapsed "$T_START" "$(now)") s"
