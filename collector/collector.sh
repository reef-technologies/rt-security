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
# Required environment:
#   HOST_ID     the host's CADM name, or the deployment's name on AWS; its prefix in the store
# For the upload, one of:
#   PUT_URL     a pre-signed URL for the archive, made by whoever runs the collector
#   BUCKET, AWS_DEFAULT_REGION, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY
#               a credential that can only write under hosts/<host-id>/;
#               the collector signs the upload with it
# Optional environment:
#   WORK           work directory, default /var/lib/rt-security-collector (a volume)
#   MAX_IMAGE_MB   images larger than this are not scanned, default 6000
#   REUPLOAD_DAYS  the SBOM of an image is uploaded again after this many days, default 7
#   TEXTFILE_DIR   node-exporter textfile directory for the time of the last upload
#   DRY_RUN        when 1, build the archive and stop before the upload
set -euo pipefail
export LC_ALL=C

HOST_ID="${HOST_ID:?HOST_ID is required}"
WORK="${WORK:-/var/lib/rt-security-collector}"
PUT_URL="${PUT_URL:-}"
MAX_IMAGE_MB="${MAX_IMAGE_MB:-6000}"
REUPLOAD_DAYS="${REUPLOAD_DAYS:-7}"
TEXTFILE_DIR="${TEXTFILE_DIR:-}"
DRY_RUN="${DRY_RUN:-0}"
VERSION="${COLLECTOR_VERSION:-dev}"
HOST=/host
PKG=/hostpkg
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
STATE="$WORK/uploaded-images.tsv"
NEW_IMAGES="$WORK/new-images.txt"
mkdir -p "$WORK"
rm -rf "$OUT" "$WORK"/*.tar.gz
mkdir -p "$OUT/images"
touch "$STATE"
: > "$NEW_IMAGES"
now() { date +%s.%N; }
elapsed() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.1f", b - a }'; }
T_START=$(now)

# --- host facts ----------------------------------------------------------------
# The container shares the host's kernel, so uname and /proc describe the host.
# Syft writes image layers under /tmp, which lies on the filesystem of Docker's data root.
{
  echo "host_id=$HOST_ID"
  echo "collected_at=$(date -u -d "@$EPOCH" +%FT%TZ)"
  echo "collector=rt-security $VERSION container"
  echo "kernel_running=$(uname -r)"
  echo "arch=$(uname -m)"
  echo "cpus=$(nproc)"
  echo "mem_total_mb=$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo)"
  echo "docker_root_free_mb=$(df -Pm /tmp 2> /dev/null | awk 'NR==2 {print $4}')"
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
cat > /tmp/apt-host.conf << EOF
Dir "$HOST/";
Dir::State::status "$PKG/var/lib/dpkg/status";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
APT::Architectures { $(printf '"%s"; ' "${archs[@]}")};
EOF
export APT_CONFIG=/tmp/apt-host.conf
apt list --upgradable > "$OUT/apt-upgradable.txt" 2> /dev/null || true

# Package sources, with any embedded credentials removed.
grep -rhE '^(deb |URIs:|Suites:|Components:)' "$HOST/etc/apt/sources.list" "$HOST/etc/apt/sources.list.d/" 2> /dev/null \
  | sed -E 's#://[^@/ ]+@#://REDACTED@#' > "$OUT/apt-sources.txt" || true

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

# A container can outlive its image when the image was removed or rebuilt under
# the same tag; such images are listed as missing and cannot be scanned here.
# Of the image's environment only DEPLOY_SHA is read, which some deploys set to the deployed commit.
IMAGE_IDS=""
: > "$OUT/images-missing.txt"
for iid in $(docker ps -q | xargs -r docker inspect --format '{{.Image}}' | sort -u); do
  if docker image inspect --format \
    '{"image_id":{{json .Id}},"repo_tags":{{json .RepoTags}},"repo_digests":{{json .RepoDigests}},"created":{{json .Created}},"size":{{json .Size}},"labels":{{json (index .Config "Labels")}},"deploy_sha":"{{range (index .Config "Env")}}{{if eq (index (split . "=") 0) "DEPLOY_SHA"}}{{index (split . "=") 1}}{{end}}{{end}}"}' \
    "$iid" 2>> "$OUT/errors.txt"; then
    IMAGE_IDS="$IMAGE_IDS $iid"
  else
    echo "$iid" >> "$OUT/images-missing.txt"
  fi
done > "$OUT/images.jsonl"

# --- SBOMs ------------------------------------------------------------------------
printf 'what\tseconds\texit\tbytes\tmax_rss_mb\n' > "$OUT/timings.tsv"

# run_syft <label> <output file> <source>
# When Syft runs out of memory, the kernel kills it, not this script, and the run goes on.
# Its peak resident memory is recorded to size the container's memory limit.
run_syft() {
  local label="$1" outfile="$2" source="$3" t0 rc=0 rss_kb
  t0=$(now)
  /usr/bin/time -f %M -o "$outfile.rss" syft scan "$source" -o syft-json -q > "$outfile" 2> "$outfile.err" || rc=$?
  rss_kb=$(tail -n 1 "$outfile.rss" 2> /dev/null || true)
  rm -f "$outfile.rss"
  printf '%s\t%s\t%s\t%s\t%s\n' "$label" "$(elapsed "$t0" "$(now)")" "$rc" "$(stat -c %s "$outfile")" \
    "$([[ "$rss_kb" =~ ^[0-9]+$ ]] && echo $((rss_kb / 1024)))" >> "$OUT/timings.tsv"
  [ -s "$outfile.err" ] || rm -f "$outfile.err"
  return "$rc"
}

# Whether the SBOM of an image was uploaded in the last REUPLOAD_DAYS days.
uploaded_recently() {
  awk -v id="$1" -v since="$((EPOCH - REUPLOAD_DAYS * 86400))" \
    '$1 == id && $2 >= since { found = 1 } END { exit !found }' "$STATE"
}

run_syft host-packages "$OUT/host-packages.syft.json" "dir:$PKG" || rm -f "$OUT/host-packages.syft.json"

FREE_MB=$(df -Pm /tmp 2> /dev/null | awk 'NR==2 {print $4}')
for iid in $IMAGE_IDS; do
  short="${iid#sha256:}"
  if uploaded_recently "$iid"; then
    printf '%s\t0\tuploaded-recently\t0\t\n' "image:$short" >> "$OUT/timings.tsv"
    continue
  fi
  size_mb=$(($(docker image inspect --format '{{.Size}}' "$iid") / 1048576))
  if [ "$size_mb" -gt "$MAX_IMAGE_MB" ] || [ "${FREE_MB:-0}" -lt $((size_mb * 3)) ]; then
    printf '%s\t0\tskipped-size-%sMB\t0\t\n' "image:$short" "$size_mb" >> "$OUT/timings.tsv"
    continue
  fi
  if run_syft "image:$short" "$OUT/images/$short.syft.json" "docker:$iid" \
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
if [ -z "$PUT_URL" ] && [ -n "${AWS_ACCESS_KEY_ID:-}" ]; then
  PUT_URL="$(KEY="hosts/$HOST_ID/runs/$STAMP.tar.gz" python3 - << 'PRESIGN'
"""Print a pre-signed S3 PUT URL for KEY (SigV4 query-string authentication)."""
import datetime
import hashlib
import hmac
import os
import urllib.parse

bucket, region, key = os.environ["BUCKET"], os.environ["AWS_DEFAULT_REGION"], os.environ["KEY"]
host = f"{bucket}.s3.{region}.amazonaws.com"
moment = datetime.datetime.now(datetime.timezone.utc)
amz_date, day = moment.strftime("%Y%m%dT%H%M%SZ"), moment.strftime("%Y%m%d")
scope = f"{day}/{region}/s3/aws4_request"
uri = "/" + urllib.parse.quote(key, safe="/~")
params = {
    "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
    "X-Amz-Credential": f"{os.environ['AWS_ACCESS_KEY_ID']}/{scope}",
    "X-Amz-Date": amz_date,
    "X-Amz-Expires": "900",
    "X-Amz-SignedHeaders": "host",
}
query = "&".join(f"{urllib.parse.quote(k, safe='')}={urllib.parse.quote(v, safe='')}" for k, v in sorted(params.items()))
request = "\n".join(["PUT", uri, query, f"host:{host}\n", "host", "UNSIGNED-PAYLOAD"])
to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(request.encode()).hexdigest()])
signing = ("AWS4" + os.environ["AWS_SECRET_ACCESS_KEY"]).encode()
for part in (day, region, "s3", "aws4_request"):
    signing = hmac.new(signing, part.encode(), hashlib.sha256).digest()
signature = hmac.new(signing, to_sign.encode(), hashlib.sha256).hexdigest()
print(f"https://{host}{uri}?{query}&X-Amz-Signature={signature}")
PRESIGN
  )"
fi
if [ -z "$PUT_URL" ]; then
  echo "collector: no upload: set PUT_URL, or BUCKET, AWS_DEFAULT_REGION and a credential" >&2
  exit 3
fi
curl -fsS --retry 3 -X PUT --upload-file "$ARCHIVE" "$PUT_URL" > /dev/null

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
