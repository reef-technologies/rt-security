#!/usr/bin/env bash
# Host collector of the vulnerability scanning in rt-security.
#
# Writes a host record and the SBOMs of the running images into one archive and
# uploads it as hosts/<host-id>/runs/<time>.tar.gz to the store. It holds no
# policy, no vulnerability database and no scanner of its own: Syft runs in a
# container pinned by digest, and the central scan does the rest.
# It changes nothing on the host except its work directory and the Syft image.
#
# Required environment:
#   HOST_ID     the host's CADM name, which is its prefix in the store
#   SYFT_IMAGE  the Syft image, pinned by digest
# For the upload, one of:
#   PUT_URL     a pre-signed URL for the archive, made by whoever runs the collector
#   BUCKET, AWS_DEFAULT_REGION, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY
#               a credential that can only write under hosts/<host-id>/;
#               the collector signs the upload with it
# Optional environment:
#   WORK           work directory, default /var/lib/rt-security-collector
#   MEM_LIMIT      memory limit of the Syft container, default 1g
#   CPU_LIMIT      CPU limit of the Syft container, default 1
#   MAX_IMAGE_MB   images larger than this are not scanned, default 6000
#   REUPLOAD_DAYS  the SBOM of an image is uploaded again after this many days, default 7
#   TEXTFILE_DIR   node-exporter textfile directory for the time of the last upload
#   CLEANUP        when 1, remove the work directory and the Syft image, then exit
set -euo pipefail
export LC_ALL=C

HOST_ID="${HOST_ID:?HOST_ID is required}"
SYFT_IMAGE="${SYFT_IMAGE:?SYFT_IMAGE is required}"
WORK="${WORK:-/var/lib/rt-security-collector}"
PUT_URL="${PUT_URL:-}"
MEM_LIMIT="${MEM_LIMIT:-1g}"
CPU_LIMIT="${CPU_LIMIT:-1}"
MAX_IMAGE_MB="${MAX_IMAGE_MB:-6000}"
REUPLOAD_DAYS="${REUPLOAD_DAYS:-7}"
TEXTFILE_DIR="${TEXTFILE_DIR:-}"
CLEANUP="${CLEANUP:-0}"
SYFT_NAME=rt-security-syft

if docker ps > /dev/null 2>&1; then
  DOCKER=(docker)
elif sudo -n docker ps > /dev/null 2>&1; then
  DOCKER=(sudo -n docker)
else
  echo "collector: no access to the Docker daemon" >&2
  exit 2
fi

if [ "$CLEANUP" = "1" ]; then
  rm -rf "$WORK"
  "${DOCKER[@]}" rmi "$SYFT_IMAGE" > /dev/null 2>&1 || true
  echo "collector: removed $WORK and the Syft image"
  exit 0
fi

EPOCH="$(date -u +%s)"
STAMP="$(date -u -d "@$EPOCH" +%Y%m%dT%H%M%SZ)"
OUT="$WORK/run"
STATE="$WORK/uploaded-images.tsv"
NEW_IMAGES="$WORK/new-images.txt"
rm -rf "$OUT" "$WORK"/*.tar.gz
mkdir -p "$OUT/images"
touch "$STATE"
: > "$NEW_IMAGES"
now() { date +%s.%N; }
elapsed() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.1f", b - a }'; }
T_START=$(now)

# --- host facts ----------------------------------------------------------------
{
  echo "host_id=$HOST_ID"
  echo "collected_at=$(date -u -d "@$EPOCH" +%FT%TZ)"
  echo "collector=rt-security 1"
  echo "kernel_running=$(uname -r)"
  echo "arch=$(uname -m)"
  echo "cpus=$(nproc)"
  echo "mem_total_mb=$(awk '/MemTotal/ {printf "%d", $2/1024}' /proc/meminfo)"
  echo "docker_root_free_mb=$(df -Pm /var/lib/docker 2> /dev/null | awk 'NR==2 {print $4}')"
  echo "reboot_required=$([ -e /var/run/reboot-required ] && echo yes || echo no)"
  # Software installed outside the package manager is invisible to the SBOM of the
  # package database; AWS CLI v2 and its certificate bundle are recorded by hand.
  echo "awscli_version=$( (aws --version 2> /dev/null || true) | cut -d' ' -f1)"
  for bundle in /usr/local/aws-cli/v2/*/dist/awscli/botocore/cacert.pem; do
    [ -e "$bundle" ] || continue
    echo "awscli_ca_bundle=$bundle sha256=$(sha256sum "$bundle" | cut -c1-16) modified=$(date -u -r "$bundle" +%F)"
  done
} > "$OUT/facts.txt"

cp /etc/os-release "$OUT/os-release" 2> /dev/null || true
cat /var/run/reboot-required.pkgs > "$OUT/reboot-required.pkgs" 2> /dev/null || true
dpkg-query -W -f='${db:Status-Abbrev} ${Package} ${Version}\n' 'linux-image-*' > "$OUT/kernel-packages.txt" 2> /dev/null || true
apt list --upgradable > "$OUT/apt-upgradable.txt" 2> /dev/null || true

# Package sources, with any embedded credentials removed.
grep -rhE '^(deb |URIs:|Suites:|Components:)' /etc/apt/sources.list /etc/apt/sources.list.d/ 2> /dev/null \
  | sed -E 's#://[^@/ ]+@#://REDACTED@#' > "$OUT/apt-sources.txt" || true

# State of automatic updates.
{
  echo "## packages"
  dpkg-query -W -f='${db:Status-Abbrev} ${Package} ${Version}\n' unattended-upgrades needrestart 2> /dev/null || true
  echo "## systemd"
  for unit in unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer; do
    enabled=$(systemctl is-enabled "$unit" 2> /dev/null | head -1 || true)
    active=$(systemctl is-active "$unit" 2> /dev/null | head -1 || true)
    echo "$unit enabled=${enabled:-unknown} active=${active:-unknown}"
  done
  echo "## apt-config"
  apt-config dump 2> /dev/null \
    | grep -E '^(APT::Periodic|Unattended-Upgrade::(Allowed-Origins|Origins-Pattern|Automatic-Reboot|Package-Blacklist))' || true
  echo "## unattended-upgrades log"
  stat -c '%y %n' /var/log/unattended-upgrades/unattended-upgrades.log 2> /dev/null || true
  tail -n 5 /var/log/unattended-upgrades/unattended-upgrades.log 2> /dev/null || true
} > "$OUT/auto-updates.txt"

# --- running containers and their images: selected fields, no environment -------
"${DOCKER[@]}" version --format 'client={{.Client.Version}} server={{.Server.Version}}' > "$OUT/docker-version.txt" 2> /dev/null || true
# `index .Config "Labels"` rather than `.Config.Labels`: newer Docker versions
# leave the key out for images without labels.
"${DOCKER[@]}" ps -q | while read -r cid; do
  "${DOCKER[@]}" inspect --format \
    '{"name":{{json .Name}},"image_id":{{json .Image}},"image_ref":{{json .Config.Image}},"started_at":{{json .State.StartedAt}},"labels":{{json (index .Config "Labels")}}}' \
    "$cid" 2>> "$OUT/errors.txt" || echo "container inspect failed: $cid" >> "$OUT/errors.txt"
done > "$OUT/containers.jsonl"

# A container can outlive its image when the image was removed or rebuilt under
# the same tag; such images are listed as missing and cannot be scanned here.
# Of the image's environment only DEPLOY_SHA is read, which the template's
# deploy sets to the deployed commit.
IMAGE_IDS=""
: > "$OUT/images-missing.txt"
for iid in $("${DOCKER[@]}" ps -q | xargs -r "${DOCKER[@]}" inspect --format '{{.Image}}' | sort -u); do
  if "${DOCKER[@]}" image inspect --format \
    '{"image_id":{{json .Id}},"repo_tags":{{json .RepoTags}},"repo_digests":{{json .RepoDigests}},"created":{{json .Created}},"size":{{json .Size}},"labels":{{json (index .Config "Labels")}},"deploy_sha":"{{range (index .Config "Env")}}{{if eq (index (split . "=") 0) "DEPLOY_SHA"}}{{index (split . "=") 1}}{{end}}{{end}}"}' \
    "$iid" 2>> "$OUT/errors.txt"; then
    IMAGE_IDS="$IMAGE_IDS $iid"
  else
    echo "$iid" >> "$OUT/images-missing.txt"
  fi
done > "$OUT/images.jsonl"

# --- SBOMs ------------------------------------------------------------------------
"${DOCKER[@]}" image inspect "$SYFT_IMAGE" > /dev/null 2>&1 || "${DOCKER[@]}" pull -q "$SYFT_IMAGE" > /dev/null
printf 'what\tseconds\texit\tbytes\n' > "$OUT/timings.tsv"

# run_syft <label> <output file> <docker run arguments...>
run_syft() {
  local label="$1" outfile="$2" t0 rc=0
  shift 2
  "${DOCKER[@]}" rm -f "$SYFT_NAME" > /dev/null 2>&1 || true
  t0=$(now)
  # One worker: Syft's default of four per CPU exceeded 1 GB on a 1.6 GB image.
  "${DOCKER[@]}" run --rm --name "$SYFT_NAME" --network none --memory "$MEM_LIMIT" --cpus "$CPU_LIMIT" \
    -e SYFT_CHECK_FOR_APP_UPDATE=false -e SYFT_PARALLELISM=1 -e SYFT_FILE_METADATA_SELECTION=none \
    "$@" > "$outfile" 2> "$outfile.err" || rc=$?
  printf '%s\t%s\t%s\t%s\n' "$label" "$(elapsed "$t0" "$(now)")" "$rc" "$(stat -c %s "$outfile")" >> "$OUT/timings.tsv"
  [ -s "$outfile.err" ] || rm -f "$outfile.err"
  return "$rc"
}

# Whether the SBOM of an image was uploaded in the last REUPLOAD_DAYS days.
uploaded_recently() {
  awk -v id="$1" -v since="$((EPOCH - REUPLOAD_DAYS * 86400))" \
    '$1 == id && $2 >= since { found = 1 } END { exit !found }' "$STATE"
}

OS_RELEASE_MOUNTS=(-v /etc/os-release:/host/etc/os-release:ro)
[ -e /usr/lib/os-release ] && OS_RELEASE_MOUNTS+=(-v /usr/lib/os-release:/host/usr/lib/os-release:ro)
run_syft host-packages "$OUT/host-packages.syft.json" \
  -v /var/lib/dpkg:/host/var/lib/dpkg:ro "${OS_RELEASE_MOUNTS[@]}" \
  "$SYFT_IMAGE" scan dir:/host -o syft-json -q || rm -f "$OUT/host-packages.syft.json"

FREE_MB=$(df -Pm /var/lib/docker 2> /dev/null | awk 'NR==2 {print $4}')
for iid in $IMAGE_IDS; do
  short="${iid#sha256:}"
  if uploaded_recently "$iid"; then
    printf '%s\t0\tuploaded-recently\t0\n' "image:$short" >> "$OUT/timings.tsv"
    continue
  fi
  size_mb=$(($("${DOCKER[@]}" image inspect --format '{{.Size}}' "$iid") / 1048576))
  if [ "$size_mb" -gt "$MAX_IMAGE_MB" ] || [ "${FREE_MB:-0}" -lt $((size_mb * 3)) ]; then
    printf '%s\t0\tskipped-size-%sMB\t0\n' "image:$short" "$size_mb" >> "$OUT/timings.tsv"
    continue
  fi
  if run_syft "image:$short" "$OUT/images/$short.syft.json" \
    -v /var/run/docker.sock:/var/run/docker.sock "$SYFT_IMAGE" scan "docker:$iid" -o syft-json -q \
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
