#!/usr/bin/env bash
# Installs the collector on this machine with systemd and Docker, lets it update, and removes it.
# For a GitHub runner: it needs sudo, and it writes to /etc, /usr/local/sbin and /var/lib.
#
# Usage: test_collector_install.sh <image of the collector>
#
# A registry on this machine stands for ghcr.io, and two small images for cosign: one accepts every
# signature, the other none. The upload is left out (DRY_RUN).
set -euo pipefail
[ "${GITHUB_ACTIONS:-}" = true ] || { echo "only for a GitHub runner"; exit 2; }
BUILT="$1"
SCRIPT="$(cd "$(dirname "$0")/.." && pwd)/collector/rt-security-collector.sh"
IMAGE=localhost:5000/rt-security-collector
WORK=$(mktemp -d)
UNIT=rt-security-collector.service

check() { echo "ok: $1"; }
wrong() { echo "WRONG: $1"; sudo journalctl -u "$UNIT" --no-pager | tail -n 60; exit 1; }

# release <name> [Dockerfile lines]: pushes a new release with the tag that the hosts follow, built at BUILT_AT.
release() {
  printf 'FROM %s\nLABEL release=%s\n%s\n' "$BUILT" "$1" "${2:-}" | docker build -q -t "$IMAGE:1" \
    --build-arg SOURCE_DATE_EPOCH="${BUILT_AT:-$(date +%s)}" - > /dev/null
  docker push "$IMAGE:1" | sed -nE 's/.* digest: (sha256:[0-9a-f]{64}) .*/\1/p'
}

# cosign <accept|refuse>: which stand-in the unit uses from now on.
cosign() {
  sudo mkdir -p "/etc/systemd/system/$UNIT.d"
  sudo tee "/etc/systemd/system/$UNIT.d/test.conf" > /dev/null << EOF
[Service]
Environment=RT_SECURITY_IMAGE=$IMAGE RT_SECURITY_COSIGN=cosign:$1 RT_SECURITY_PAUSE=0 RT_SECURITY_DRY_RUN=1
EOF
  sudo systemctl daemon-reload
}

# finished: waits until the unit has ended, and checks that it ended well.
finished() {
  for _ in $(seq 150); do
    [ "$(systemctl show -p SubState --value "$UNIT")" != dead ] || break
    [ "$(systemctl show -p SubState --value "$UNIT")" != auto-restart ] || wrong "the run failed"
    sleep 2
  done
  [ "$(systemctl show -p Result --value "$UNIT")" = success ] || wrong "the run ended with an error"
}

good() { sudo cat /var/lib/rt-security-collector/good; }

# unpack: the newest record, from the collector's volume, into a new directory.
unpack() {
  RECORD=$(mktemp -d -p "$WORK")
  docker run --rm -v rt-security-collector:/from:ro --entrypoint bash "$BUILT" -c 'cat "$(ls /from/*.tar.gz | tail -n 1)"' \
    | tar -xzf - -C "$RECORD"
}

docker run -d --name registry -p 5000:5000 "${REGISTRY_IMAGE:-registry:3}" > /dev/null
printf 'FROM %s\nENTRYPOINT ["/bin/true"]\n' "$BUILT" | docker build -q -t cosign:accept - > /dev/null
printf 'FROM %s\nENTRYPOINT ["/bin/false"]\n' "$BUILT" | docker build -q -t cosign:refuse - > /dev/null
for _ in $(seq 20); do curl -fsS localhost:5000/v2/ > /dev/null 2>&1 && break; sleep 1; done
printf "LOKI_URL=https://loki.reef.pl\nLOKI_USER='rt|server_group=runner;env=test'\nLOKI_PASSWORD=not-a-password\n" \
  > "$WORK/.env"

first=$(release first)
cosign refuse
sudo "$SCRIPT" install --login-file "$WORK/.env" --owner somebody --min-age-hours 0
for _ in $(seq 60); do
  [ "$(systemctl show -p SubState --value "$UNIT")" != auto-restart ] || break
  sleep 1
done
[ "$(systemctl show -p SubState --value "$UNIT")" = auto-restart ] || wrong "a failed first run is not tried again"
# The next deploy of the project must not wait for that.
sudo timeout 30 "$SCRIPT" install --login-file "$WORK/.env" || wrong "install waits, or fails, after a failed run"
sudo systemctl stop "$UNIT"
check "failed first run"

cosign accept
sudo systemctl start "$UNIT"
systemctl is-enabled rt-security-collector.timer > /dev/null || wrong "the timer is not enabled"
systemctl list-timers --all rt-security-collector.timer --no-pager
finished
[ "$(good)" = "$first" ] || wrong "the first release is not the one that worked"
unpack
cd "$RECORD"
ls -l . images
grep -qF 'host_id=rt|server_group=runner;env=test' facts.txt || wrong "the host's name"
grep -q "^update=updated to $first" facts.txt || wrong "the state of the update in the record"
grep -q '^owner=somebody$' facts.txt || wrong "the owner in the record"
grep -qE '^kernel_running=.+' facts.txt || wrong "the kernel"
grep -q '^reboot_required=' facts.txt || wrong "whether a reboot is needed"
grep -q '^ID=ubuntu' os-release || wrong "the OS release"
test -s kernel-packages.txt || wrong "the kernel packages"
python3 - << 'PYTHON' || wrong "the SBOMs"
import glob, json
host = json.load(open("host-packages.syft.json"))
assert len(host["artifacts"]) > 100, len(host["artifacts"])
images = glob.glob("images/*.syft.json")
assert images, "no image was scanned"
for path in ["host-packages.syft.json", *images]:
    sbom = json.load(open(path))
    # No image configuration, which may hold secrets, and no lists of package files.
    assert not any("files" in (a.get("metadata") or {}) for a in sbom["artifacts"]), path
    if path in images:
        metadata = sbom["source"]["metadata"]
        assert metadata["imageID"] and not {"config", "manifest"} & metadata.keys(), sorted(metadata)
PYTHON
# The collector itself runs, so it is in the list.
grep -q rt-security-collector containers.jsonl || wrong "the running containers"
if docker ps -a --format '{{.Names}}' | grep -q '^rt-security-collector$'; then wrong "a container stayed"; fi
check "first run"

second=$(release second)
sudo systemctl start "$UNIT"
finished
[ "$(good)" = "$second" ] || wrong "it did not take the second release"
check "update"

broken=$(release broken 'RUN printf "#!/bin/sh\nexit 1\n" > /usr/local/bin/entrypoint.sh')
sudo systemctl start "$UNIT"
finished
[ "$(good)" = "$second" ] || wrong "a broken release replaced the one that worked"
unpack
grep -q "^update=failed: $broken" "$RECORD/facts.txt" || wrong "the record does not tell of the broken release"
check "broken release"

unsigned=$(release unsigned)
cosign refuse
sudo systemctl start "$UNIT"
finished
[ "$(good)" = "$second" ] || wrong "an image without a signature was taken"
unpack
grep -q "^update=refused: no valid signature on $unsigned" "$RECORD/facts.txt" || wrong "the refusal in the record"
check "refused signature"

# Releases that follow each other faster than the wait: the host takes the one that it has waited for.
cosign accept
earlier=$(BUILT_AT=$(date -d '2 hours ago' +%s) release earlier)
newer=$(release newer)
sudo "$SCRIPT" install --login-file "$WORK/.env" --min-age-hours 1
echo "$earlier" | sudo tee /var/lib/rt-security-collector/waiting > /dev/null
sudo systemctl start "$UNIT"
finished
[ "$(good)" = "$earlier" ] || wrong "it did not take the release that it has waited for"
[ "$(sudo cat /var/lib/rt-security-collector/waiting)" = "$newer" ] || wrong "it does not wait for the newer release"
check "releases faster than the wait"

sudo "$SCRIPT" remove
for path in /etc/systemd/system/$UNIT /etc/systemd/system/rt-security-collector.timer \
  /usr/local/sbin/rt-security-collector /etc/rt-security-collector /var/lib/rt-security-collector; do
  if sudo test -e "$path"; then wrong "$path stayed"; fi
done
if docker volume ls -q | grep -q '^rt-security-collector$'; then wrong "the volume stayed"; fi
check "removal"
