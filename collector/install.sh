#!/usr/bin/env bash
# Install or update the host collector and its daily timer. Run as root on the host,
# from a copy of this directory. /etc/rt-security-collector/env must exist first:
# it holds HOST_ID, SYFT_IMAGE, BUCKET, AWS_DEFAULT_REGION, AWS_ACCESS_KEY_ID and
# AWS_SECRET_ACCESS_KEY, readable by root only.
#
# Usage: install.sh          install or update, then enable the timer
#        install.sh remove   stop and remove the collector, its timer and its data;
#                            the env file stays until it is deleted by hand
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE=/etc/rt-security-collector/env
UNITS=/etc/systemd/system

if [ "${1:-}" = "remove" ]; then
  systemctl disable --now rt-security-collector.timer 2> /dev/null || true
  if [ -r "$ENV_FILE" ]; then
    # shellcheck disable=SC1090
    (set -a && . "$ENV_FILE" && CLEANUP=1 /usr/local/lib/rt-security-collector/collector.sh) || true
  fi
  rm -f "$UNITS/rt-security-collector.service" "$UNITS/rt-security-collector.timer"
  rm -rf /usr/local/lib/rt-security-collector /var/lib/rt-security-collector
  systemctl daemon-reload
  echo "install: removed the collector; $ENV_FILE is left in place"
  exit 0
fi

if [ ! -f "$ENV_FILE" ]; then
  echo "install: create $ENV_FILE first" >&2
  exit 2
fi
if [ "$(stat -c %a "$ENV_FILE")" != 600 ] || [ "$(stat -c %U "$ENV_FILE")" != root ]; then
  echo "install: $ENV_FILE must belong to root with mode 600" >&2
  exit 2
fi
install -d -m 0755 /usr/local/lib/rt-security-collector
install -m 0755 "$HERE/collector.sh" /usr/local/lib/rt-security-collector/collector.sh
install -m 0644 "$HERE/rt-security-collector.service" "$HERE/rt-security-collector.timer" "$UNITS/"
systemctl daemon-reload
systemctl enable --now rt-security-collector.timer
systemctl list-timers rt-security-collector.timer --no-pager
