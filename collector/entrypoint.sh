#!/usr/bin/env bash
# Runs the collector once a day: first START_DELAY seconds after the container starts, so
# that a deploy has started the project's containers by then, then every INTERVAL seconds.
# RUN_ONCE=1 runs it once and exits with its exit code.
# Without a host ID, a store and a credential (an access key or an EC2 instance role) it stays
# idle instead of restarting in a loop, so that a project can take the template change
# before its host is set up.
set -u
START_DELAY="${START_DELAY:-300}"
INTERVAL="${INTERVAL:-86400}"

idle() {
  echo "collector: not configured, idle: $1 (see README.md)" >&2
  exec sleep infinity
}

[ -n "${HOST_ID:-}" ] || idle "set HOST_ID"
if [ -z "${PUT_URL:-}" ] && [ "${DRY_RUN:-0}" != "1" ]; then
  # The metadata service may answer late right after boot: three tries.
  for attempt in 1 2 3; do
    upload=$(python3 /usr/local/bin/presign.py check 2>&1) && break
    [ "$attempt" = 3 ] && idle "${upload#presign: }"
    sleep 10
  done
  echo "collector: host $HOST_ID uploads to ${upload}"
fi
if [ "${RUN_ONCE:-0}" = "1" ]; then
  exec /usr/local/bin/collector.sh
fi
echo "collector: first run in ${START_DELAY} s, then every ${INTERVAL} s"
sleep "$START_DELAY"
while true; do
  /usr/local/bin/collector.sh || echo "collector: run failed with exit code $?" >&2
  sleep "$INTERVAL"
done
