#!/usr/bin/env bash
# Runs the collector once a day: first START_DELAY seconds after the container starts, so
# that a deploy has started the project's containers by then, then every INTERVAL seconds.
# Up to SPREAD seconds more, at random, keep hosts that start together from uploading at once.
# RUN_ONCE=1 runs it once and exits with its exit code.
# RETRY is the delay after a failed run, so that one failure does not cost a day's record.
# A run that takes longer than RUN_TIMEOUT has hung, and is stopped.
# Without a gateway login, or a host ID, a store and a credential of its own, it stays idle
# instead of restarting in a loop, so that a project can take the template change before its
# host is set up.
set -u
START_DELAY="${START_DELAY:-300}"
SPREAD="${SPREAD:-300}"
INTERVAL="${INTERVAL:-86400}"
RETRY="${RETRY:-3600}"
RUN_TIMEOUT="${RUN_TIMEOUT:-21600}"
BIN="$(dirname "$(readlink -f "$0")")"

idle() {
  echo "collector: not configured, idle: $1 (see README.md)" >&2
  [ "${RUN_ONCE:-0}" = "1" ] && exit 3
}

if [ -z "${HOST_ID:-}${GATEWAY_USER:-}" ]; then
  idle "set GATEWAY_USER and GATEWAY_PASSWORD, or HOST_ID"
  exec sleep infinity
fi
if [ -z "${PUT_URL:-}" ] && [ "${DRY_RUN:-0}" != "1" ]; then
  # The metadata service may answer late right after boot, and a role can be attached later.
  attempt=1
  until upload=$(python3 "$BIN/presign.py" check 2>&1); do
    if [ "$attempt" -lt 3 ]; then
      sleep 10
    else
      idle "${upload#presign: }"
      sleep "$RETRY"
    fi
    attempt=$((attempt + 1))
  done
  echo "collector: uploads to ${upload}"
fi
if [ "${RUN_ONCE:-0}" = "1" ]; then
  exec timeout -k 60 "$RUN_TIMEOUT" "$BIN/collector.sh"
fi
delay=$((START_DELAY + (SPREAD > 0 ? RANDOM % SPREAD : 0)))
echo "collector: first run in ${delay} s, then every ${INTERVAL} s"
sleep "$delay"
while true; do
  if timeout -k 60 "$RUN_TIMEOUT" "$BIN/collector.sh"; then
    sleep "$INTERVAL"
  else
    echo "collector: run failed with exit code $?, next try in ${RETRY} s" >&2
    sleep "$RETRY"
  fi
done
