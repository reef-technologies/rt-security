#!/usr/bin/env bash
# Runs the collector once a day: first START_DELAY seconds after the container starts, so
# that a deploy has started the project's containers by then, then every INTERVAL seconds.
# RUN_ONCE=1 runs it once and exits with its exit code.
# Without HOST_ID and an upload credential it stays idle instead of restarting in a loop,
# so that a project can take the template change before its host gets a credential.
set -u
START_DELAY="${START_DELAY:-300}"
INTERVAL="${INTERVAL:-86400}"

if [ -z "${HOST_ID:-}" ] || { [ -z "${PUT_URL:-}" ] && [ -z "${AWS_ACCESS_KEY_ID:-}" ] && [ "${DRY_RUN:-0}" != "1" ]; }; then
  echo "collector: not configured, idle: set HOST_ID and the upload credential (see README.md)" >&2
  exec sleep infinity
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
