#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
if [ "${FLENOQ_DEV_ONBOARDING:-0}" = "1" ]; then
  exec docker compose --env-file .dev/dev.env -p flenoq-onboarding \
    -f compose.yaml -f compose.local.yaml -f compose.onboarding.yaml "$@"
fi
if [ "${FLENOQ_DEV_LOCAL_ONLY:-0}" = "1" ]; then
  exec docker compose --env-file .dev/dev.env -f compose.yaml -f compose.local.yaml "$@"
fi
exec docker compose --env-file .dev/dev.env "$@"
