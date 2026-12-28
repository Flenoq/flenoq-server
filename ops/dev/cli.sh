#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
if [ ! -f .dev/dev.env ]; then
  python3 ops/dev/init.py
fi
exec docker compose --env-file .dev/dev.env -p flenoq-cli-local \
  -f compose.yaml -f compose.cli.yaml "$@"
