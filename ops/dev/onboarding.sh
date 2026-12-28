#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
export FLENOQ_DEV_ONBOARDING=1
if [ "${1:-}" = "up" ]; then
  shift
  [ "$#" -eq 0 ] || { echo "Uso: $0 up" >&2; exit 2; }
  exec ./ops/dev/up.sh
fi
exec ./ops/dev/compose.sh "$@"
