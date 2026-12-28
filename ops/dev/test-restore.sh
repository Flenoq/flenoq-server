#!/bin/sh
# Creates and destroys a dedicated disposable PostgreSQL container.
set -eu
cd "$(dirname "$0")/../.."
password=$(openssl rand -hex 24)
id=$(docker run -d --rm -e POSTGRES_PASSWORD="$password" -p 127.0.0.1::5432 postgres:17-alpine)
trap 'docker rm -f "$id" >/dev/null 2>&1 || true' EXIT
port=$(docker port "$id" 5432/tcp | sed 's/.*://')
for i in $(seq 1 60); do
  docker exec "$id" pg_isready -U postgres >/dev/null 2>&1 && break
  sleep 1
done
TEST_RESTORE_CONTAINER="$id" TEST_DATABASE_URL="postgres://postgres:$password@127.0.0.1:$port/postgres?sslmode=disable" \
  go test -count=1 -run '^TestRestoreDisposable$' ./internal/modules/provisioning
