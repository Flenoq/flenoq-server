#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
python3 ops/dev/init.py
public_url=https://flenoq.localhost:8443
./ops/dev/compose.sh up --build -d
./ops/dev/compose.sh exec -T proxy caddy reload --config /etc/caddy/Caddyfile >/dev/null
for attempt in $(seq 1 90); do
  if curl --noproxy '*' --cacert .dev/certs/ca.crt -fsS \
    "$public_url/health/ready" >/dev/null 2>&1; then
    if [ "${FLENOQ_DEV_LOCAL_ONLY:-0}" != "1" ] && [ "${FLENOQ_DEV_ONBOARDING:-0}" != "1" ]; then
      python3 ops/dev/configure-oidc.py
    fi
    ./ops/dev/compose.sh ps
    echo "Flenoq disponible en $public_url"
    exit 0
  fi
  sleep 2
done
echo "La API no está lista. Consulta: ./ops/dev/compose.sh logs api worker keycloak proxy" >&2
exit 1
