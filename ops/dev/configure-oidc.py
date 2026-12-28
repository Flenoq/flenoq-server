#!/usr/bin/env python3
"""Reconcile the local Keycloak redirect URI after realm import."""
import json
import os
from pathlib import Path
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

root = Path(".dev")
env = dict(line.split("=", 1) for line in (root / "dev.env").read_text().splitlines() if "=" in line)
context = ssl.create_default_context(cafile=str(root / "certs/ca.crt"))
client = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context)
)
issuer = "https://auth.flenoq.localhost:8443"


def request(path, method="GET", data=None, headers=None):
    req = urllib.request.Request(issuer + path, data=data, method=method, headers=headers or {})
    with client.open(req, timeout=10) as response:
        body = response.read()
        return json.loads(body) if body else None


form = urllib.parse.urlencode({
    "client_id": "admin-cli", "grant_type": "password",
    "username": "dev-admin", "password": env["DEV_KEYCLOAK_ADMIN_PASSWORD"],
}).encode()
for attempt in range(60):
    try:
        token = request("/realms/master/protocol/openid-connect/token", "POST", form,
                        {"Content-Type": "application/x-www-form-urlencoded"})["access_token"]
        break
    except (urllib.error.URLError, TimeoutError):
        if attempt == 59:
            raise RuntimeError("Keycloak local no está disponible") from None
        time.sleep(2)
headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
clients = request("/admin/realms/flenoq/clients?clientId=flenoq-dev", headers=headers)
if len(clients) != 1:
    raise RuntimeError("No se encontró el cliente OIDC local")
path = "/admin/realms/flenoq/clients/" + clients[0]["id"]
config = request(path, headers=headers)
old = "https://api.flenoq.localhost:8443/auth/callback"
new = "https://flenoq.localhost:8443/auth/callback"
uris = [uri for uri in config.get("redirectUris", []) if uri != old]
if new not in uris:
    uris.append(new)
if uris != config.get("redirectUris", []):
    config["redirectUris"] = uris
    request(path, "PUT", json.dumps(config).encode(), headers)

# Preserve the scoped key and all other local configuration.
client_env = root / "client.env"
if client_env.exists():
    content = client_env.read_text()
    old_line = "export FLENOQ_API_URL=https://api.flenoq.localhost:8443"
    if old_line + "\n" in content:
        client_env.write_text(content.replace(old_line + "\n",
            "export FLENOQ_API_URL=https://flenoq.localhost:8443\n"))
print("OIDC local configurado para el dominio único.")
