#!/usr/bin/env python3
"""Exercise the local OIDC -> workspace -> SMTP flow without exposing tokens."""
import argparse
import http.cookiejar
import os
import shlex
from html.parser import HTMLParser
import json
from pathlib import Path
import ssl
import time
import urllib.parse
import urllib.request
import uuid

root = Path(__file__).resolve().parents[2] / ".dev"
env = dict(line.split("=", 1) for line in (root / "dev.env").read_text().splitlines() if "=" in line)
base = "https://flenoq.localhost:8443"
jar = http.cookiejar.CookieJar()
context = ssl.create_default_context(cafile=str(root / "certs/ca.crt"))
client = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context),
    urllib.request.HTTPCookieProcessor(jar),
)

class LoginForm(HTMLParser):
    action = None
    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form" and attrs.get("id") == "kc-form-login":
            self.action = attrs.get("action")

def request(path, method="GET", body=None, headers=None):
    data = None if body is None else json.dumps(body).encode()
    h = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(base + path, data=data, method=method, headers=h)
    with client.open(req, timeout=30) as resp:
        raw = resp.read()
        return json.loads(raw) if raw else None

def main():
    parser = argparse.ArgumentParser(description="Demostración local de Flenoq")
    parser.add_argument("--client-config", action="store_true",
                        help="Crear API key y archivo privado .dev/client.env para CLI/MCP")
    args = parser.parse_args()
    client_file = root / "client.env"
    if args.client_config and client_file.exists():
        raise RuntimeError("Ya existe .dev/client.env; revoca la clave anterior antes de reemplazarlo")
    with client.open(base + "/auth/login", timeout=30) as resp:
        login_form = LoginForm()
        login_form.feed(resp.read().decode())
    if not login_form.action:
        raise RuntimeError("No se encontró el formulario de Keycloak")
    target = urllib.parse.urlsplit(login_form.action)
    if target.scheme != "https" or target.netloc != "auth.flenoq.localhost:8443":
        raise RuntimeError("Destino de autenticación inesperado")
    data = urllib.parse.urlencode({"username": "dev-user", "password": env["DEV_USER_PASSWORD"]}).encode()
    req = urllib.request.Request(login_form.action, data=data, headers={
        "Origin": "https://auth.flenoq.localhost:8443",
        "Referer": "https://auth.flenoq.localhost:8443/",
    })
    with client.open(req, timeout=30) as resp:
        resp.read()
    csrf = next(c.value for c in jar if c.name == "__Host-flenoq-csrf")
    headers = {"X-CSRF-Token": csrf}
    user = request("/v1/me")
    print("✓ Sesión OIDC:", user["id"])
    tenant = request("/v1/tenants", "POST", {"name": "Demo " + uuid.uuid4().hex[:8]}, headers)["id"]
    workspace = request(f"/v1/tenants/{tenant}/workspaces", "POST", {"name": "Demo"}, headers)["id"]
    print("✓ Workspace solicitado:", workspace)
    for _ in range(90):
        spaces = request(f"/v1/tenants/{tenant}/workspaces")
        state = next((w["state"] for w in spaces if w["id"] == workspace), "")
        if state == "active":
            break
        if state == "failed":
            raise RuntimeError("Falló el aprovisionamiento; consultar logs del worker")
        time.sleep(2)
    else:
        raise RuntimeError("Tiempo de aprovisionamiento agotado")
    print("✓ Workspace activo")
    prefix = f"/v1/tenants/{tenant}/workspaces/{workspace}"
    if args.client_config:
        key = request(prefix + "/keys", "POST", {
            "name": "CLI local", "permissions": ["messages:read", "messages:send", "test:read"],
        }, headers)
        values = {
            "FLENOQ_API_URL": base,
            "FLENOQ_TENANT_ID": tenant,
            "FLENOQ_WORKSPACE_ID": workspace,
            "FLENOQ_API_KEY": key["secret"],
            "FLENOQ_CA_FILE": str(root / "certs/ca.crt"),
        }
        fd = os.open(client_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            for name, value in values.items():
                f.write(f"export {name}={shlex.quote(value)}\n")
        print("✓ Configuración privada creada en .dev/client.env")

    request(prefix + "/smtp", "PUT", {
        "host": "mailpit", "port": 1025, "from": "Flenoq <demo@example.test>",
        "username": "", "password": "", "tls": "starttls",
    }, headers)
    request(prefix + "/smtp/test", "POST", headers=headers)
    print("✓ SMTP TLS verificado")
    template = request(prefix + "/templates", "POST", {
        "name": "Bienvenida", "subject": "Hola {{.Name}}", "html": "<p>Hola {{.Name}}</p>",
    }, headers)
    message = request(prefix + "/messages", "POST", {
        "to": "recipient@example.test", "template_version_id": template["version_id"],
        "variables": {"Name": "Flenoq"},
    }, {**headers, "Idempotency-Key": str(uuid.uuid4())})
    print("✓ Mensaje en cola:", message["id"])
    for _ in range(60):
        result = request(prefix + "/messages/" + message["id"])
        if result["status"] in ("accepted", "failed", "unknown"):
            print("✓ Estado final:", result["status"])
            if result["status"] != "accepted":
                raise RuntimeError("El proveedor no aceptó el mensaje")
            print("Abrir http://localhost:8025 para verlo en Mailpit")
            return
        time.sleep(2)
    raise RuntimeError("Tiempo de entrega agotado")

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Do not print URLs, request bodies, tokens or passwords.
        print("Demostración fallida:", type(exc).__name__)
        raise SystemExit(1)
