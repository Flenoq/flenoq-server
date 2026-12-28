#!/usr/bin/env python3
"""Generate local-only credentials, certificates and Keycloak realm."""
import base64
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

root = Path(".dev")
root.mkdir(mode=0o700, exist_ok=True)
os.chmod(root, 0o700)
envfile = root / "dev.env"

def ensure_proxy_certificate():
    """Upgrade an existing local certificate without replacing the local CA."""
    certs = root / "certs"
    cert = certs / "proxy.crt"
    names = subprocess.check_output(
        ["openssl", "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName"],
        text=True,
    )
    if "DNS:flenoq.localhost" in names:
        return
    with tempfile.TemporaryDirectory(dir=certs) as tmp:
        tmp = Path(tmp)
        (tmp / "extensions").write_text(
            "subjectAltName=DNS:flenoq.localhost,DNS:auth.flenoq.localhost\nextendedKeyUsage=serverAuth\n"
        )
        openssl("req", "-new", "-key", str(certs / "proxy.key"),
                "-subj", "/CN=flenoq-dev-proxy", "-out", str(tmp / "proxy.csr"))
        openssl("x509", "-req", "-in", str(tmp / "proxy.csr"),
                "-CA", str(certs / "ca.crt"), "-CAkey", str(certs / "ca.key"),
                "-CAcreateserial", "-days", "365", "-extfile", str(tmp / "extensions"),
                "-out", str(tmp / "proxy.crt"))
        cert.write_bytes((tmp / "proxy.crt").read_bytes())

def openssl(*args):
    subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)
def write_login(values):
    login = root / "login.txt"
    if not login.exists():
        with login.open("x") as f:
            os.chmod(login, 0o600)
            f.write("Usuario: dev-user\nContraseña: " + values["DEV_USER_PASSWORD"] + "\n")

if envfile.exists():
    existing = dict(line.split("=", 1) for line in envfile.read_text().splitlines() if "=" in line)
    write_login(existing)
    ensure_proxy_certificate()
    print("Configuración local existente; se conserva.")
    raise SystemExit(0)

values = {
    f"DEV_{name}_PASSWORD": secrets.token_hex(24)
    for name in (
        "POSTGRES", "MIGRATOR", "API", "WORKER", "OPERATOR",
        "PROVISIONER", "KEYCLOAK_DB", "KEYCLOAK_ADMIN", "USER",
    )
}
values["DEV_ENCRYPTION_KEY"] = base64.b64encode(secrets.token_bytes(32)).decode()
with envfile.open("x") as f:
    os.chmod(envfile, 0o600)
    for key, value in values.items():
        f.write(f"{key}={value}\n")

write_login(values)
certs = root / "certs"
certs.mkdir(mode=0o700, exist_ok=True)
openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
        "-subj", "/CN=Flenoq local development CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-keyout", str(certs / "ca.key"), "-out", str(certs / "ca.crt"))
os.chmod(certs / "ca.key", 0o600)
for name, sans in (
    ("proxy", "DNS:flenoq.localhost,DNS:auth.flenoq.localhost"),
    ("smtp", "DNS:mailpit"),
):
    key, csr, crt, ext = (certs / f"{name}.{suffix}" for suffix in ("key", "csr", "crt", "ext"))
    ext.write_text(f"subjectAltName={sans}\nextendedKeyUsage=serverAuth\n")
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-subj", f"/CN=flenoq-dev-{name}", "-keyout", str(key), "-out", str(csr))
    openssl("x509", "-req", "-in", str(csr), "-CA", str(certs / "ca.crt"),
            "-CAkey", str(certs / "ca.key"), "-CAcreateserial", "-days", "365",
            "-extfile", str(ext), "-out", str(crt))
    # Bind-mounted into non-root containers; the containing host directory is 0700.
    os.chmod(key, 0o644)
    csr.unlink()
    ext.unlink()

realm = {
    "realm": "flenoq", "enabled": True,
    "sslRequired": "external",
    "clients": [{
        "clientId": "flenoq-dev", "enabled": True, "publicClient": True,
        "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
        "redirectUris": ["https://flenoq.localhost:8443/auth/callback"],
        "attributes": {"pkce.code.challenge.method": "S256"},
    }],
    "users": [{
        "username": "dev-user", "enabled": True, "email": "dev@example.test",
        "emailVerified": True, "firstName": "Dev", "lastName": "User",
        "credentials": [{"type": "password", "value": values["DEV_USER_PASSWORD"], "temporary": False}],
    }],
}
realmfile = root / "flenoq-realm.json"
realmfile.write_text(json.dumps(realm))
os.chmod(realmfile, 0o644)
print("Configuración local generada en .dev/ (no se versiona).")
