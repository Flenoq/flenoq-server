#!/bin/bash
# Disposable PostgreSQL + API + dashboard proxy; never uses the development volume.
set -eu
cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
chmod 700 "$tmp"
pid=""; dash=""; id=""
cleanup() {
  [ -z "$dash" ] || kill "$dash" 2>/dev/null || true
  [ -z "$pid" ] || kill "$pid" 2>/dev/null || true
  [ -z "$id" ] || docker rm -f "$id" >/dev/null 2>&1 || true
  python3 -c 'import shutil,sys; shutil.rmtree(sys.argv[1])' "$tmp"
}
trap cleanup EXIT
p=$(openssl rand -hex 24); a=$(openssl rand -hex 24)
w=$(openssl rand -hex 24); o=$(openssl rand -hex 24)
id=$(docker run -d --rm -e POSTGRES_PASSWORD="$p" -p 127.0.0.1::5432 postgres:17-alpine)
port=$(docker port "$id" 5432/tcp | sed 's/.*://')
for i in $(seq 1 60); do
  docker exec "$id" pg_isready -U postgres >/dev/null 2>&1 && break
  sleep 1
done
base="127.0.0.1:$port/postgres?sslmode=disable"
FLENOQ_MIGRATION_DSN="postgres://postgres:$p@$base" go run ./cmd/flenoq migrate-system >/dev/null
docker exec "$id" psql -U postgres -v ON_ERROR_STOP=1 -c "CREATE ROLE api LOGIN PASSWORD '$a'; CREATE ROLE worker LOGIN PASSWORD '$w'; CREATE ROLE operator LOGIN PASSWORD '$o';" >/dev/null
docker exec -i "$id" psql -U postgres -v ON_ERROR_STOP=1 -v api_role=api -v worker_role=worker -v operator_role=operator < ops/system-grants.sql >/dev/null
go build -o "$tmp/server" ./cmd/flenoq
ports=$(python3 -c 'import socket;a=socket.socket();b=socket.socket();a.bind(("127.0.0.1",0));b.bind(("127.0.0.1",0));print(a.getsockname()[1],b.getsockname()[1])')
read -r hp dp <<< "$ports"
FLENOQ_SYSTEM_DSN="postgres://api:$a@$base" FLENOQ_PUBLIC_URL=https://example.test FLENOQ_ENCRYPTION_KEY="$(openssl rand -base64 32)" FLENOQ_HTTP_ADDR="127.0.0.1:$hp" "$tmp/server" > "$tmp/log" 2>&1 & pid=$!
(cd ../flenoq-dashboard && exec env FLENOQ_INTERNAL_URL="http://127.0.0.1:$hp" PORT="$dp" bun server.ts) > "$tmp/dashboard.log" 2>&1 & dash=$!
python3 - "$tmp/log" "$dp" <<'PY'
import json,sys,time,urllib.request,urllib.error
log,port=sys.argv[1:]; base="http://127.0.0.1:"+port
for i in range(100):
 try:
  with urllib.request.urlopen(base+"/auth/options",timeout=1) as r: options=json.load(r)
  break
 except Exception: time.sleep(.2)
else: raise SystemExit("Dashboard proxy did not start")
assert options["setup_stage"] == "token" and not options["oidc"]
with urllib.request.urlopen(base+"/.well-known/oauth-protected-resource/mcp") as r:
 metadata=json.load(r)
assert metadata["resource"]=="https://example.test/mcp"
with urllib.request.urlopen(base+"/.well-known/oauth-authorization-server") as r:
 assert json.load(r)["issuer"]=="https://example.test"
try:
 urllib.request.urlopen(urllib.request.Request(base+"/mcp",data=b"{}",method="POST"))
 raise AssertionError("MCP accepted an unauthenticated request")
except urllib.error.HTTPError as e:
 assert e.code==401 and "resource_metadata=" in e.headers["WWW-Authenticate"]

events=[json.loads(line) for line in open(log) if line.startswith("{")]
token=next(e["bootstrap_token"] for e in events if "bootstrap_token" in e)
cookies={}
def post(path, body, expected):
 headers={"Origin":"https://example.test","Content-Type":"application/json",
          "Cookie":"; ".join(k+"="+v for k,v in cookies.items())}
 if "__Host-flenoq-csrf" in cookies: headers["X-CSRF-Token"]=cookies["__Host-flenoq-csrf"]
 req=urllib.request.Request(base+path,data=json.dumps(body).encode(),headers=headers)
 with urllib.request.urlopen(req) as r:
  assert r.status==expected
  for value in r.headers.get_all("Set-Cookie",[]):
   from http.cookies import SimpleCookie
   parsed=SimpleCookie(); parsed.load(value)
   for k,v in parsed.items(): cookies[k]=v.value
  return r.read()
def stage():
 req=urllib.request.Request(base+"/auth/options",headers={"Cookie":"; ".join(k+"="+v for k,v in cookies.items())})
 with urllib.request.urlopen(req) as r: return json.load(r)["setup_stage"]
post("/auth/bootstrap/token",{"token":token},204)
assert stage()=="owner"
post("/auth/bootstrap/owner",{"email":"owner@example.test","password":"a long test password"},204)
assert stage()=="tenant"
post("/auth/bootstrap/tenant",{"name":"Tenant"},200)
assert stage()=="workspace"
post("/auth/bootstrap/finish",{"workspace":"Workspace"},204)
assert stage()=="complete"
print("Bootstrap por etapas sin OIDC mediante dashboard y rol SQL restringido: correcto")
PY
