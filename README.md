# Flenoq Server

Monolito modular Go. API y worker son modos del mismo ejecutable. El contrato HTTP está en [api/openapi.yaml](api/openapi.yaml). No ejecutar en producción sin revisar permisos, backups y configuración de la instalación.

## Ver Flenoq en funcionamiento (Docker Compose local)

Requisitos: Docker Compose, Python 3, OpenSSL y curl. Solo para desarrollo: Keycloak usa `start-dev`, TLS y credenciales generadas localmente. No usar este Compose en producción.

```sh
./ops/dev/up.sh
python3 ops/dev/demo.py
```

Abre https://flenoq.localhost:8443 para la consola. En una instalación vacía,
busca `bootstrap_token` en los logs de API y úsalo una sola vez en el formulario
inicial. Protege esos logs como secretos. El asistente verifica el token,
crea el propietario y su sesión, y después solicita el tenant. Crear el
workspace es opcional. Las instalaciones ya inicializadas no se reinicializan.

Para probar el primer arranque sin borrar datos existentes, detén primero el
entorno normal para liberar el dominio y puerto públicos:

```sh
./ops/dev/compose.sh stop
./ops/dev/onboarding.sh up
./ops/dev/onboarding.sh logs api
```

Abre https://flenoq.localhost:8443. Este proyecto Compose separado usa el mismo
dominio público, su propio volumen PostgreSQL y no inicia OIDC. No pueden estar
ambos proyectos activos simultáneamente. Copia el token de los logs
solo en el formulario local; no lo compartas. Repetir `up` conserva los datos.
`./ops/dev/onboarding.sh stop` detiene únicamente este entorno.

Para desarrollo sin OIDC:

```sh
FLENOQ_DEV_LOCAL_ONLY=1 ./ops/dev/up.sh
FLENOQ_DEV_LOCAL_ONLY=1 ./ops/dev/compose.sh ps
```

Si ya tenías Keycloak levantado, detenlo explícitamente con
`./ops/dev/compose.sh stop keycloak`. El modo local conserva el volumen existente;
no borres datos para repetir el bootstrap. Para probar un primer arranque usa
una instancia PostgreSQL desechable y vacía.

La demo inicia sesión en Keycloak, crea un tenant y workspace, espera su aprovisionamiento, configura SMTP TLS, crea una plantilla y envía un mensaje a Mailpit. Requiere una instalación ya inicializada y permisos para crear tenants. Cada ejecución crea recursos nuevos en el entorno local.

- Bandeja de mensajes: http://localhost:8025
- API: https://flenoq.localhost:8443/health/ready
- Inicio de sesión: https://flenoq.localhost:8443/auth/login
- Keycloak: https://auth.flenoq.localhost:8443

El certificado de desarrollo está firmado por `.dev/certs/ca.crt`. Para navegar sin advertencias, confiar explícitamente en esa CA local en el navegador; no reutilizarla fuera de desarrollo. Las credenciales del usuario de demo están en `.dev/login.txt` (archivo privado); no subir ni compartir `.dev/`. La demo Python usa la CA directamente y no requiere instalarla en el sistema.

```sh
./ops/dev/compose.sh ps
./ops/dev/compose.sh logs -f api worker
./ops/dev/compose.sh down
```

`down` conserva la base en el volumen local. No usar `down -v` salvo que se quiera borrar todos los datos del entorno de desarrollo.

## Desarrollo

Requiere Go 1.24 y PostgreSQL 17. Para probar únicamente la sonda:

```sh
go run ./cmd/flenoq
curl http://localhost:8080/health/live
go test ./...
go vet ./...
```

Sin `FLENOQ_SYSTEM_DSN` la API solo expone la sonda y el worker no procesa trabajos. La sonda indica vida del proceso, no disponibilidad de dependencias.

## Configuración

Inyectar secretos mediante el entorno o el gestor de secretos del despliegue; no guardarlos en Git ni imprimirlos.

| Variable | Uso |
|---|---|
| FLENOQ_MODE | api (predeterminado) o worker |
| FLENOQ_HTTP_ADDR | Dirección HTTP, por defecto :8080 |
| FLENOQ_PUBLIC_URL | Origen HTTPS público exacto, sin barra final; obligatorio |
| FLENOQ_SHUTDOWN_TIMEOUT | Duración Go positiva, por defecto 10s |
| FLENOQ_SYSTEM_DSN | Rol de ejecución de sistema; en el worker usar su propio rol |
| FLENOQ_MIGRATION_DSN | Solo para migrate-system, rol de migración de sistema |
| FLENOQ_PROVISIONER_DSN | Solo worker de provisión y operaciones administrativas; base de mantenimiento PostgreSQL |
| FLENOQ_OPERATOR_DSN | Solo CLI de cuotas, rol de operador autorizado |
| FLENOQ_OIDC_ISSUER | Issuer OIDC HTTPS opcional de la instalación |
| FLENOQ_OIDC_CLIENT_ID | Cliente OIDC con Authorization Code y PKCE S256 |
| FLENOQ_OIDC_CLIENT_SECRET | Solo si el cliente es confidencial |
| FLENOQ_OIDC_REDIRECT | URL HTTPS exacta terminada en /auth/callback |
| FLENOQ_ENCRYPTION_KEY | Clave externa de 32 bytes codificada en base64, para identificador v1 |
| FLENOQ_ENCRYPTION_KEYS | Alternativa: objeto JSON de identificadores a claves base64 |
| FLENOQ_ACTIVE_KEY_ID | Identificador activo del keyring |
| FLENOQ_ALLOW_TENANT_CREATE | true habilita creación de tenants por usuarios autenticados; por defecto false |

### Identidad y red

Sin variables OIDC, el servidor funciona con usuarios locales. El owner puede
crear usuarios locales de su tenant y asignar membresías; cada usuario puede
cambiar su contraseña. Para vincular OIDC, inicia primero sesión local,
selecciona «Vincular cuenta OIDC» y confirma con la contraseña y el IdP.
Después ambos accesos conservan el mismo ID y permisos internos. No se vincula
por email ni se fusionan identidades ya existentes.

Para activar OIDC configura issuer, client ID y redirect igual a
`FLENOQ_PUBLIC_URL/auth/callback` y reinicia. El cliente debe usar PKCE S256.
Para roles externos, configura `FLENOQ_OIDC_ROLES_CLAIM` con un claim superior
de tipo lista de strings y `FLENOQ_OIDC_ROLE_MAPPINGS` con un array JSON, por ejemplo:

```json
[{"external_role":"team-admin","tenant_id":"00000000-0000-0000-0000-000000000001","role":"admin"},
 {"external_role":"editor","tenant_id":"00000000-0000-0000-0000-000000000001","workspace_id":"00000000-0000-0000-0000-000000000002","role":"editor"}]
```

Sustituye los IDs por recursos existentes. El administrador del tenant tiene
acceso administrativo a sus workspaces. No se admite `owner` desde OIDC.
Los grants externos se actualizan al iniciar sesión y caducan en ocho horas;
los internos se conservan. La revocación inmediata desde el IdP y la recuperación
de contraseña sin sesión aún requieren procedimientos adicionales.

El dashboard usa un proxy de servidor hacia `FLENOQ_INTERNAL_URL`; el worker
se comunica con PostgreSQL directamente. En Kubernetes solo el dashboard
necesita Ingress público. Consulta el chart inicial de `flenoq-helm`.

Terminar TLS en un proxy confiable. Las cookies son Secure y no funcionan sobre HTTP normal. Registrar en el proveedor la URL de callback exacta. La API no acepta DSN ni nombres de base enviados por clientes. El DSN del sistema y la conexión de mantenimiento del provisioner deben apuntar al mismo clúster que aloja los workspaces.

## Operación

1. Crear la base de sistema y roles separados de migración, ejecución, worker y provisión. El provisioner necesita CREATEDB, CREATEROLE y capacidad SET ROLE sobre roles que crea (PostgreSQL 16+); no usar SUPERUSER. Restringir acceso a la base de sistema y revocar CONNECT público; conceder CONNECT solo a roles necesarios. Revisar también pg_hba.conf y privilegios del esquema public.
2. Ejecutar `go run ./cmd/flenoq migrate-system` con FLENOQ_MIGRATION_DSN. Conceder al rol API acceso a las tablas de identidad, membresías, sesiones, registro y claves; al worker acceso al registro, trabajos y referencias cifradas. Conceder SELECT sobre flenoq_migrations a los roles de ejecución. No conceder DDL, CREATEDB ni CREATEROLE a la API.
3. Configurar OIDC y claves externas; arrancar API y worker por separado. El worker crea bases, roles restringidos y aplica migraciones. Los recursos se identifican y verifican antes de reutilizarlos.
4. Para actualizar esquemas, detener tráfico/trabajos según el plan de mantenimiento, migrar sistema y ejecutar `migrate-workspace ID --confirm` para cada workspace. Un fallo deja el workspace en migrating; repetir el comando tras corregirlo. No degradar binarios contra migraciones posteriores.

Comandos administrativos, solo con autorización del operador y secretos inyectados:

- `set-workspace-quota TENANT_ID NUMERO|unlimited --confirm`
- `rotate-workspace ID --confirm`: rotación recuperable de credenciales técnicas. Puede haber una ventana de fallo entre ALTER ROLE y actualización del registro; repetir el comando si falla. Los pools detectan el cambio de referencia.
- `purge-workspace ID --confirm --backup-verified`: irreversible. Requiere estado deleting y 30 días transcurridos. Verificar backup independientemente; no fuerza el cierre de conexiones.

Para rotar la clave de cifrado, distribuir primero el keyring con claves antigua y nueva a todos los procesos y seleccionar el nuevo identificador activo. Las referencias existentes siguen necesitando la clave antigua; no retirarla hasta reescribir y verificar todas las referencias y expirar los flujos OIDC pendientes. Respaldar el keyring fuera de PostgreSQL.

## Recuperación

Respaldar la base de sistema, cada base de workspace y el keyring externo de forma coordinada. Conservar también el inventario de roles y permisos sin contraseñas en logs. En un clúster aislado, restaurar roles y bases, recuperar las claves externas, verificar referencias y migraciones, probar conexiones con roles restringidos y enviar un mensaje de prueba antes de habilitar tráfico. Rotar credenciales si se recrearon roles. No restaurar sobre producción sin aprobación.

## Pruebas

`TEST_DATABASE_URL` debe apuntar a una instancia PostgreSQL desechable con permisos para crear bases y roles. Las pruebas crean y eliminan recursos. No usar una instancia compartida o de producción.

```sh
go test -count=1 -p 1 ./...
go test -race ./...
go test ./internal/platform/database -run '^$' -bench 'Benchmark(PoolChurn|WorkspaceMigrations)' -benchtime=1x
```

Las pruebas OIDC usan un proveedor local simulado; para Keycloak aislado configurar TEST_KEYCLOAK_ISSUER, TEST_KEYCLOAK_USER y TEST_KEYCLOAK_PASSWORD. La prueba de navegador requiere un issuer loopback y un cliente público flenoq-test con callback https://example.test/auth/callback. La prueba SMTP utiliza un servidor TLS local.

Para aplicar privilegios de sistema tras la migración, revisar [ops/system-grants.sql](ops/system-grants.sql) y ejecutarlo como propietario del esquema con variables psql de nombres de roles existentes. No pasar contraseñas como argumentos. Configurar CONNECT y autenticación por separado.

`rewrap-secrets --confirm` reescribe referencias de workspace y SMTP con la clave activa. Requiere FLENOQ_SYSTEM_DSN y FLENOQ_PROVISIONER_DSN. Distribuir el keyring nuevo antes de ejecutarlo; finalizar rotaciones de credenciales pendientes y esperar la expiración de flujos OIDC antes de retirar claves antiguas. Si falla, conservar ambas claves y repetir.

## CLI y MCP

La CLI se distribuye desde el repositorio independiente `flenoq-cli`; usa OAuth con PKCE y el keyring para usuarios (`flenoq login --url https://emails.example.com`). Ejecuta las migraciones de sistema, incluida 011, antes de habilitar el login. La CLI y el MCP usan la API pública, no las bases. Para automatización, la clave debe tener los permisos necesarios: `messages:read`, `messages:send`, `test:read` y/o `templates:read`.

Para preparar una clave de **desarrollo** en un workspace nuevo:

```sh
./ops/dev/up.sh
python3 ops/dev/demo.py --client-config
. .dev/client.env
mkdir -p .dev/bin
# La CLI se construye desde el repositorio hermano flenoq-cli.
(cd ../flenoq-cli && go build -o ../flenoq-server/.dev/bin/flenoq ./cmd/flenoq)
go build -o .dev/bin/flenoq-mcp ./cmd/flenoq-mcp
.dev/bin/flenoq status
.dev/bin/flenoq test-mode
.dev/bin/flenoq messages list --status held
.dev/bin/flenoq messages get UUID
.dev/bin/flenoq templates list
.dev/bin/flenoq templates get UUID
```

El archivo `.dev/client.env` contiene una clave privada (modo 0600, ignorado por Git). No lo compartas. La demo no sobrescribe una configuración existente; revoca la clave anterior antes de reemplazarla. Configurar otra instalación mediante `FLENOQ_API_URL`, `FLENOQ_TENANT_ID`, `FLENOQ_WORKSPACE_ID`, `FLENOQ_API_KEY` y opcionalmente `FLENOQ_CA_FILE`. Se exige HTTPS salvo loopback HTTP. No se siguen redirecciones.

Para enviar, usa JSON por stdin y una clave de idempotencia estable; reutilízala si se pierde la respuesta:

```sh
printf '%s' '{"to":"recipient@example.test","subject":"Hola","html":"<p>Hola</p>"}' | \
  .dev/bin/flenoq messages send --idempotency-key mi-prueba-001
```

El servidor MCP técnico de este repositorio es **stdio**. Configura el cliente MCP con la ruta absoluta a `.dev/bin/flenoq-mcp` e inyecta las variables anteriores de forma segura en el proceso. No pongas la clave en un archivo de configuración versionado. Por defecto anuncia `flenoq_status`, `flenoq_test_mode`, `flenoq_messages_list` y `flenoq_message_get`, `flenoq_templates_list` y `flenoq_template_get`. Para habilitar `flenoq_message_send`, establece explícitamente `FLENOQ_MCP_ALLOW_SEND=true` en ese proceso. Esto habilita la capacidad, no sustituye la confirmación humana del cliente.

El modo pruebas se administra desde una sesión humana de owner/admin: `PUT .../test-mode` con `{"enabled":true}`, consulta los mensajes `held`, inspecciona `GET .../messages/{id}/preview` y usa `POST .../release` o `.../discard`. Desactivar el modo no libera mensajes. Las claves técnicas no pueden cambiar el modo ni liberar mensajes. Para workspaces existentes, aplicar antes `migrate-workspace ID --confirm`.

## MCP remoto

El endpoint es `https://<origen-publico>/mcp`. Un cliente compatible descubre
OAuth mediante el desafío 401 y los metadatos `/.well-known/oauth-protected-resource/mcp`.
Usa registro dinámico de cliente público, código con PKCE S256, `resource` igual
a la URL exacta de MCP y los scopes solicitados para cada recurso, por ejemplo `messages:read`, `messages:send` o `providers:manage`.
El navegador inicia sesión local u OIDC y el usuario elige un workspace.
En **Conexiones MCP** puede revocar el acceso. No se requiere API key.

Por defecto solo se admiten callbacks HTTP de loopback. Para clientes alojados,
configure `FLENOQ_MCP_HOSTED_REDIRECTS` en la API con las URI HTTPS exactas
separadas por espacios (sin query ni fragmento). No incluya secretos. Los
clientes deben soportar OAuth de cliente público y renovación; no se admiten
clientes confidenciales ni Client ID Metadata Documents. Las herramientas
remotas comprueban scopes y permisos actuales por operación. El envío solo se
ofrece con `messages:send`; las herramientas de configuración requieren permisos
específicos. El transporte stdio sigue siendo independiente.

Antes de actualizar, ejecutar `migrate-system` y reaplicar
`ops/system-grants.sql` como propietario del esquema. Mantener el dashboard y
la API en versiones compatibles. No registrar cabeceras Authorization,
códigos, tokens ni query strings de autorización/consentimiento en proxies.
Aplicar límites de tráfico en el borde para instalaciones públicas.

Prueba de integración con PostgreSQL desechable y privilegios de ejecución:

```sh
TEST_DATABASE_URL='postgres://<admin>@<postgres-desechable>/postgres' \
  TEST_MCP_RESTRICTED=1 go test -race -count=1 ./internal/modules/mcpauth
```

La prueba crea y elimina bases y roles; requiere un administrador de esa
instancia desechable. Nunca ejecutarla contra una base compartida.

## Ensayo de restauración aislado

`./ops/dev/test-restore.sh` requiere Docker, Go y OpenSSL. Crea un PostgreSQL
desechable, realiza dumps de sistema y workspace, restaura y verifica las
referencias cifradas y permisos de ejecución. Conserva los roles del mismo
clúster; la restauración de roles y keyring en un clúster nuevo sigue pendiente.
No apuntar la prueba a instalaciones reales.

La lectura de plantillas requiere `templates:read`; no habilita escritura.
`flenoq status` imprime el diagnóstico JSON y retorna 1 si live o ready no
están disponibles. La integración de aprovisionamiento prueba la CLI y MCP
stdio contra la API y PostgreSQL desechable.

### Proveedores desde CLI y MCP

Compila la CLI con `(cd ../flenoq-cli && go build -o ../flenoq-server/.dev/bin/flenoq ./cmd/flenoq)`.
Configura `FLENOQ_API_URL`, `FLENOQ_TENANT_ID`, `FLENOQ_WORKSPACE_ID` y
`FLENOQ_API_KEY` de forma segura. La clave necesita `providers:read` para
consultas y `providers:manage` para cambios y pruebas.

```sh
flenoq config email-providers list
# Introduce la contraseña sin eco; no la escribas en el historial.
read -rs SMTP_PASSWORD
printf '%s\n' "$SMTP_PASSWORD" | flenoq config email-providers add -t smtp \
  --name Relay --host smtp.example.test --port 587 --tls starttls \
  --auth basic --auth-username user --auth-password-stdin \
  --from sender@example.test --limit 10
unset SMTP_PASSWORD
flenoq config email-providers test PROVIDER_UUID
flenoq config email-providers set-default PROVIDER_UUID
```

También están disponibles `get`, `update` y `delete`. La actualización
requiere la configuración completa. Sin contraseña nueva se conserva la
existente solo si no cambian host, puerto, TLS ni usuario. Para cambiar esa
identidad hay que proporcionar una contraseña nueva por stdin.

El MCP remoto usa OAuth con consentimiento separado para `providers:read`
y `providers:manage`; los permisos efectivos del usuario se comprueban en cada
llamada. Las herramientas de proveedores no aceptan ni devuelven contraseñas: para crear
un SMTP autenticado, aprovisiónalo primero mediante la CLI o la plataforma.
El MCP stdio anuncia consultas con la clave configurada y habilita cambios
solo con `FLENOQ_MCP_ALLOW_CONFIG=true`, además de los permisos de la clave.

### Plantillas MJML

En desarrollo instala Node 24 y el compilador fijado:

```sh
(cd mjml-compiler && npm ci --ignore-scripts)
(cd ../flenoq-cli && go build -o ../flenoq-server/.dev/bin/flenoq ./cmd/flenoq)
```

La imagen del servidor ya incluye el compilador. Para una instalación distinta,
`FLENOQ_MJML_COMPILER` puede indicar la ruta absoluta de `compile.cjs` junto a
sus dependencias. Las plantillas existentes HTML siguen funcionando. Para
instalaciones existentes, respalda y aplica la migración de cada workspace
con `<binario-servidor> migrate-workspace WORKSPACE_UUID --confirm` usando el
binario del servidor y la configuración de operador correspondiente.

```sh
flenoq templates create --name bienvenida --subject 'Hola {{.Name}}' --mjml-file bienvenida.mjml
flenoq templates get TEMPLATE_UUID
flenoq templates render TEMPLATE_UUID --var Name=Ana --html-out preview.html
flenoq templates update TEMPLATE_UUID --name bienvenida --subject 'Hola {{.Name}}' --mjml-file bienvenida.mjml
flenoq messages send --to ana@example.test --template-version VERSION_UUID --var Name=Ana --idempotency-key bienvenida-001
```

También se admite `--html-file` en lugar de `--mjml-file`. Las variables
usan sintaxis Go simple (`{{.Name}}`), sin funciones ni control de flujo; no se admiten includes MJML. La clave necesita
`templates:write` para crear, editar y renderizar, `templates:read` para
consultar y `messages:send` para enviar. El ID de versión devuelto al guardar
fija el contenido del envío. El MCP remoto usa los mismos scopes OAuth;
stdio habilita herramientas de escritura con `FLENOQ_MCP_ALLOW_CONFIG=true`.

El compilador fija overrides de domutils y parse5 y adapta los guards de
compatibilidad en compile.cjs. Al actualizar dependencias, ejecutar los tests
MJML de layout y `npm audit --omit=dev`; quedan avisos moderados transitivos
que deben seguirse. No sustituir el lockfile sin validar en Node 24.

## Contactos y consentimiento

Aplicar la migración de workspace 007 mediante
`flenoq migrate-workspace WORKSPACE_UUID --confirm` para cada workspace
existente antes de servir tráfico con esta versión. Los nuevos se aprovisionan
con ella. La eliminación requiere `contacts:erase` y anonimiza los mensajes dirigidos al email, descartando los pendientes después de esperar envíos en curso. No elimina copias en proveedores o backups. Consultar el contrato OpenAPI y los permisos
`contacts:read/write` y `lists:read/write` (cada permiso se concede por separado).

- `/subscribe?workspace=UUID` ofrece listas públicas y envía confirmación de
  doble opt-in por el proveedor del workspace. `/preferences` solicita un
  enlace por correo. Los enlaces llevan capacidades opacas en el fragmento;
  requieren confirmación explícita en la interfaz.
- Los enlaces de baja one-click se generan con permiso `lists:write`. El
  emisor debe incluir `List-Unsubscribe` y `List-Unsubscribe-Post` y firmar
  las cabeceras según RFC 8058. Redactar el parámetro `token` en los logs de
  proxies y herramientas de observabilidad. No hacer GET para dar de baja.
- El CSV contiene `email,profile_json`. El export antepone apóstrofo a
  emails que podrían interpretarse como fórmulas en una hoja de cálculo; esos
  casos deben revisarse antes de reimportar. Los errores se informan por fila.
- Las exclusiones usan huellas HMAC por workspace. Conservar las claves
  antiguas del keyring mientras existan exclusiones creadas con ellas; retirar
  una clave sin migrar las huellas puede perder la protección contra realtas.
- Configurar límites de tasa adicionales en el ingress para las rutas públicas.
  Las solicitudes de enlace están limitadas por email y workspace. Las
  campañas y tracking aún no forman parte de este hito.

La identidad de contacto es el email normalizado a minúsculas. Cambiarlo
requiere crear el contacto nuevo con consentimiento válido y borrar el anterior;
no se transfieren suscripciones automáticamente. La eliminación explícita espera
a los envíos en curso; no puede retirar mensajes ya entregados. La cronología
de eventos externos y segmentos se ampliará cuando existan esos módulos.

### Instalación local solo CLI

```sh
./ops/dev/cli.sh up --build -d
./ops/dev/cli.sh ps
./ops/dev/cli.sh logs api
```

Usa el token de bootstrap emitido por la API con `flenoq setup` y luego
`flenoq login --headless` (véase README de flenoq-cli). La configuración
local comparte el proxy TLS en `https://flenoq.localhost:8443`, sin
dashboard ni Keycloak. PostgreSQL y el SMTP de pruebas son internos.
El entorno mantiene API y worker separados como en Helm. Para borrar solo
este entorno y sus bases: `./ops/dev/cli.sh down --volumes` (irreversible).

### Selección de salida por mensaje

`POST .../messages` acepta `"provider": "SMTP Sandbox"` (nombre del
proveedor del workspace). Si se omite, se usa el proveedor transaccional
predeterminado. Una selección inexistente o ambigua devuelve 400; no se
redirige a producción. El identificador se fija al encolar y no se permite
editar ni borrar el proveedor mientras haya mensajes pendientes que lo usen.

Un servidor SMTP normal puede entregar correo real. Para capturar pruebas
configura Mailpit u otro sandbox sin relay. La retención interna experimental
es independiente y sigue aplicándose si está habilitada.

Antes de actualizar instalaciones existentes, sigue el procedimiento de
mantenimiento y ejecuta `migrate-workspace ID --confirm` para cada workspace
con el binario actualizado. La migración de workspace 050 añade la ruta
solicitada; no arranques el tráfico contra esquemas anteriores.
