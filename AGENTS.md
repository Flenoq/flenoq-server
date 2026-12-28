# Flenoq Server

Lee `../../AGENTS.md` y `../../internal-docs/SRS.md` antes de cambios de comportamiento.

## Responsabilidad
Backend Go modular: API, worker, autenticación OIDC, tenants, workspaces, permisos, aprovisionamiento, mensajería y proveedores. Mantener contratos OpenAPI y migraciones versionadas de sistema y workspace.

## Reglas
- Organizar por módulo de negocio; evitar dependencias circulares y abstracciones prematuras.
- Resolver conexiones de workspace solo tras autorización; roles PostgreSQL de mínimo privilegio.
- No registrar DSN, tokens, contraseñas ni contenido de mensajes por defecto.
- Diseñar trabajos durables, idempotencia y recuperación. No prometer entrega exactamente una vez.
- Probar aislamiento, concurrencia, migraciones y fallos con PostgreSQL real.
- Ejecutar `go test ./...` y `go vet ./...` cuando exista el módulo Go; documentar pruebas de integración adicionales.
