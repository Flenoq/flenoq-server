package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Flenoq/flenoq-server/internal/mcpremote"
	"github.com/Flenoq/flenoq-server/internal/modules/assets"
	"github.com/Flenoq/flenoq-server/internal/modules/automation"
	"github.com/Flenoq/flenoq-server/internal/modules/campaigns"
	"github.com/Flenoq/flenoq-server/internal/modules/contacts"
	"github.com/Flenoq/flenoq-server/internal/modules/identity"
	"github.com/Flenoq/flenoq-server/internal/modules/mcpauth"
	"github.com/Flenoq/flenoq-server/internal/modules/messaging"
	"github.com/Flenoq/flenoq-server/internal/modules/metrics"
	"github.com/Flenoq/flenoq-server/internal/modules/operations"
	"github.com/Flenoq/flenoq-server/internal/modules/provisioning"
	"github.com/Flenoq/flenoq-server/internal/modules/segmentation"
	"github.com/Flenoq/flenoq-server/internal/modules/tenancy"
	"github.com/Flenoq/flenoq-server/internal/modules/webanalytics"
	"github.com/Flenoq/flenoq-server/internal/modules/webhooks"
	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/run"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/Flenoq/flenoq-server/internal/platform/systemmail"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func services(ctx context.Context) (func(*http.ServeMux), func(), func(http.Handler) http.Handler, error) {
	dsn := os.Getenv("FLENOQ_SYSTEM_DSN")
	if dsn == "" {
		return nil, func() {}, nil, nil
	}
	issuer, id, redirect := os.Getenv("FLENOQ_OIDC_ISSUER"), os.Getenv("FLENOQ_OIDC_CLIENT_ID"), os.Getenv("FLENOQ_OIDC_REDIRECT")
	origin := os.Getenv("FLENOQ_PUBLIC_URL")
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, nil, nil, errors.New("invalid public origin")
	}
	if issuer != "" || id != "" || redirect != "" {
		if issuer == "" || id == "" || redirect != origin+"/auth/callback" {
			return nil, nil, nil, errors.New("invalid OIDC configuration")
		}
	}
	assetStore, err := assets.FromEnv()
	if err != nil {
		return nil, nil, nil, err
	}
	vault, err := vaultFromEnv()
	if err != nil {
		return nil, nil, nil, err
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, nil, nil, errors.New("invalid database configuration")
	}
	check, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if pool.Ping(check) != nil {
		pool.Close()
		return nil, nil, nil, errors.New("system database unavailable")
	}
	if database.Check(check, pool, "system") != nil {
		pool.Close()
		return nil, nil, nil, errors.New("system migrations pending or incompatible")
	}
	auth := identity.NewLocal(pool, vault, origin)
	if issuer != "" {
		auth, err = identity.New(check, pool, vault, issuer, id, os.Getenv("FLENOQ_OIDC_CLIENT_SECRET"), redirect)
		if err != nil {
			pool.Close()
			return nil, nil, nil, err
		}
		auth.SetOrigin(origin)
		if err = auth.SetRoleMappings(os.Getenv("FLENOQ_OIDC_ROLES_CLAIM"), os.Getenv("FLENOQ_OIDC_ROLE_MAPPINGS")); err != nil {
			pool.Close()
			return nil, nil, nil, err
		}
	}
	systemMail, err := systemmail.NewFromEnv(pool, vault, origin)
	if err != nil {
		pool.Close()
		return nil, nil, nil, err
	}
	auth.SetSystemMail(systemMail)
	token, err := auth.EnsureBootstrap(check)
	if err != nil {
		pool.Close()
		return nil, nil, nil, errors.New("bootstrap initialization failed")
	}
	if token != "" {
		slog.Warn("installation bootstrap required; protect logs", "bootstrap_token", token)
	}
	tenant := tenancy.New(pool, auth, os.Getenv("FLENOQ_ALLOW_TENANT_CREATE") == "true")
	tenant.SetSystemMail(systemMail)
	access := &workspaceaccess.Service{System: pool, Identity: auth, Vault: vault, Base: pool.Config().ConnConfig, CLIResource: origin + "/v1"}
	mcpAuth := &mcpauth.Service{DB: pool, Identity: auth, Origin: origin, HostedRedirects: strings.Fields(os.Getenv("FLENOQ_MCP_HOSTED_REDIRECTS"))}
	return func(m *http.ServeMux) {
		mcpAuth.Register(m)
		m.Handle("/mcp", &mcpremote.Server{Auth: mcpAuth, Access: access, Assets: assetStore})
		m.HandleFunc("GET /health/ready", func(w http.ResponseWriter, r *http.Request) {
			check, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			defer cancel()
			if pool.Ping(check) != nil || database.Check(check, pool, "system") != nil {
				http.Error(w, "not ready", 503)
				return
			}
			w.WriteHeader(200)
		})
		(&messaging.Service{Access: access, Vault: vault, Origin: origin}).Register(m)
		(&assets.Service{Access: access, Store: assetStore}).Register(m)
		(&metrics.Service{Access: access}).Register(m)
		(&webhooks.Service{Access: access, Vault: vault}).Register(m)
		(&operations.Service{Access: access}).Register(m)
		(&automation.Service{Access: access, Vault: vault, EnqueueWebhook: webhooks.EnqueueAutomation}).Register(m)
		(&webanalytics.Service{Access: access, Vault: vault}).Register(m)
		(&contacts.Service{Store: contacts.Store{Vault: vault}, Access: access, Origin: origin}).Register(m)
		(&segmentation.Service{Access: access}).Register(m)
		(&campaigns.Service{Access: access, Vault: vault}).Register(m)
		access.Register(m)
		auth.Register(m)
		tenant.Register(m)
	}, func() { access.Close(); pool.Close() }, func(next http.Handler) http.Handler { return operations.AuditMiddleware(access, next, slog.Default()) }, nil
}

func migrateSystem(ctx context.Context) error {
	dsn := os.Getenv("FLENOQ_MIGRATION_DSN")
	if dsn == "" {
		return errors.New("migration DSN required")
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return errors.New("migration connection failed")
	}
	defer conn.Close(ctx)
	return database.Migrate(ctx, conn, "system")
}

func runWorker(ctx context.Context, log *slog.Logger) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	system, admin := os.Getenv("FLENOQ_SYSTEM_DSN"), os.Getenv("FLENOQ_PROVISIONER_DSN")
	if system == "" && admin == "" {
		return run.Worker(ctx, log)
	}
	if system == "" || admin == "" {
		return errors.New("worker database configuration required")
	}
	vault, err := vaultFromEnv()
	if err != nil {
		return err
	}
	pool, err := pgxpool.New(ctx, system)
	if err != nil {
		return errors.New("invalid system configuration")
	}
	defer pool.Close()
	if database.Check(ctx, pool, "system") != nil {
		return errors.New("system migrations pending or incompatible")
	}
	cfg, err := pgx.ParseConfig(admin)
	if err != nil {
		return errors.New("invalid provisioner configuration")
	}
	systemMail, err := systemmail.NewFromEnv(pool, vault, os.Getenv("FLENOQ_PUBLIC_URL"))
	if err != nil {
		return err
	}
	worker := provisioning.Worker{System: pool, Admin: cfg, Vault: vault}
	access := &workspaceaccess.Service{System: pool, Vault: vault, Base: pool.Config().ConnConfig}
	messagingService := &messaging.Service{Access: access, Vault: vault, Origin: os.Getenv("FLENOQ_PUBLIC_URL")}
	campaignService := &campaigns.Service{Access: access, Vault: vault}
	automationService := &automation.Service{Access: access, Vault: vault, EnqueueWebhook: webhooks.EnqueueAutomation}
	messagingService.BeforeProcess = func(ctx context.Context, db *pgxpool.Pool, ws string) error {
		return errors.Join(campaignService.Tick(ctx, db, ws), automationService.Tick(ctx, db, ws))
	}
	stopSMTP, err := startSMTPBridge(ctx, access, messagingService, cancel)
	if err != nil {
		return err
	}
	done := make(chan struct{})
	go func() { defer close(done); messagingService.Run(ctx, access) }()
	hooksDone := make(chan struct{})
	go func() { defer close(hooksDone); (&webhooks.Service{Access: access, Vault: vault}).Run(ctx) }()
	mailDone := make(chan struct{})
	go func() {
		defer close(mailDone)
		if systemMail != nil {
			systemMail.Run(ctx)
		}
	}()
	worker.Run(ctx)
	<-mailDone
	<-done
	<-hooksDone
	return stopSMTP()
}

func rotateWorkspace(ctx context.Context, id string) error { return workspaceOperation(ctx, id, false) }
func migrateWorkspace(ctx context.Context, id string) error {
	return performWorkspaceOperation(ctx, id, "migrate")
}
func workspaceOperation(ctx context.Context, id string, purge bool) error {
	if purge {
		return performWorkspaceOperation(ctx, id, "purge")
	}
	return performWorkspaceOperation(ctx, id, "rotate")
}
func performWorkspaceOperation(ctx context.Context, id, operation string) error {
	system, admin := os.Getenv("FLENOQ_SYSTEM_DSN"), os.Getenv("FLENOQ_PROVISIONER_DSN")
	if system == "" || admin == "" {
		return errors.New("configuration required")
	}
	vault, err := vaultFromEnv()
	if err != nil {
		return err
	}
	pool, err := pgxpool.New(ctx, system)
	if err != nil {
		return errors.New("invalid system configuration")
	}
	defer pool.Close()
	if database.Check(ctx, pool, "system") != nil {
		return errors.New("system migrations pending or incompatible")
	}
	cfg, err := pgx.ParseConfig(admin)
	if err != nil {
		return errors.New("invalid provisioner configuration")
	}
	worker := provisioning.Worker{System: pool, Admin: cfg, Vault: vault}
	switch operation {
	case "rewrap":
		return worker.Rewrap(ctx)
	case "purge":
		return worker.Purge(ctx, id)
	case "migrate":
		return worker.MigrateWorkspace(ctx, id)
	default:
		return worker.Rotate(ctx, id)
	}
}

func vaultFromEnv() (*secrets.Vault, error) {
	active := os.Getenv("FLENOQ_ACTIVE_KEY_ID")
	encoded := os.Getenv("FLENOQ_ENCRYPTION_KEYS")
	keys := map[string][]byte{}
	if encoded != "" {
		var values map[string]string
		if json.Unmarshal([]byte(encoded), &values) != nil {
			return nil, errors.New("invalid keyring")
		}
		for id, v := range values {
			b, err := base64.StdEncoding.DecodeString(v)
			if err != nil || len(b) != 32 {
				return nil, errors.New("invalid keyring")
			}
			keys[id] = b
		}
	} else {
		b, err := base64.StdEncoding.DecodeString(os.Getenv("FLENOQ_ENCRYPTION_KEY"))
		if err != nil || len(b) != 32 {
			return nil, errors.New("invalid encryption key")
		}
		keys["v1"] = b
		if active == "" {
			active = "v1"
		}
	}
	return secrets.New(active, keys)
}

func setQuota(ctx context.Context, tenant, value string) error {
	dsn := os.Getenv("FLENOQ_OPERATOR_DSN")
	if dsn == "" {
		return errors.New("operator DSN required")
	}
	var limit *int
	if value != "unlimited" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 0 {
			return errors.New("invalid quota")
		}
		limit = &n
	}
	db, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return errors.New("invalid operator configuration")
	}
	defer db.Close()
	return tenancy.SetQuota(ctx, db, tenant, limit)
}
