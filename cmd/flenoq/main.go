package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/Flenoq/flenoq-server/internal/platform/config"
	"github.com/Flenoq/flenoq-server/internal/platform/run"
)

func main() {
	os.Exit(execute())
}

func execute() int {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(log)
	if len(os.Args) == 3 && os.Args[1] == "rewrap-secrets" && os.Args[2] == "--confirm" {
		if err := performWorkspaceOperation(context.Background(), "", "rewrap"); err != nil {
			log.Error("secret rewrap failed")
			return 1
		}
		return 0
	}
	if len(os.Args) == 5 && os.Args[1] == "set-workspace-quota" && os.Args[4] == "--confirm" {
		if err := setQuota(context.Background(), os.Args[2], os.Args[3]); err != nil {
			log.Error("quota update failed")
			return 1
		}
		return 0
	}
	if len(os.Args) == 5 && os.Args[1] == "purge-workspace" && os.Args[3] == "--confirm" && os.Args[4] == "--backup-verified" {
		if err := workspaceOperation(context.Background(), os.Args[2], true); err != nil {
			log.Error("workspace purge failed")
			return 1
		}
		return 0
	}
	if len(os.Args) == 4 && os.Args[1] == "migrate-workspace" && os.Args[3] == "--confirm" {
		if err := migrateWorkspace(context.Background(), os.Args[2]); err != nil {
			log.Error("workspace migration failed")
			return 1
		}
		return 0
	}
	if len(os.Args) == 4 && os.Args[1] == "rotate-workspace" && os.Args[3] == "--confirm" {
		if err := rotateWorkspace(context.Background(), os.Args[2]); err != nil {
			log.Error("workspace rotation failed")
			return 1
		}
		return 0
	}
	if len(os.Args) > 1 && os.Args[1] == "migrate-system" {
		if err := migrateSystem(context.Background()); err != nil {
			log.Error("system migration failed")
			return 1
		}
		return 0
	}
	c, err := config.Load(os.Getenv)
	if err != nil {
		log.Error("invalid configuration", "error", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if c.Mode == "api" {
		var register func(*http.ServeMux)
		var closeServices func()
		var wrap func(http.Handler) http.Handler
		register, closeServices, wrap, err = services(ctx)
		if err != nil {
			log.Error("service initialization failed", "error", err)
			return 1
		}
		defer closeServices()
		if register != nil {
			err = run.ServeWithMiddleware(ctx, c, log, wrap, register)
		} else {
			err = run.Serve(ctx, c, log)
		}
	} else {
		err = runWorker(ctx, log)
	}
	if err != nil {
		log.Error("process failed", "error", err)
		return 1
	}
	return 0
}
