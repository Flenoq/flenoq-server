package database

import (
	"context"
	"embed"
	"io/fs"

	"github.com/Flenoq/flenoq-server/internal/platform/migrate"
	"github.com/jackc/pgx/v5"
)

//go:embed migrations/*/*.sql
var migrations embed.FS

func Migrate(ctx context.Context, conn *pgx.Conn, kind string) error {
	if kind != "system" && kind != "workspace" {
		return fs.ErrInvalid
	}
	files, err := fs.Sub(migrations, "migrations/"+kind)
	if err != nil {
		return err
	}
	return migrate.Apply(ctx, conn, files)
}

func Check(ctx context.Context, conn interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, kind string) error {
	if kind != "system" && kind != "workspace" {
		return fs.ErrInvalid
	}
	files, err := fs.Sub(migrations, "migrations/"+kind)
	if err != nil {
		return err
	}
	return migrate.Check(ctx, conn, files)
}
