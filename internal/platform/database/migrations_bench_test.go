package database

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
)

// BenchmarkWorkspaceMigrations uses isolated schemas in a disposable database.
// It measures SQL migration work, not CREATE DATABASE or physical database IO.
func BenchmarkWorkspaceMigrations(b *testing.B) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		b.Skip("requires disposable PostgreSQL")
	}
	for _, n := range []int{100, 1000} {
		b.Run(fmt.Sprintf("workspaces_%d", n), func(b *testing.B) {
			ctx := context.Background()
			conn, err := pgx.Connect(ctx, dsn)
			if err != nil {
				b.Fatal("connection failed")
			}
			defer conn.Close(ctx)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				for j := 0; j < n; j++ {
					if err := simulateMigration(ctx, conn); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	}
}
func simulateMigration(ctx context.Context, conn *pgx.Conn) error {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return err
	}
	schema := pgx.Identifier{"bench_" + hex.EncodeToString(raw[:])}.Sanitize()
	if _, err := conn.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		return err
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), "RESET search_path")
		_, _ = conn.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
	}()
	if _, err := conn.Exec(ctx, "SET search_path TO "+schema); err != nil {
		return err
	}
	return Migrate(ctx, conn, "workspace")
}
