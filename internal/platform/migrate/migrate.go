package migrate

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Apply serializes migrations in one database. Migration files must contain
// transactional SQL and be immutable once applied.
func Apply(ctx context.Context, conn *pgx.Conn, files fs.FS) error {
	names, err := fs.Glob(files, "*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(81492031)"); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS flenoq_migrations (
 name text PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, "SELECT name FROM flenoq_migrations")
	if err != nil {
		return err
	}
	known := make(map[string]bool, len(names))
	for _, name := range names {
		known[name] = true
	}
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		if !known[name] {
			rows.Close()
			return errors.New("database has an unknown migration")
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, name := range names {
		if strings.Contains(name, "/") {
			return fmt.Errorf("invalid migration name")
		}
		data, err := fs.ReadFile(files, name)
		if err != nil {
			return err
		}
		sum := fmt.Sprintf("%x", sha256.Sum256(data))
		var existing string
		err = tx.QueryRow(ctx, "SELECT checksum FROM flenoq_migrations WHERE name=$1", name).Scan(&existing)
		if err == nil {
			if existing != sum {
				return fmt.Errorf("migration checksum mismatch: %s", name)
			}
			continue
		}
		if err != pgx.ErrNoRows {
			return err
		}
		if _, err = tx.Exec(ctx, string(data)); err != nil {
			return fmt.Errorf("migration %s: %w", name, err)
		}
		if _, err = tx.Exec(ctx, "INSERT INTO flenoq_migrations(name,checksum) VALUES($1,$2)", name, sum); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// Check rejects missing, modified, or newer migrations without modifying the database.
func Check(ctx context.Context, conn interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, files fs.FS) error {
	names, err := fs.Glob(files, "*.sql")
	if err != nil {
		return err
	}
	expected := make(map[string]string, len(names))
	for _, name := range names {
		data, err := fs.ReadFile(files, name)
		if err != nil {
			return err
		}
		expected[name] = fmt.Sprintf("%x", sha256.Sum256(data))
	}
	rows, err := conn.Query(ctx, "SELECT name,checksum FROM flenoq_migrations")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name, sum string
		if err = rows.Scan(&name, &sum); err != nil {
			return err
		}
		if expected[name] != sum {
			return errors.New("incompatible database migration")
		}
		delete(expected, name)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if len(expected) != 0 {
		return errors.New("database migrations pending")
	}
	return nil
}
