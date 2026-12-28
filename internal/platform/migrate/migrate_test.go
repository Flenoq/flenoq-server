package migrate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5"
)

// TEST_DATABASE_URL must point to a disposable database.
func TestApplyPostgres(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal("cannot connect to test database")
	}
	defer conn.Close(ctx)
	b := make([]byte, 8)
	if _, err = rand.Read(b); err != nil {
		t.Fatal(err)
	}
	schema := pgx.Identifier{"test_" + hex.EncodeToString(b)}.Sanitize()
	if _, err = conn.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer conn.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
	if _, err = conn.Exec(ctx, "SET search_path TO "+schema); err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{"001_test.sql": &fstest.MapFile{Data: []byte("CREATE TABLE migration_test (id integer PRIMARY KEY)")}}
	if err := Apply(ctx, conn, files); err != nil {
		t.Fatal(err)
	}
	if err := Apply(ctx, conn, files); err != nil {
		t.Fatal(err)
	}
	files["001_test.sql"].Data = []byte("SELECT 1")
	if err := Apply(ctx, conn, files); err == nil {
		t.Fatal("accepted changed migration")
	}
}
