package assets

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestValidation(t *testing.T) {
	for _, name := range []string{"../a.png", "a/b", "", strings.Repeat("x", 121)} {
		if validName(name) {
			t.Errorf("accepted name %q", name)
		}
	}
	for _, folder := range []string{"../x", "a//b", "a/..", "a/b/c/d/e"} {
		if validFolder(folder) {
			t.Errorf("accepted folder %q", folder)
		}
	}
	if !validName("Logo 1.png") || !validFolder("brand/logos") {
		t.Fatal("valid metadata rejected")
	}
	for _, data := range [][]byte{nil, []byte("<svg></svg>"), []byte("<html>hello</html>")} {
		if _, ok := inspect(data); ok {
			t.Fatal("accepted unsupported type")
		}
	}
	if _, ok := inspect([]byte("\x89PNG\r\n\x1a\n")); !ok {
		t.Fatal("PNG not detected")
	}
	if objectKey("a", "id") == objectKey("b", "id") {
		t.Fatal("workspace key collision")
	}
}

func TestAssetLifecyclePostgres(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	schema := "assets_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err = pool.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	db, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.Exec(ctx, `CREATE TABLE assets(id uuid PRIMARY KEY,name text NOT NULL,folder text NOT NULL DEFAULT '',content_type text NOT NULL,size_bytes bigint NOT NULL,sha256 text NOT NULL,object_key text NOT NULL UNIQUE,state text NOT NULL,created_at timestamptz NOT NULL DEFAULT now())`)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	objects := map[string]bool{}
	s3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case "PUT":
			objects[r.URL.Path] = true
			w.Header().Set("ETag", `"test"`)
		case "DELETE":
			delete(objects, r.URL.Path)
			w.WriteHeader(204)
		default:
			t.Errorf("unexpected S3 method %s", r.Method)
			w.WriteHeader(500)
		}
	}))
	defer s3.Close()
	t.Setenv("FLENOQ_S3_ENDPOINT", s3.URL)
	t.Setenv("FLENOQ_S3_BUCKET", "test-bucket")
	t.Setenv("FLENOQ_S3_ACCESS_KEY", "test-access")
	t.Setenv("FLENOQ_S3_SECRET_KEY", "test-secret")
	store, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	svc := Service{Store: store}
	upload := httptest.NewRequest("POST", "/assets?name=logo.png&folder=brand", bytes.NewReader([]byte("\x89PNG\r\n\x1a\n")))
	w := httptest.NewRecorder()
	svc.upload(w, upload, db, "workspace-1")
	if w.Code != 201 {
		t.Fatalf("upload %d %s", w.Code, w.Body.String())
	}
	var a Asset
	if json.Unmarshal(w.Body.Bytes(), &a) != nil || a.State != "active" {
		t.Fatal(w.Body.String())
	}
	req := httptest.NewRequest("GET", "/url", nil)
	req.SetPathValue("asset", a.ID)
	w = httptest.NewRecorder()
	svc.url(w, req, db, "workspace-1")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "X-Amz-Signature") {
		t.Fatalf("sign %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	svc.delete(w, req, db, "workspace-1")
	if w.Code != 204 {
		t.Fatalf("delete %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	svc.url(w, req, db, "workspace-1")
	if w.Code != 404 {
		t.Fatalf("deleted url %d", w.Code)
	}
}
