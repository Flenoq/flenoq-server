package provisioning

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Flenoq/flenoq-server/internal/modules/apikey"
	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/jackc/pgx/v5"
)

func exerciseMJMLCLI(t *testing.T, conn *pgx.Conn, access *workspaceaccess.Service, mux http.Handler, user, tenant, workspace string) {
	t.Helper()
	if os.Getenv("FLENOQ_CLI_BIN") == "" {
		t.Skip("set FLENOQ_CLI_BIN to the standalone CLI binary")
	}
	if _, err := os.Stat("../../../mjml-compiler/node_modules/mjml"); err != nil {
		t.Skip("run npm ci in mjml-compiler")
	}
	key, hash, err := apikey.Issue()
	if err != nil {
		t.Fatal(err)
	}
	_, err = conn.Exec(context.Background(), "INSERT INTO workspace_api_keys(tenant_id,workspace_id,name,secret_hash,permissions) VALUES($1,$2,'mjml',$3,ARRAY['templates:read','templates:write','messages:send','messages:read'])", tenant, workspace, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(mux)
	defer server.Close()
	t.Setenv("FLENOQ_API_URL", server.URL)
	t.Setenv("FLENOQ_TENANT_ID", tenant)
	t.Setenv("FLENOQ_WORKSPACE_ID", workspace)
	t.Setenv("FLENOQ_API_KEY", key)
	run := func(want int, args ...string) map[string]any {
		t.Helper()
		var out, stderr bytes.Buffer
		cmd := exec.Command(os.Getenv("FLENOQ_CLI_BIN"), args...)
		cmd.Stdout = &out
		cmd.Stderr = &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			if exit, ok := err.(*exec.ExitError); ok {
				code = exit.ExitCode()
			} else {
				t.Fatal(err)
			}
		}
		if code != want {
			t.Fatalf("%v: exit %d: %s", args, code, stderr.String())
		}
		if code != 0 {
			return nil
		}
		var result map[string]any
		if json.Unmarshal(out.Bytes(), &result) != nil {
			t.Fatal("invalid CLI JSON")
		}
		return result
	}
	blockFile := filepath.Join(t.TempDir(), "header.mjml")
	if err = os.WriteFile(blockFile, []byte(`<mj-section><mj-column><mj-text>Header {{.Name}}</mj-text></mj-column></mj-section>`), 0600); err != nil {
		t.Fatal(err)
	}
	block := run(0, "blocks", "put", "header", "--mjml-file", blockFile)
	if block["version"] != float64(1) {
		t.Fatal("block version")
	}
	run(0, "blocks", "get", "header", "--version", "1")
	refFile := filepath.Join(t.TempDir(), "referenced.mjml")
	if err = os.WriteFile(refFile, []byte(`<mjml><mj-body><flenoq-block name="header" version="1" /></mj-body></mjml>`), 0600); err != nil {
		t.Fatal(err)
	}
	ref := run(0, "templates", "create", "--name", "block-reference", "--subject", "Hi", "--mjml-file", refFile)
	refPreview := run(0, "templates", "render", ref["id"].(string), "--var", "Name=Ana")
	if !strings.Contains(refPreview["text"].(string), "Header Ana") {
		t.Fatal("block reference not rendered")
	}
	source := `<mjml><mj-body><mj-section><mj-column><mj-text>Hello {{.Name}}</mj-text></mj-column></mj-section></mj-body></mjml>`
	file := filepath.Join(t.TempDir(), "welcome.mjml")
	if err = os.WriteFile(file, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	created := run(0, "templates", "create", "--name", "welcome", "--subject", "Hello {{.Name}}", "--mjml-file", file)
	id, version := created["id"].(string), created["version_id"].(string)
	detail := run(0, "templates", "get", id)
	if detail["source_format"] != "mjml" || detail["mjml"] != source {
		t.Fatal("source not preserved")
	}
	run(1, "templates", "render", id)
	preview := run(0, "templates", "render", id, "--var", "Name=<script>bad</script>")
	if !strings.Contains(preview["html"].(string), "&lt;script&gt;") || !strings.Contains(preview["text"].(string), "Hello") {
		t.Fatal("unsafe or empty preview")
	}
	sent := run(0, "messages", "send", "--to", "to@example.test", "--template-version", version, "--var", "Name=Ana", "--idempotency-key", "mjml-flow")
	again := run(0, "messages", "send", "--to", "to@example.test", "--template-version", version, "--var", "Name=Ana", "--idempotency-key", "mjml-flow")
	if sent["id"] != again["id"] || sent["status"] != "queued" {
		t.Fatal("idempotency failed")
	}
	db, release, err := access.AcquireForUser(context.Background(), user, tenant, workspace, "messages:read")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	var subject, body, plain string
	err = db.QueryRow(context.Background(), "SELECT subject,html,text_body FROM messages WHERE id=$1", sent["id"]).Scan(&subject, &body, &plain)
	if err != nil || subject != "Hello Ana" || !strings.Contains(body, "Hello Ana") || !strings.Contains(plain, "Hello Ana") {
		t.Fatal("invalid stored snapshot", err)
	}
	updated := run(0, "templates", "update", id, "--name", "welcome", "--subject", "Updated {{.Name}}", "--mjml-file", file)
	if updated["version_id"] == version {
		t.Fatal("version not immutable")
	}
	req := httptest.NewRequest("GET", "/v1/tenants/00000000-0000-0000-0000-000000000000/workspaces/"+workspace+"/templates/"+id, nil)
	req.Header.Set("Authorization", "Bearer "+key)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatal("cross-tenant template access")
	}
}
