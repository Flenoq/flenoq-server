package provisioning

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/Flenoq/flenoq-server/internal/modules/apikey"
	"github.com/Flenoq/flenoq-server/internal/modules/contacts"
	"github.com/Flenoq/flenoq-server/internal/modules/identity"
	"github.com/Flenoq/flenoq-server/internal/modules/messaging"
	"github.com/Flenoq/flenoq-server/internal/modules/tenancy"
	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Requires an isolated disposable PostgreSQL instance with role creation privileges.
func TestProvisionPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("connection failed")
	}
	defer conn.Close(ctx)
	if err = database.Migrate(ctx, conn, "system"); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		t.Fatal(err)
	}
	password := hex.EncodeToString(b)
	var literal string
	if err = conn.QueryRow(ctx, "SELECT quote_literal($1::text)", password).Scan(&literal); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Exec(ctx, "CREATE ROLE flenoq_test_provision LOGIN CREATEROLE CREATEDB NOINHERIT PASSWORD "+literal); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid configuration")
	}
	cfg.User = "flenoq_test_provision"
	cfg.Password = password
	workerDSN := os.Getenv("TEST_SYSTEM_WORKER_URL")
	if workerDSN == "" {
		workerDSN = dsn
	}
	pool, err := pgxpool.New(ctx, workerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var user, tenant, workspace string
	if err = conn.QueryRow(ctx, "INSERT INTO users(issuer,subject) VALUES('test','subject') RETURNING id").Scan(&user); err != nil {
		t.Fatal(err)
	}
	if err = conn.QueryRow(ctx, "INSERT INTO tenants(name) VALUES('test') RETURNING id").Scan(&tenant); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Exec(ctx, "INSERT INTO tenant_memberships VALUES($1,$2,'owner')", tenant, user); err != nil {
		t.Fatal(err)
	}
	if err = conn.QueryRow(ctx, "INSERT INTO workspaces(tenant_id,name,created_by) VALUES($1,'test',$2) RETURNING id", tenant, user).Scan(&workspace); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Exec(ctx, "INSERT INTO workspace_jobs(workspace_id) VALUES($1)", workspace); err != nil {
		t.Fatal(err)
	}
	vault, _ := secrets.New("test", map[string][]byte{"test": b})
	worker := Worker{System: pool, Admin: cfg, Vault: vault}
	sys, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer sys.Release()
	if err = worker.provision(ctx, sys, workspace, tenant, user); err != nil {
		t.Fatal("provision failed:", err)
	}
	var state string
	if err = conn.QueryRow(ctx, "SELECT state FROM workspaces WHERE id=$1", workspace).Scan(&state); err != nil || state != "active" {
		t.Fatal("not active")
	}
	if err = worker.MigrateWorkspace(ctx, workspace); err != nil {
		t.Fatal("workspace migration failed:", err)
	}
	if err = worker.Rotate(ctx, workspace); err != nil {
		t.Fatal("rotation failed:", err)
	}
	apiDSN := os.Getenv("TEST_SYSTEM_API_URL")
	if apiDSN == "" {
		apiDSN = dsn
	}
	apiPool, err := pgxpool.New(ctx, apiDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer apiPool.Close()
	access := &workspaceaccess.Service{System: apiPool, Vault: vault, Base: apiPool.Config().ConnConfig}

	msg := &messaging.Service{Access: access, Vault: vault}
	mux := http.NewServeMux()
	msg.Register(mux)
	(&contacts.Service{Store: contacts.Store{Vault: vault}, Access: access, Origin: "https://mail.example.test"}).Register(mux)
	contactKey, contactHash, err := apikey.Issue()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Exec(ctx, "INSERT INTO workspace_api_keys(tenant_id,workspace_id,name,secret_hash,permissions) VALUES($1,$2,'contacts',$3,ARRAY['contacts:read','contacts:write','lists:read','lists:write'])", tenant, workspace, contactHash[:]); err != nil {
		t.Fatal(err)
	}

	secret, hash, err := apikey.Issue()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Exec(ctx, "INSERT INTO workspace_api_keys(tenant_id,workspace_id,name,secret_hash,permissions) VALUES($1,$2,'test',$3,ARRAY['messages:send','messages:read','test:read'])", tenant, workspace, hash[:]); err != nil {
		t.Fatal(err)
	}
	path := "/v1/tenants/" + tenant + "/workspaces/" + workspace + "/messages"
	base := strings.TrimSuffix(path, "/messages")
	contactHTTP := func(method, path, body, key string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	if rec := contactHTTP("GET", base+"/blocks", "", secret); rec.Code != 403 {
		t.Fatalf("block list without template permission: %d", rec.Code)
	}
	// Notification definitions require template permissions, not message permissions.
	if rec := contactHTTP("GET", base+"/notifications", "", secret); rec.Code != 403 {
		t.Fatalf("notification read without scope: %d", rec.Code)
	}
	notificationTemplateKey, notificationTemplateHash, err := apikey.Issue()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Exec(ctx, "INSERT INTO workspace_api_keys(tenant_id,workspace_id,name,secret_hash,permissions) VALUES($1,$2,'templates',$3,ARRAY['templates:read','templates:write'])", tenant, workspace, notificationTemplateHash[:]); err != nil {
		t.Fatal(err)
	}
	if rec := contactHTTP("GET", base+"/blocks", "", notificationTemplateKey); rec.Code != 200 {
		t.Fatalf("block list: %d", rec.Code)
	}
	if rec := contactHTTP("GET", "/v1/tenants/00000000-0000-0000-0000-000000000000/workspaces/"+workspace+"/blocks", "", notificationTemplateKey); rec.Code != 403 {
		t.Fatalf("cross-tenant blocks: %d", rec.Code)
	}
	if rec := contactHTTP("PUT", base+"/blocks/header", `{"mjml":"<mj-section />"}`, secret); rec.Code != 403 {
		t.Fatalf("block write without permission: %d", rec.Code)
	}
	if rec := contactHTTP("GET", base+"/notifications", "", notificationTemplateKey); rec.Code != 200 {
		t.Fatalf("notification list: %d", rec.Code)
	}
	if rec := contactHTTP("GET", "/v1/tenants/00000000-0000-0000-0000-000000000000/workspaces/"+workspace+"/notifications", "", notificationTemplateKey); rec.Code != 403 {
		t.Fatalf("cross-tenant notification read: %d", rec.Code)
	}
	if rec := contactHTTP("PUT", base+"/notifications/reset", `{"template_version_id":"11111111-1111-1111-1111-111111111111"}`, secret); rec.Code != 403 {
		t.Fatalf("notification write without scope: %d", rec.Code)
	}
	recContact := contactHTTP("POST", base+"/contacts", `{"email":"person@example.test","profile":{"first_name":"Ada"}}`, contactKey)
	if recContact.Code != 200 {
		t.Fatalf("contact create: %d %s", recContact.Code, recContact.Body.String())
	}
	var contact struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(recContact.Body.Bytes(), &contact) != nil || contact.ID == "" {
		t.Fatal("invalid contact")
	}
	recList := contactHTTP("POST", base+"/lists", `{"name":"News","public":true}`, contactKey)
	var list struct {
		ID string `json:"id"`
	}
	if recList.Code != 200 || json.Unmarshal(recList.Body.Bytes(), &list) != nil || list.ID == "" {
		t.Fatalf("list create: %d", recList.Code)
	}
	if rec := contactHTTP("PUT", base+"/contacts/"+contact.ID+"/subscriptions/"+list.ID, `{"status":"subscribed","source":"verified-import"}`, contactKey); rec.Code != 204 {
		t.Fatalf("subscribe: %d", rec.Code)
	}
	if rec := contactHTTP("DELETE", base+"/contacts/"+contact.ID, "", contactKey); rec.Code != 403 {
		t.Fatalf("erase without permission: %d", rec.Code)
	}
	eraseKey, eraseHash, err := apikey.Issue()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Exec(ctx, "INSERT INTO workspace_api_keys(tenant_id,workspace_id,name,secret_hash,permissions) VALUES($1,$2,'erase',$3,ARRAY['contacts:erase'])", tenant, workspace, eraseHash[:]); err != nil {
		t.Fatal(err)
	}
	if rec := contactHTTP("DELETE", base+"/contacts/"+contact.ID, "", eraseKey); rec.Code != 204 {
		t.Fatalf("authorized erase: %d %s", rec.Code, rec.Body.String())
	}
	if rec := contactHTTP("GET", base+"/contacts", "", secret); rec.Code != 403 {
		t.Fatalf("wrong scope: %d", rec.Code)
	}
	if rec := contactHTTP("GET", "/v1/tenants/00000000-0000-0000-0000-000000000000/workspaces/"+workspace+"/contacts", "", contactKey); rec.Code != 403 {
		t.Fatalf("cross tenant contacts: %d", rec.Code)
	}

	for _, suffix := range []string{"/smtp", "/templates", "/templates/00000000-0000-0000-0000-000000000000"} {
		req := httptest.NewRequest("GET", base+suffix, nil)
		req.Header.Set("Authorization", "Bearer "+secret)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != 403 {
			t.Fatalf("catalog permission %s: %d", suffix, rec.Code)
		}
	}
	send := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+secret)
		req.Header.Set("Idempotency-Key", "request-1")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	payload := `{"to":"test@example.com","subject":"Hello","html":"<p>Hello</p>"}`
	first := send(path, payload)
	if first.Code != 202 {
		t.Fatalf("send: %d %s", first.Code, first.Body.String())
	}
	var original map[string]string
	if json.Unmarshal(first.Body.Bytes(), &original) != nil {
		t.Fatal("bad response")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := send(path, payload)
			var got map[string]string
			if rec.Code != 202 || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got["id"] != original["id"] {
				t.Error("idempotency failed")
			}
		}()
	}
	wg.Wait()
	if rec := send(path, `{"to":"test@example.com","subject":"Changed","html":"x"}`); rec.Code != 409 {
		t.Fatalf("conflict: %d", rec.Code)
	}
	if rec := send("/v1/tenants/00000000-0000-0000-0000-000000000000/workspaces/"+workspace+"/messages", payload); rec.Code != 403 {
		t.Fatalf("cross-tenant: %d", rec.Code)
	}
	historyReq := httptest.NewRequest("GET", path, nil)
	historyReq.Header.Set("Authorization", "Bearer "+secret)
	history := httptest.NewRecorder()
	mux.ServeHTTP(history, historyReq)
	if history.Code != 200 {
		t.Fatalf("history: %d", history.Code)
	}
	var page struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if json.Unmarshal(history.Body.Bytes(), &page) != nil || len(page.Items) != 1 || page.Items[0].ID != original["id"] {
		t.Fatal("invalid history")
	}
	templateKey, templateHash, err := apikey.Issue()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Exec(ctx, "INSERT INTO workspace_api_keys(tenant_id,workspace_id,name,secret_hash,permissions) VALUES($1,$2,'templates',$3,ARRAY['templates:read'])", tenant, workspace, templateHash[:]); err != nil {
		t.Fatal(err)
	}
	templateDB, releaseTemplate, err := access.AcquireForUser(ctx, user, tenant, workspace, "templates:write")
	if err != nil {
		t.Fatal(err)
	}
	var templateID string
	err = templateDB.QueryRow(ctx, "INSERT INTO templates(name) VALUES('integration') RETURNING id").Scan(&templateID)
	if err == nil {
		_, err = templateDB.Exec(ctx, "INSERT INTO template_versions(template_id,version,subject,html) VALUES($1,1,'test','test')", templateID)
	}
	releaseTemplate()
	if err != nil {
		t.Fatal(err)
	}
	exerciseTools(t, mux, tenant, workspace, secret, original["id"], templateKey, templateID)
	t.Run("mjml-cli", func(t *testing.T) { exerciseMJMLCLI(t, conn, access, mux, user, tenant, workspace) })
	// Exercise human-only test mode, including held messages and explicit release.
	var issuer string
	oidcServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/auth", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys"})
	}))
	defer oidcServer.Close()
	issuer = oidcServer.URL
	auth, err := identity.New(ctx, apiPool, vault, issuer, "client", "", "https://example.test/auth/callback")
	if err != nil {
		t.Fatal("identity setup failed")
	}
	access.Identity = auth
	session, csrf := "test-session", "test-csrf"
	sessionHash, csrfHash := sha256.Sum256([]byte(session)), sha256.Sum256([]byte(csrf))
	if _, err = conn.Exec(ctx, "INSERT INTO sessions(token_hash,user_id,csrf_hash,expires_at) VALUES($1,$2,$3,now()+interval '1 hour')", sessionHash[:], user, csrfHash[:]); err != nil {
		t.Fatal(err)
	}
	human := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.AddCookie(&http.Cookie{Name: "__Host-flenoq-session", Value: session})
		req.Header.Set("X-CSRF-Token", csrf)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	access.Register(mux)
	keyPath := "/v1/tenants/" + tenant + "/workspaces/" + workspace + "/keys"
	if rec := human("POST", keyPath, `{"name":"template-reader","permissions":["templates:read"]}`); rec.Code != 201 {
		t.Fatalf("template read key issuance: %d", rec.Code)
	}
	if rec := human("POST", keyPath, `{"name":"invalid","permissions":["keys:manage"]}`); rec.Code != 400 {
		t.Fatalf("unexpected technical write permission: %d", rec.Code)
	}
	prefix := "/v1/tenants/" + tenant + "/workspaces/" + workspace
	denied := httptest.NewRequest("PUT", prefix+"/test-mode", bytes.NewBufferString(`{"enabled":true}`))
	denied.Header.Set("Authorization", "Bearer "+secret)
	deniedRec := httptest.NewRecorder()
	mux.ServeHTTP(deniedRec, denied)
	if deniedRec.Code != 403 {
		t.Fatal("technical key changed test mode")
	}
	if rec := human("PUT", prefix+"/test-mode", `{"enabled":true}`); rec.Code != 200 {
		t.Fatalf("enable test mode: %d", rec.Code)
	}
	held := send(path, payload)
	// Same idempotency key returns the already held first message.
	var heldResult map[string]string
	if held.Code != 202 || json.Unmarshal(held.Body.Bytes(), &heldResult) != nil || heldResult["status"] != "held" {
		t.Fatal("queued message not held")
	}
	newHeld := func(key string) string {
		req := httptest.NewRequest("POST", path, bytes.NewBufferString(payload))
		req.Header.Set("Authorization", "Bearer "+secret)
		req.Header.Set("Idempotency-Key", key)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var result map[string]string
		if rec.Code != 202 || json.Unmarshal(rec.Body.Bytes(), &result) != nil || result["status"] != "held" {
			t.Fatal("new message not held")
		}
		return result["id"]
	}
	filterReq := httptest.NewRequest("GET", path+"?status=held", nil)
	filterReq.Header.Set("Authorization", "Bearer "+secret)
	filterRec := httptest.NewRecorder()
	mux.ServeHTTP(filterRec, filterReq)
	if filterRec.Code != 200 || !strings.Contains(filterRec.Body.String(), `"status":"held"`) {
		t.Fatal("held filter failed")
	}
	discarded := newHeld("held-discard")
	if rec := human("GET", prefix+"/messages/"+discarded+"/preview", ""); rec.Code != 200 {
		t.Fatalf("preview: %d", rec.Code)
	}
	if rec := human("POST", prefix+"/messages/"+discarded+"/discard", ""); rec.Code != 200 {
		t.Fatalf("discard: %d", rec.Code)
	}
	remainHeld := newHeld("held-remain")
	if rec := human("PUT", prefix+"/test-mode", `{"enabled":false}`); rec.Code != 200 {
		t.Fatal("disable test mode")
	}
	if rec := human("GET", prefix+"/messages/"+remainHeld, ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"status":"held"`) {
		t.Fatal("disabling mode released held message")
	}
	if rec := human("POST", prefix+"/messages/"+original["id"]+"/release", ""); rec.Code != 200 {
		t.Fatalf("release: %d", rec.Code)
	}
	if rec := human("POST", prefix+"/messages/"+original["id"]+"/release", ""); rec.Code != 409 {
		t.Fatal("duplicate release accepted")
	}
	if rec := send(path, `{"to":"test@example.com","subject":"Changed","html":"x"}`); rec.Code != 409 {
		t.Fatal("idempotency changed")
	}
	db, err := access.OpenForWorker(ctx, tenant, workspace)
	if err != nil {
		t.Fatal(err)
	}

	if err = msg.ProcessOne(ctx, db, workspace); err != nil {
		t.Fatal(err)
	}
	var status string
	if err = db.QueryRow(ctx, "SELECT status FROM messages WHERE id=$1", original["id"]).Scan(&status); err != nil || status != "failed" {
		t.Fatal("missing provider should fail")
	}
	// A mode change must wait for an in-flight SMTP gate.
	gate, err := db.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = gate.Exec(ctx, "SELECT pg_advisory_lock_shared(81492033)"); err != nil {
		gate.Release()
		t.Fatal(err)
	}
	changed := make(chan *httptest.ResponseRecorder, 1)
	go func() { changed <- human("PUT", prefix+"/test-mode", `{"enabled":true}`) }()
	waiting := false
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		_ = db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND NOT granted
   AND objid=81492033 AND database=(SELECT oid FROM pg_database WHERE datname=current_database()))`).Scan(&waiting)
		if waiting {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	_, _ = gate.Exec(ctx, "SELECT pg_advisory_unlock_shared(81492033)")
	gate.Release()
	change := <-changed
	if !waiting || change.Code != 200 {
		t.Fatal("mode change did not wait for in-flight send")
	}
	if rec := human("PUT", prefix+"/test-mode", `{"enabled":false}`); rec.Code != 200 {
		t.Fatal("disable mode")
	}
	if _, err = conn.Exec(ctx, "UPDATE tenants SET workspace_limit=2 WHERE id=$1", tenant); err != nil {
		t.Fatal(err)
	}
	ts := tenancy.New(apiPool, nil, false)
	successes := make(chan bool, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := ts.CreateWorkspace(ctx, user, tenant, "extra")
			successes <- err == nil
		}()
	}
	wg.Wait()
	close(successes)
	n := 0
	for ok := range successes {
		if ok {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("quota race: %d", n)
	}

	sealed, err := vault.Seal([]byte("test-password"), "smtp:"+workspace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(ctx, "INSERT INTO smtp_providers(name,config,secret,is_default) VALUES('smtp','{}',$1,true)", sealed); err != nil {
		t.Fatal(err)
	}
	var providerID, hookID string
	if err = db.QueryRow(ctx, "SELECT id FROM smtp_providers WHERE is_default").Scan(&providerID); err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&hookID); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		scope, sql string
		args       []any
	}{
		{"native-events:" + workspace + ":" + providerID, "INSERT INTO native_delivery_sources(provider_id,verification_key) VALUES($1,$2)", []any{providerID}},
		{"webhook:" + workspace + ":" + hookID, "INSERT INTO webhook_endpoints(id,url,kinds,secret) VALUES($1,'https://example.test',ARRAY['message.accepted'],$2)", []any{hookID}},
		{"turnstile:" + workspace, "INSERT INTO turnstile_settings(singleton,site_key,hostname,secret) VALUES(true,'site','example.test',$1)", nil},
	} {
		blob, e := vault.Seal([]byte("rewrap-test"), item.scope)
		if e != nil {
			t.Fatal(e)
		}
		args := append(item.args, blob)
		if _, e = db.Exec(ctx, item.sql, args...); e != nil {
			t.Fatal(e)
		}
	}
	if _, err = conn.Exec(ctx, "INSERT INTO local_credentials(user_id,email,password_hash) VALUES($1,'mfa@example.test',$2)", user, []byte("test")); err != nil {
		t.Fatal(err)
	}
	var mailID string
	if err = conn.QueryRow(ctx, "SELECT gen_random_uuid()::text").Scan(&mailID); err != nil {
		t.Fatal(err)
	}
	mailBlob, e := vault.Seal([]byte("rewrap-test"), "system-mail:"+mailID)
	if e != nil {
		t.Fatal(e)
	}
	if _, err = conn.Exec(ctx, "INSERT INTO system_mail_jobs(id,payload_sealed) VALUES($1,$2)", mailID, mailBlob); err != nil {
		t.Fatal(err)
	}
	mfaBlob, e := vault.Seal([]byte("rewrap-test"), "local-mfa:"+user)
	if e != nil {
		t.Fatal(e)
	}
	if _, err = conn.Exec(ctx, "INSERT INTO local_mfa(user_id,secret_sealed) VALUES($1,$2)", user, mfaBlob); err != nil {
		t.Fatal(err)
	}
	newVault, err := secrets.New("new", map[string][]byte{"test": b, "new": bytes.Repeat([]byte{9}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	worker.Vault = newVault
	if err = worker.Rewrap(ctx); err != nil {
		t.Fatal("rewrap failed:", err)
	}
	var rewrapped []byte
	if err = db.QueryRow(ctx, "SELECT secret FROM smtp_providers WHERE is_default").Scan(&rewrapped); err != nil {
		t.Fatal(err)
	}
	plain, err := newVault.Open(rewrapped, "smtp:"+workspace)
	if err != nil || string(plain) != "test-password" {
		t.Fatal("rewrap failed")
	}
	for _, item := range []struct {
		sql, scope string
		pool       interface {
			QueryRow(context.Context, string, ...any) pgx.Row
		}
	}{
		{"SELECT verification_key FROM native_delivery_sources", "native-events:" + workspace + ":" + providerID, db},
		{"SELECT secret FROM webhook_endpoints", "webhook:" + workspace + ":" + hookID, db},
		{"SELECT secret FROM turnstile_settings", "turnstile:" + workspace, db},
		{"SELECT secret_sealed FROM local_mfa", "local-mfa:" + user, pool},
		{"SELECT payload_sealed FROM system_mail_jobs", "system-mail:" + mailID, pool},
	} {
		var blob []byte
		if e := item.pool.QueryRow(ctx, item.sql).Scan(&blob); e != nil {
			t.Fatal(e)
		}
		if _, e := vault.Open(blob, item.scope); e == nil {
			t.Fatal("secret retained old encryption key")
		}
		plain, e := newVault.Open(blob, item.scope)
		if e != nil || string(plain) != "rewrap-test" {
			t.Fatal("secret rewrap failed", e)
		}
	}
	if err = worker.Tick(ctx); err != nil {
		t.Fatal("second workspace failed:", err)
	}
	var other string
	if err = conn.QueryRow(ctx, "SELECT id FROM workspaces WHERE tenant_id=$1 AND id<>$2 AND state='active'", tenant, workspace).Scan(&other); err != nil {
		t.Fatal(err)
	}
	if rec := contactHTTP("GET", "/v1/tenants/"+tenant+"/workspaces/"+other+"/contacts", "", contactKey); rec.Code != 403 {
		t.Fatalf("cross workspace contacts: %d", rec.Code)
	}

	var ref []byte
	if err = conn.QueryRow(ctx, "SELECT secret_ref FROM workspaces WHERE id=$1", workspace).Scan(&ref); err != nil {
		t.Fatal(err)
	}
	raw, err := newVault.Open(ref, "workspace-db:"+workspace)
	if err != nil {
		t.Fatal(err)
	}
	var credential credentials
	if json.Unmarshal(raw, &credential) != nil {
		t.Fatal("invalid credentials")
	}
	cross := cfg.Copy()
	cross.User = credential.User
	cross.Password = credential.Password
	cross.Database = "flq_d_" + strings.ReplaceAll(other, "-", "")
	forbidden, err := pgx.ConnectConfig(ctx, cross)
	if err == nil {
		forbidden.Close(ctx)
		t.Fatal("cross-workspace database access allowed")
	}
	db.Close()
	access.Close()
	if _, err = conn.Exec(ctx, "UPDATE workspaces SET state='deleting',deletion_after=now()-interval '1 second' WHERE id=$1", workspace); err != nil {
		t.Fatal(err)
	}
	if err = worker.Purge(ctx, workspace); err != nil {
		t.Fatal("purge failed:", err)
	}
	var deleted string
	if err = conn.QueryRow(ctx, "SELECT state FROM workspaces WHERE id=$1", workspace).Scan(&deleted); err != nil || deleted != "deleted" {
		t.Fatal("purge not recorded")
	}

}
