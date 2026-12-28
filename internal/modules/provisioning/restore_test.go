package provisioning

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This destructive simulation is opt-in and only creates randomly named test
// resources. The container must be the disposable PostgreSQL from test-restore.sh.
func TestRestoreDisposable(t *testing.T) {
	container := os.Getenv("TEST_RESTORE_CONTAINER")
	dsn := os.Getenv("TEST_DATABASE_URL")
	if container == "" {
		t.Skip("requires disposable restore container")
	}
	u, err := url.Parse(dsn)
	if err != nil || u.Hostname() != "127.0.0.1" || u.User == nil || u.User.Username() != "postgres" {
		t.Fatal("restore test requires a loopback postgres test DSN")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("test connection failed")
	}
	defer admin.Close(ctx)
	random := make([]byte, 12)
	if _, err = rand.Read(random); err != nil {
		t.Fatal(err)
	}
	suffix := hex.EncodeToString(random)
	systemName := "test_restore_sys_" + suffix
	restoredName := "test_restore_copy_" + suffix
	create := func(name, owner string) {
		t.Helper()
		sql := "CREATE DATABASE " + ident(name)
		if owner != "" {
			sql += " OWNER " + ident(owner)
		}
		if _, e := admin.Exec(ctx, sql); e != nil {
			t.Fatal("create test database failed")
		}
	}
	drop := func(name string) { _, _ = admin.Exec(ctx, "DROP DATABASE IF EXISTS "+ident(name)+" WITH (FORCE)") }
	create(systemName, "")
	defer drop(systemName)
	create(restoredName, "")
	defer drop(restoredName)
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = systemName
	system, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer system.Close()
	conn, err := system.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = database.Migrate(ctx, conn.Conn(), "system")
	conn.Release()
	if err != nil {
		t.Fatal("system migration failed")
	}
	var user, tenant, workspace string
	scan := func(sql string, dst *string, args ...any) {
		t.Helper()
		if e := system.QueryRow(ctx, sql, args...).Scan(dst); e != nil {
			t.Fatal("fixture setup failed")
		}
	}
	scan("INSERT INTO users(issuer,subject) VALUES('restore-test','owner') RETURNING id", &user)
	scan("INSERT INTO tenants(name) VALUES('restore-test') RETURNING id", &tenant)
	if _, err = system.Exec(ctx, "INSERT INTO tenant_memberships(tenant_id,user_id,role) VALUES($1,$2,'owner')", tenant, user); err != nil {
		t.Fatal(err)
	}
	scan("INSERT INTO workspaces(tenant_id,name,created_by) VALUES($1,'restore-test',$2) RETURNING id", &workspace, tenant, user)
	s := strings.ReplaceAll(workspace, "-", "")
	wsDB, backupDB, owner, runtime := "flq_d_"+s, "test_restore_old_"+suffix, "flq_o_"+s, "flq_r_"+s
	defer func() {
		drop(wsDB)
		drop(backupDB)
		_, _ = admin.Exec(ctx, "DROP ROLE IF EXISTS "+ident(runtime))
		_, _ = admin.Exec(ctx, "DROP ROLE IF EXISTS "+ident(owner))
	}()
	key := make([]byte, 32)
	if _, err = rand.Read(key); err != nil {
		t.Fatal(err)
	}
	vault, err := secrets.New("restore", map[string][]byte{"restore": key})
	if err != nil {
		t.Fatal(err)
	}
	worker := Worker{System: system, Admin: cfg.ConnConfig, Vault: vault}
	locked, err := system.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = worker.provision(ctx, locked, workspace, tenant, user)
	locked.Release()
	if err != nil {
		t.Fatal("provision failed")
	}
	access := &workspaceaccess.Service{System: system, Vault: vault, Base: cfg.ConnConfig}
	pool, release, err := access.AcquireForUser(ctx, user, tenant, workspace, "messages:send")
	if err != nil {
		t.Fatal("workspace access failed")
	}
	_, err = pool.Exec(ctx, `INSERT INTO messages(idempotency_key,request_hash,recipient,subject,html)
 VALUES('restore-test',decode('01','hex'),'test@example.test','test','test')`)
	release()
	access.Close()
	if err != nil {
		t.Fatal("seed failed")
	}
	// Rotate against the disposable workspace before taking the backup. The
	// old credential must stop working and the restored reference must use
	// the newly validated credential.
	var before, after []byte
	if err = system.QueryRow(ctx, "SELECT secret_ref FROM workspaces WHERE id=$1", workspace).Scan(&before); err != nil {
		t.Fatal("read original credential failed")
	}
	raw, err := vault.Open(before, "workspace-db:"+workspace)
	var oldCred, newCred credentials
	if err != nil || json.Unmarshal(raw, &oldCred) != nil {
		t.Fatal("decode original credential failed")
	}
	if err = worker.Rotate(ctx, workspace); err != nil {
		t.Fatal("credential rotation failed")
	}
	if err = system.QueryRow(ctx, "SELECT secret_ref FROM workspaces WHERE id=$1", workspace).Scan(&after); err != nil {
		t.Fatal("read rotated credential failed")
	}
	raw, err = vault.Open(after, "workspace-db:"+workspace)
	if err != nil || json.Unmarshal(raw, &newCred) != nil || oldCred.Password == newCred.Password {
		t.Fatal("rotated credential invalid")
	}
	checkCfg := cfg.ConnConfig.Copy()
	checkCfg.Database, checkCfg.User, checkCfg.Password = oldCred.Database, oldCred.User, oldCred.Password
	if stale, e := pgx.ConnectConfig(ctx, checkCfg); e == nil {
		stale.Close(ctx)
		t.Fatal("old credential still accepted")
	}
	checkCfg.Password = newCred.Password
	rotated, err := pgx.ConnectConfig(ctx, checkCfg)
	if err != nil {
		t.Fatal("rotated credential rejected")
	}
	rotated.Close(ctx)

	dir := t.TempDir()
	dump := func(name string) string {
		t.Helper()
		path := filepath.Join(dir, name+".dump")
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		cmd := exec.CommandContext(ctx, "docker", "exec", container, "pg_dump", "-U", "postgres", "-Fc", "--no-owner", "--no-acl", "-d", name)
		cmd.Stdout = f
		e = cmd.Run()
		closeErr := f.Close()
		if e != nil || closeErr != nil {
			t.Fatal("dump failed")
		}
		return path
	}
	restore := func(path, name, role string) {
		t.Helper()
		f, e := os.Open(path)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		args := []string{"exec", "-i", container, "pg_restore", "-U", "postgres", "--exit-on-error", "--clean", "--if-exists", "--no-owner", "--no-acl", "-d", name}
		if role != "" {
			args = append(args, "--role", role)
		}
		cmd := exec.CommandContext(ctx, "docker", args...)
		cmd.Stdin = f
		if cmd.Run() != nil {
			t.Fatal("restore failed")
		}
	}
	// The test is quiescent: a coordinated online backup needs a separate policy.
	systemDump, workspaceDump := dump(systemName), dump(wsDB)
	restore(systemDump, restoredName, "")
	// Recreate the exact database name referenced by the encrypted system record.
	if _, err = admin.Exec(ctx, "ALTER DATABASE "+ident(wsDB)+" RENAME TO "+ident(backupDB)); err != nil {
		t.Fatal("rename test workspace failed")
	}
	create(wsDB, owner)
	restore(workspaceDump, wsDB, owner)
	if _, err = admin.Exec(ctx, "REVOKE ALL ON DATABASE "+ident(wsDB)+" FROM PUBLIC"); err != nil {
		t.Fatal("database ACL failed")
	}
	if _, err = admin.Exec(ctx, "GRANT CONNECT ON DATABASE "+ident(wsDB)+" TO "+ident(runtime)); err != nil {
		t.Fatal("runtime connect grant failed")
	}
	wsCfg := cfg.ConnConfig.Copy()
	wsCfg.Database = wsDB
	wsConn, err := pgx.ConnectConfig(ctx, wsCfg)
	if err != nil {
		t.Fatal("restored connection failed")
	}
	if _, err = wsConn.Exec(ctx, "SET ROLE "+ident(owner)); err != nil {
		wsConn.Close(ctx)
		t.Fatal("owner role failed")
	}
	err = grantRuntime(ctx, wsConn, runtime)
	wsConn.Close(ctx)
	if err != nil {
		t.Fatal("runtime grants failed")
	}
	// Verify the actual runtime role can access the new durable sweep state.
	runtimeConn, err := pgx.ConnectConfig(ctx, wsCfg)
	if err != nil {
		t.Fatal("runtime verification connection failed")
	}
	if _, err = runtimeConn.Exec(ctx, "SET ROLE "+ident(runtime)); err == nil {
		_, err = runtimeConn.Exec(ctx, `SELECT flow_id FROM automation_segment_sweeps LIMIT 0`)
	}
	if err == nil {
		_, err = runtimeConn.Exec(ctx, `INSERT INTO automation_segment_sweeps(flow_id,version) SELECT id,current_version FROM automation_flows WHERE false`)
	}
	if err == nil {
		_, err = runtimeConn.Exec(ctx, `UPDATE automation_segment_sweeps SET next_at=now() WHERE false`)
	}
	if err == nil {
		_, err = runtimeConn.Exec(ctx, `DELETE FROM automation_segment_sweeps WHERE false`)
	}
	runtimeConn.Close(ctx)
	if err != nil {
		t.Fatal("runtime sweep permissions failed", err)
	}
	restoredCfg := cfg.Copy()
	restoredCfg.ConnConfig.Database = restoredName
	restored, err := pgxpool.NewWithConfig(ctx, restoredCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	if err = database.Check(ctx, restored, "system"); err != nil {
		t.Fatal("restored system schema invalid")
	}
	recovered := &workspaceaccess.Service{System: restored, Vault: vault, Base: cfg.ConnConfig}
	defer recovered.Close()
	pool, release, err = recovered.AcquireForUser(ctx, user, tenant, workspace, "messages:read")
	if err != nil {
		t.Fatal("restored reference or credentials invalid")
	}
	var count int
	err = pool.QueryRow(ctx, "SELECT count(*) FROM messages WHERE idempotency_key='restore-test'").Scan(&count)
	release()
	if err != nil || count != 1 {
		t.Fatal("restored data missing")
	}
	if _, _, err = recovered.AcquireForUser(ctx, user, "00000000-0000-0000-0000-000000000000", workspace, "messages:read"); err == nil {
		t.Fatal("cross-tenant access allowed")
	}
	wrong, _ := secrets.New("restore", map[string][]byte{"restore": make([]byte, 32)})
	invalid := &workspaceaccess.Service{System: restored, Vault: wrong, Base: cfg.ConnConfig}
	defer invalid.Close()
	if _, _, err = invalid.AcquireForUser(ctx, user, tenant, workspace, "messages:read"); err == nil {
		t.Fatal("wrong key accepted")
	}
}
