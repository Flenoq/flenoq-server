package campaigns

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/modules/contacts"
	"github.com/Flenoq/flenoq-server/internal/modules/messaging"
	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestSignificance(t *testing.T) {
	x := Experiment{Metric: "opens", MinSample: 10}
	if _, ok := significant(VariantStats{Queued: 10, Opens: 1}, VariantStats{Queued: 10, Opens: 9}, x); ok {
		t.Fatal("insufficient observations")
	}
	w, ok := significant(VariantStats{Queued: 100, Opens: 20}, VariantStats{Queued: 100, Opens: 60}, x)
	if !ok || w != "b" {
		t.Fatal(w, ok)
	}
}

func TestCampaignPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx := context.Background()
	admin, e := pgx.Connect(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer admin.Close(ctx)
	name := fmt.Sprintf("flq_campaigns_%d", time.Now().UnixNano())
	ident := pgx.Identifier{name}.Sanitize()
	if _, e = admin.Exec(ctx, "CREATE DATABASE "+ident); e != nil {
		t.Fatal(e)
	}
	defer func() { _, _ = admin.Exec(ctx, "DROP DATABASE "+ident+" WITH (FORCE)") }()
	cfg, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		t.Fatal(e)
	}
	cfg.ConnConfig.Database = name
	db, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	conn, e := pgx.ConnectConfig(ctx, cfg.ConnConfig.Copy())
	if e != nil {
		t.Fatal(e)
	}
	e = database.Migrate(ctx, conn, "workspace")
	conn.Close(ctx)
	if e != nil {
		t.Fatal(e)
	}
	vault, e := secrets.New("a", map[string][]byte{"a": make([]byte, 32)})
	if e != nil {
		t.Fatal(e)
	}
	cs := contacts.Store{Vault: vault}
	svc := Service{Vault: vault}
	c, e := cs.Upsert(ctx, db, "a@example.com", nil)
	if e != nil {
		t.Fatal(e)
	}
	list, e := cs.SaveList(ctx, db, "", "News", true)
	if e != nil {
		t.Fatal(e)
	}
	if e = cs.SetSubscription(ctx, db, "ws", c.ID, list.ID, "subscribed", "test"); e != nil {
		t.Fatal(e)
	}
	tpl, e := messaging.SaveTemplate(ctx, db, "", messaging.TemplateInput{Name: "News", Subject: "Hello {{.name}}", HTML: "<p>Hello {{.name}}</p>", Translations: map[string]messaging.Translation{"es": {Subject: "Hola {{.name}}", HTML: "<p>Hola {{.name}}</p>"}}})
	if e != nil {
		t.Fatal(e)
	}
	var provider string
	if e = db.QueryRow(ctx, `INSERT INTO smtp_providers(name,config,secret,is_default) VALUES('test','{}','\\x00',true) RETURNING id`).Scan(&provider); e != nil {
		t.Fatal(e)
	}
	d := Definition{Name: "News", ListID: list.ID, TemplateVersionID: tpl["version_id"], ProviderID: provider, Timezone: "UTC", Variables: map[string]string{"name": "Alice"}}
	snap, e := RulesForAccess(ctx, db, d)
	if e != nil {
		t.Fatal(e)
	}
	p, e := svc.Preview(ctx, db, "ws", d, snap)
	if e != nil || p["eligible"] != int64(1) {
		t.Fatal(p, e)
	}
	campaign, e := svc.Save(ctx, db, "", d)
	if e != nil {
		t.Fatal(e)
	}
	if e = svc.Schedule(ctx, db, campaign.ID, campaign.UpdatedAt, snap); e != nil {
		t.Fatal(e)
	}
	if e = svc.Transition(ctx, db, campaign.ID, "pause"); e != nil {
		t.Fatal(e)
	}
	if e = svc.Tick(ctx, db, "ws"); e != nil {
		t.Fatal(e)
	}
	var n int
	if e = db.QueryRow(ctx, "SELECT count(*) FROM campaign_recipients").Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
	if e = svc.Transition(ctx, db, campaign.ID, "resume"); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 3; i++ {
		if e = svc.Tick(ctx, db, "ws"); e != nil {
			t.Fatal(e)
		}
	}
	if e = db.QueryRow(ctx, "SELECT count(*) FROM messages WHERE campaign_id=$1", campaign.ID).Scan(&n); e != nil || n != 1 {
		t.Fatal(n, e)
	}
	if e = cs.SetSubscription(ctx, db, "ws", c.ID, list.ID, "unsubscribed", "test"); e != nil {
		t.Fatal(e)
	}
	ms := messaging.Service{Vault: vault}
	if e = ms.ProcessOne(ctx, db, "ws"); e != nil {
		t.Fatal(e)
	}
	var status string
	if e = db.QueryRow(ctx, "SELECT status FROM messages WHERE campaign_id=$1", campaign.ID).Scan(&status); e != nil || status != "failed" {
		t.Fatal(status, e)
	}
	report, e := svc.Report(ctx, db, campaign.ID)
	if e != nil || report["variants"] == nil {
		t.Fatal(report, e)
	}
	if e = svc.Retry(ctx, db, campaign.ID); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRow(ctx, "SELECT status FROM messages WHERE campaign_id=$1", campaign.ID).Scan(&status); e != nil || status != "failed" {
		t.Fatal(status, e)
	}
	// Freeze profile fields at audience selection.
	if _, e = db.Exec(ctx, "UPDATE workspace_settings SET test_mode=true"); e != nil {
		t.Fatal(e)
	}
	var firstContact string
	for i := 0; i < 40; i++ {
		person, e := cs.Upsert(ctx, db, fmt.Sprintf("person%d@example.com", i), map[string]any{"first_name": "Before", "language": "es"})
		if e != nil {
			t.Fatal(e)
		}
		if i == 0 {
			firstContact = person.ID
		}
		if e = cs.SetSubscription(ctx, db, "ws", person.ID, list.ID, "subscribed", "test"); e != nil {
			t.Fatal(e)
		}
	}
	var sourceID string
	if e = db.QueryRow(ctx, `INSERT INTO campaign_data_sources(name,url) VALUES('test','https://example.com/data') RETURNING id`).Scan(&sourceID); e != nil {
		t.Fatal(e)
	}
	external := map[string]map[string]string{firstContact: {"external": "Before"}}
	fetches := 0
	svc.sourceFetcher = func(context.Context, string, string) (map[string]map[string]string, error) {
		fetches++
		return external, nil
	}
	d.DataSourceID = sourceID
	d.ProfileFields = map[string]string{"name": "first_name"}
	d.Experiment = &Experiment{TemplateVersionID: tpl["version_id"], SamplePercent: 50, WindowMinutes: 1, Metric: "opens", MinSample: 10, DelayBMinutes: 1}
	campaign, e = svc.Save(ctx, db, "", d)
	if e != nil {
		t.Fatal(e)
	}
	snap, e = RulesForAccess(ctx, db, d)
	if e != nil {
		t.Fatal(e)
	}
	if e = svc.Schedule(ctx, db, campaign.ID, campaign.UpdatedAt, snap, "ws"); e != nil {
		t.Fatal(e)
	}
	external[firstContact]["external"] = "After"
	if fetches != 1 {
		t.Fatalf("unexpected fetches %d", fetches)
	}
	if e = svc.Tick(ctx, db, "ws"); e != nil {
		t.Fatal(e)
	}
	var frozen string
	if e = db.QueryRow(ctx, "SELECT profile_variables->>'external' FROM campaign_recipients WHERE campaign_id=$1 AND contact_id=$2", campaign.ID, firstContact).Scan(&frozen); e != nil || frozen != "Before" {
		var status, details string
		_ = db.QueryRow(ctx, "SELECT status,definition::text FROM campaigns WHERE id=$1", campaign.ID).Scan(&status, &details)
		var count int
		_ = db.QueryRow(ctx, "SELECT count(*) FROM campaign_recipients WHERE campaign_id=$1", campaign.ID).Scan(&count)
		t.Fatalf("source snapshot %q %v status=%s count=%d details=%s", frozen, e, status, count, details)
	}
	if _, e = db.Exec(ctx, `UPDATE contacts SET profile=profile || '{"first_name":"After","language":"fr"}'::jsonb WHERE email LIKE 'person%'`); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 12; i++ {
		if e = svc.Tick(ctx, db, "ws"); e != nil {
			t.Fatal(e)
		}
	}
	var held, original, reserve int
	if e = db.QueryRow(ctx, `SELECT count(*) FILTER(WHERE m.status='held'),count(*) FILTER(WHERE m.subject='Hola Before'),count(*) FILTER(WHERE r.variant='pending')
 FROM campaign_recipients r LEFT JOIN messages m ON m.id=r.message_id WHERE r.campaign_id=$1`, campaign.ID).Scan(&held, &original, &reserve); e != nil || held == 0 || held != original || reserve == 0 {
		t.Fatal(held, original, reserve, e)
	}
	if e = svc.Finalize(ctx, db, campaign.ID, "a"); e != ErrConflict {
		t.Fatal("premature winner", e)
	}
	// Simulate completed sample delivery, then a closed observation window.
	if _, e = db.Exec(ctx, "UPDATE messages SET status='accepted' WHERE campaign_id=$1", campaign.ID); e != nil {
		t.Fatal(e)
	}
	if e = svc.Tick(ctx, db, "ws"); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(ctx, "UPDATE campaigns SET experiment_observe_at=now()-interval '2 minutes' WHERE id=$1", campaign.ID); e != nil {
		t.Fatal(e)
	}
	if e = svc.Finalize(ctx, db, campaign.ID, "b"); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 12; i++ {
		if e = svc.Tick(ctx, db, "ws"); e != nil {
			t.Fatal(e)
		}
	}
	var pending int
	if e = db.QueryRow(ctx, "SELECT count(*) FROM campaign_recipients WHERE campaign_id=$1 AND variant='pending'", campaign.ID).Scan(&pending); e != nil || pending != 0 {
		t.Fatal(pending, e)
	}
	if e = svc.Transition(ctx, db, campaign.ID, "cancel"); e != nil {
		t.Fatal(e)
	}
	if e = db.QueryRow(ctx, "SELECT count(*) FROM messages WHERE campaign_id=$1 AND status='held'", campaign.ID).Scan(&n); e != nil || n != 0 {
		t.Fatal(n, e)
	}
	first, e := svc.Test(ctx, db, campaign.ID, "tester@example.com", "same")
	if e != nil {
		t.Fatal(e)
	}
	second, e := svc.Test(ctx, db, campaign.ID, "tester@example.com", "same")
	if e != nil || first["id"] != second["id"] {
		t.Fatal(first, second, e)
	}
	if _, e = svc.Test(ctx, db, campaign.ID, "other@example.com", "same"); e != ErrConflict {
		t.Fatal("expected idempotency conflict", e)
	}

}
