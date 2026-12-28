package messaging

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Flenoq/flenoq-server/internal/platform/database"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestBlockRegistryPostgres(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL and MJML compiler")
	}
	ctx := context.Background()
	admin, e := pgx.Connect(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer admin.Close(ctx)
	name := fmt.Sprintf("flq_blocks_%d", time.Now().UnixNano())
	ident := pgx.Identifier{name}.Sanitize()
	if _, e = admin.Exec(ctx, "CREATE DATABASE "+ident); e != nil {
		t.Fatal(e)
	}
	defer admin.Exec(ctx, "DROP DATABASE "+ident+" WITH (FORCE)")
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
	conn, e := db.Acquire(ctx)
	if e != nil {
		t.Fatal(e)
	}
	e = database.Migrate(ctx, conn.Conn(), "workspace")
	conn.Release()
	if e != nil {
		t.Fatal(e)
	}
	fragment := `<mj-section><mj-column><mj-text>Hello {{.Name}}</mj-text></mj-column></mj-section>`
	first, e := SaveBlock(ctx, db, "header", fragment)
	if e != nil || first.Version != 1 {
		t.Fatal("save", e)
	}
	if _, e = SaveBlock(ctx, db, "bad", `<flenoq-block name="header" version="1" />`); e == nil {
		t.Fatal("nested block accepted")
	}
	if _, e = SaveBlock(ctx, db, "bad", `<mj-include path="/etc/passwd" />`); e == nil {
		t.Fatal("include accepted")
	}
	if _, e = SaveBlock(ctx, db, "bad", `<mj-text>not a section</mj-text>`); e == nil {
		t.Fatal("invalid fragment accepted")
	}
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, err := SaveBlock(ctx, db, "header", fragment)
			if err != nil || b.Version != 1 {
				t.Error("duplicate version", err)
			}
		}()
	}
	wg.Wait()
	source := `<mjml><mj-body><flenoq-block name="header" version="1" /></mj-body></mjml>`
	tpl, e := SaveTemplate(ctx, db, "", TemplateInput{Name: "Welcome", Subject: "Hi {{.Name}}", MJML: source})
	if e != nil {
		t.Fatal("template save", e)
	}
	second, e := SaveBlock(ctx, db, "header", strings.Replace(fragment, "Hello", "Goodbye", 1))
	if e != nil || second.Version != 2 {
		t.Fatal("second", e)
	}
	rendered, e := RenderVersion(ctx, db, tpl["version_id"], map[string]string{"Name": "<test>"})
	if e != nil || !strings.Contains(rendered.HTML, "Hello") || strings.Contains(rendered.HTML, "Goodbye") || strings.Contains(rendered.HTML, "<test>") {
		t.Fatal("snapshot or escaping", e)
	}
	detail, e := GetTemplate(ctx, db, tpl["id"])
	if e != nil || detail.MJML == nil || *detail.MJML != source {
		t.Fatal("source not preserved", e)
	}
	if _, e = SaveTemplate(ctx, db, "", TemplateInput{Name: "Bad", Subject: "Hi", MJML: strings.Replace(source, `version="1"`, `version="9"`, 1)}); e == nil {
		t.Fatal("missing version accepted")
	}
	if _, e = SaveTemplate(ctx, db, "", TemplateInput{Name: "Bad", Subject: "Hi", MJML: strings.Replace(source, `version="1"`, `version="0"`, 1)}); e == nil {
		t.Fatal("invalid reference accepted")
	}
	latest, e := GetBlock(ctx, db, "header", 0)
	if e != nil || latest.Version != 2 {
		t.Fatal("latest", e)
	}
	list, e := ListBlocks(ctx, db)
	if e != nil || len(list) != 1 || list[0].MJML != "" {
		t.Fatal("list", e)
	}
	advanced := `<mjml><mj-body><mj-section><mj-column><mj-text>{{if .Show}}Hello {{upper .Name}}{{else}}Guest{{end}} {{range split .Items ","}}[{{trim .}}]{{end}}</mj-text></mj-column></mj-section></mj-body></mjml>`
	translated := strings.Replace(advanced, "Hello", "Hola", 1)
	multilingual, e := SaveTemplate(ctx, db, "", TemplateInput{Name: "localized", Subject: "Hi {{.Name}}", MJML: advanced,
		Translations: map[string]Translation{"es": {Subject: "Hola {{.Name}}", MJML: translated}}})
	if e != nil {
		t.Fatal("localized save", e)
	}
	vars := map[string]string{"Show": "yes", "Name": "Ana", "Items": "a, b"}
	es, e := RenderVersionLocale(ctx, db, multilingual["version_id"], vars, "es")
	if e != nil || es.Subject != "Hola Ana" || !strings.Contains(es.Text, "Hola ANA") || !strings.Contains(es.Text, "[a][b]") {
		t.Fatal("localized render", es.Subject, e)
	}
	fallback, e := RenderVersionLocale(ctx, db, multilingual["version_id"], vars, "fr")
	if e != nil || fallback.Subject != "Hi Ana" || !strings.Contains(fallback.Text, "Hello ANA") {
		t.Fatal("fallback", e)
	}
	if _, e = RenderVersionLocale(ctx, db, multilingual["version_id"], vars, "../../es"); e == nil {
		t.Fatal("invalid locale accepted")
	}
	detail, e = GetTemplate(ctx, db, multilingual["id"])
	if e != nil || detail.Translations["es"].MJML != translated {
		t.Fatal("translation source not preserved", e)
	}
	if _, e = SaveTemplate(ctx, db, "", TemplateInput{Name: "bad", Subject: "Hi", MJML: advanced,
		Translations: map[string]Translation{"es": {Subject: "Hola", MJML: `<mj-include path="/etc/passwd" />`}}}); e == nil {
		t.Fatal("unsafe translation accepted")
	}

	send := func(locale string) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"to":"test@example.test","template_version_id":"%s","locale":"%s","variables":{"Show":"yes","Name":"Ana","Items":"a, b"}}`, multilingual["version_id"], locale)
		req := httptest.NewRequest("POST", "/messages", strings.NewReader(body))
		req.Header.Set("Idempotency-Key", "locale-test")
		w := httptest.NewRecorder()
		(&Service{}).send(w, req, db, "ws")
		return w
	}
	if w := send("es"); w.Code != 202 {
		t.Fatal("localized send", w.Code, w.Body.String())
	}
	if w := send("fr"); w.Code != 409 {
		t.Fatal("locale idempotency conflict", w.Code)
	}
	var subject, locale string
	if e = db.QueryRow(ctx, "SELECT subject,requested_locale FROM messages WHERE idempotency_key='locale-test'").Scan(&subject, &locale); e != nil || subject != "Hola Ana" || locale != "es" {
		t.Fatal("localized snapshot", subject, locale, e)
	}

}
