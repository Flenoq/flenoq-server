package messaging

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type TemplateSummary struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	VersionID string `json:"version_id"`
	Version   int    `json:"version"`
}
type TemplateDetail struct {
	Translations map[string]Translation `json:"translations,omitempty"`
	TemplateSummary
	Subject string  `json:"subject"`
	HTML    string  `json:"html"`
	Format  string  `json:"source_format"`
	MJML    *string `json:"mjml,omitempty"`
}

func ListTemplates(ctx context.Context, db *pgxpool.Pool, cursor string) (map[string]any, error) {
	var after any
	if cursor != "" {
		if !templateUUID(cursor) {
			return nil, ErrTemplateInvalid
		}
		after = cursor
	}
	rows, err := db.Query(ctx, `SELECT t.id,t.name,v.id,v.version FROM templates t
 JOIN LATERAL (SELECT id,version FROM template_versions WHERE template_id=t.id ORDER BY version DESC LIMIT 1) v ON true
 WHERE ($1::uuid IS NULL OR t.id>$1::uuid) ORDER BY t.id LIMIT 101`, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []TemplateSummary{}
	for rows.Next() {
		var x TemplateSummary
		if err = rows.Scan(&x.ID, &x.Name, &x.VersionID, &x.Version); err != nil {
			return nil, err
		}
		items = append(items, x)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	next := ""
	if len(items) > 100 {
		items = items[:100]
		next = items[99].ID
	}
	return map[string]any{"items": items, "next_cursor": next}, nil
}
func GetTemplate(ctx context.Context, db *pgxpool.Pool, id string) (TemplateDetail, error) {
	var item TemplateDetail
	if !templateUUID(id) {
		return item, ErrTemplateNotFound
	}
	var raw []byte
	err := db.QueryRow(ctx, `SELECT t.id,t.name,v.id,v.version,v.subject,v.html,v.source_format,v.mjml_source,v.translations FROM templates t
 JOIN template_versions v ON v.template_id=t.id WHERE t.id=$1 ORDER BY v.version DESC LIMIT 1`, id).
		Scan(&item.ID, &item.Name, &item.VersionID, &item.Version, &item.Subject, &item.HTML, &item.Format, &item.MJML, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return item, ErrTemplateNotFound
	}
	if err == nil {
		item.Translations, err = publicTranslations(raw)
	}
	return item, err
}
