package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/Flenoq/flenoq-server/internal/modules/templates"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrTemplateInvalid = errors.New("invalid template")
var ErrTemplateNotFound = errors.New("template not found")

type TemplateInput struct {
	Translations map[string]Translation `json:"translations,omitempty"`
	Name         string                 `json:"name"`
	Subject      string                 `json:"subject"`
	HTML         string                 `json:"html,omitempty"`
	MJML         string                 `json:"mjml,omitempty"`
}

func templateUUID(id string) bool { var u pgtype.UUID; return u.Scan(id) == nil && u.Valid }
func SaveTemplate(ctx context.Context, db *pgxpool.Pool, id string, b TemplateInput) (map[string]string, error) {
	if id != "" && !templateUUID(id) {
		return nil, ErrTemplateNotFound
	}
	if b.Name == "" || b.Subject == "" || (b.HTML == "") == (b.MJML == "") || strings.ContainsAny(b.Subject, "\r\n") || len(b.HTML) > 1<<20 || len(b.Subject) > 998 || len(b.Name) > 200 {
		return nil, ErrTemplateInvalid
	}
	format := "html"
	var source, expanded any
	if b.MJML != "" {
		if !templates.ValidMJMLTemplate(b.MJML) || !templates.ValidMJMLTemplate(b.Subject) {
			return nil, ErrTemplateInvalid
		}
		expandedSource, err := expandBlocks(ctx, db, b.MJML)
		if err != nil || !templates.ValidMJMLTemplate(expandedSource) {
			return nil, ErrTemplateInvalid
		}
		if expandedSource != b.MJML {
			expanded = expandedSource
		}
		compiled, err := templates.CompileMJML(ctx, templates.ValidationSource(expandedSource))
		if err != nil {
			return nil, ErrTemplateInvalid
		}
		format, source, b.HTML = "mjml", b.MJML, compiled.HTML
	}
	translations, err := prepareTranslations(ctx, db, format, b.Translations)
	if err != nil {
		return nil, err
	}
	translationJSON, err := json.Marshal(translations)
	if err != nil {
		return nil, err
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	if id == "" {
		err = tx.QueryRow(ctx, "INSERT INTO templates(name) VALUES($1) RETURNING id", b.Name).Scan(&id)
	} else {
		var found string
		err = tx.QueryRow(ctx, "SELECT id FROM templates WHERE id=$1 FOR UPDATE", id).Scan(&found)
		if err == nil {
			_, err = tx.Exec(ctx, "UPDATE templates SET name=$2 WHERE id=$1", id, b.Name)
		}
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrTemplateNotFound
	}
	if err != nil {
		return nil, err
	}
	var version string
	err = tx.QueryRow(ctx, `INSERT INTO template_versions(template_id,version,subject,html,source_format,mjml_source,expanded_mjml_source,translations)
 SELECT $1,COALESCE(MAX(version),0)+1,$2,$3,$4,$5,$6,$7 FROM template_versions WHERE template_id=$1 RETURNING id`, id, b.Subject, b.HTML, format, source, expanded, translationJSON).Scan(&version)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return map[string]string{"id": id, "version_id": version}, nil
}
func RenderTemplate(ctx context.Context, db *pgxpool.Pool, id string, vars map[string]string) (map[string]string, error) {
	return RenderTemplateLocale(ctx, db, id, vars, "")
}
func RenderTemplateLocale(ctx context.Context, db *pgxpool.Pool, id string, vars map[string]string, locale string) (map[string]string, error) {
	if !validLocale(locale) {
		return nil, ErrTemplateInvalid
	}
	if !templateUUID(id) {
		return nil, ErrTemplateNotFound
	}
	var version string
	if err := db.QueryRow(ctx, `SELECT id FROM template_versions WHERE template_id=$1 ORDER BY version DESC LIMIT 1`, id).Scan(&version); err != nil {
		return nil, ErrTemplateNotFound
	}
	r, err := RenderVersionLocale(ctx, db, version, vars, locale)
	if err != nil {
		return nil, ErrTemplateInvalid
	}
	return map[string]string{"version_id": version, "subject": r.Subject, "html": r.HTML, "text": r.Text}, nil
}
