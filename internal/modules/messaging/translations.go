package messaging

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/Flenoq/flenoq-server/internal/modules/templates"
	"github.com/jackc/pgx/v5/pgxpool"
)

var localePattern = regexp.MustCompile(`^[a-z]{2}(-[a-z]{2})?$`)

type Translation struct {
	Subject string `json:"subject"`
	HTML    string `json:"html,omitempty"`
	MJML    string `json:"mjml,omitempty"`
}
type storedTranslation struct {
	Translation
	Expanded string `json:"expanded_mjml,omitempty"`
}

func ValidLocale(locale string) bool { return validLocale(locale) }
func validLocale(locale string) bool { return locale == "" || localePattern.MatchString(locale) }
func prepareTranslations(ctx context.Context, db *pgxpool.Pool, format string, input map[string]Translation) (map[string]storedTranslation, error) {
	if len(input) > 8 {
		return nil, ErrTemplateInvalid
	}
	out := map[string]storedTranslation{}
	total := 0
	for locale, tr := range input {
		if locale == "" || !validLocale(locale) || tr.Subject == "" || len(tr.Subject) > 998 || strings.ContainsAny(tr.Subject, "\r\n") {
			return nil, ErrTemplateInvalid
		}
		total += len(tr.Subject) + len(tr.HTML) + len(tr.MJML)
		if total > 1<<20 {
			return nil, ErrTemplateInvalid
		}
		saved := storedTranslation{Translation: tr}
		if format == "mjml" {
			if tr.HTML != "" || tr.MJML == "" || !templates.ValidMJMLTemplate(tr.MJML) || !templates.ValidMJMLTemplate(tr.Subject) {
				return nil, ErrTemplateInvalid
			}
			expanded, err := expandBlocks(ctx, db, tr.MJML)
			if err != nil || !templates.ValidMJMLTemplate(expanded) {
				return nil, ErrTemplateInvalid
			}
			if _, err = templates.CompileMJML(ctx, templates.ValidationSource(expanded)); err != nil {
				return nil, ErrTemplateInvalid
			}
			saved.Expanded = expanded
		} else if tr.MJML != "" || tr.HTML == "" || len(tr.HTML) > 1<<20 {
			return nil, ErrTemplateInvalid
		}
		out[locale] = saved
	}
	return out, nil
}
func publicTranslations(raw []byte) (map[string]Translation, error) {
	var stored map[string]storedTranslation
	if err := json.Unmarshal(raw, &stored); err != nil {
		return nil, err
	}
	out := map[string]Translation{}
	for k, v := range stored {
		out[k] = v.Translation
	}
	return out, nil
}
