package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"unicode"

	"github.com/Flenoq/flenoq-server/internal/modules/templates"
	"github.com/jackc/pgx/v5"
	"golang.org/x/net/html"
)

// renderVersion renders variables before compiling MJML. The source remains
// immutable; HTML template escaping is applied before untrusted values enter MJML.
type QueryRower interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// RenderVersion renders an immutable version using the supplied database snapshot.
func RenderVersion(ctx context.Context, db QueryRower, id string, vars map[string]string) (templates.Rendered, error) {
	return RenderVersionLocale(ctx, db, id, vars, "")
}
func RenderVersionLocale(ctx context.Context, db QueryRower, id string, vars map[string]string, locale string) (templates.Rendered, error) {
	if !validLocale(locale) {
		return templates.Rendered{}, errors.New("invalid locale")
	}

	var subject, body, format string
	var mjml *string
	var translated []byte
	err := db.QueryRow(ctx, `SELECT subject,html,source_format,COALESCE(expanded_mjml_source,mjml_source),translations->$2::text FROM template_versions WHERE id=$1`, id, locale).Scan(&subject, &body, &format, &mjml, &translated)
	if err != nil {
		return templates.Rendered{}, err
	}
	if len(translated) > 0 {
		var tr storedTranslation
		if json.Unmarshal(translated, &tr) != nil {
			return templates.Rendered{}, errors.New("invalid translation")
		}
		subject = tr.Subject
		if format == "mjml" {
			mjml = &tr.Expanded
		} else {
			body = tr.HTML
		}
	}
	if format == "mjml" {
		total := 0
		if len(vars) > 100 {
			return templates.Rendered{}, errors.New("too many variables")
		}
		for k, v := range vars {
			total += len(k) + len(v)
		}
		if total > 64<<10 {
			return templates.Rendered{}, errors.New("variables too large")
		}
		if mjml == nil {
			return templates.Rendered{}, errors.New("invalid source")
		}
		body = *mjml
	}
	r, err := templates.Render(templates.Source{Subject: subject, HTML: body}, vars)
	if err != nil {
		return templates.Rendered{}, err
	}
	if format == "mjml" {
		compiled, err := templates.CompileMJML(ctx, r.HTML)
		if err != nil {
			return templates.Rendered{}, err
		}
		r.HTML, r.Text = compiled.HTML, compiled.Text
	} else {
		r.Text = plainText(r.HTML)
	}
	return r, nil
}

// plainText provides a fallback for legacy HTML templates and direct HTML sends.
func plainText(body string) string {
	z := html.NewTokenizer(strings.NewReader(body))
	var out strings.Builder
	skip := 0
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt == html.TextToken {
			if skip == 0 {
				out.WriteString(string(z.Text()))
				out.WriteByte(' ')
			}
			continue
		}
		if tt != html.StartTagToken && tt != html.EndTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		name, _ := z.TagName()
		tag := string(name)
		if tag == "script" || tag == "style" || tag == "head" {
			if tt == html.StartTagToken {
				skip++
			} else if tt == html.EndTagToken && skip > 0 {
				skip--
			}
		}
		switch tag {
		case "p", "div", "br", "h1", "h2", "h3", "li", "tr", "section":
			if skip == 0 {
				out.WriteByte('\n')
			}
		}
	}
	lines := strings.Split(out.String(), "\n")
	result := []string{}
	for _, line := range lines {
		fields := strings.FieldsFunc(line, unicode.IsSpace)
		if len(fields) > 0 {
			result = append(result, strings.Join(fields, " "))
		}
	}
	return strings.Join(result, "\n")
}

func renderVersion(ctx context.Context, db QueryRower, id string, vars map[string]string) (templates.Rendered, error) {
	return RenderVersion(ctx, db, id, vars)
}
