package messaging

import (
	"context"
	"errors"
	"strings"

	"github.com/Flenoq/flenoq-server/internal/modules/templates"
	"github.com/jackc/pgx/v5/pgxpool"
	"net/http"
)

type DraftInput struct {
	Kind      string            `json:"kind,omitempty"`
	Subject   string            `json:"subject,omitempty"`
	MJML      string            `json:"mjml,omitempty"`
	HTML      string            `json:"html,omitempty"`
	Variables map[string]string `json:"variables,omitempty"`
}

type DraftResult struct {
	Subject string   `json:"subject"`
	HTML    string   `json:"html"`
	Text    string   `json:"text"`
	Errors  []string `json:"errors,omitempty"`
}

func CompileDraft(ctx context.Context, db *pgxpool.Pool, in DraftInput) (DraftResult, error) {
	kind := in.Kind
	if kind == "" {
		kind = "template"
	}
	if kind != "template" && kind != "block" {
		return DraftResult{}, ErrTemplateInvalid
	}
	if (in.HTML == "") == (in.MJML == "") || len(in.HTML) > 1<<20 || len(in.Subject) > 998 || strings.ContainsAny(in.Subject, "\r\n") {
		return DraftResult{}, ErrTemplateInvalid
	}
	if in.HTML != "" {
		if kind == "block" {
			return DraftResult{}, ErrTemplateInvalid
		}
		return DraftResult{Subject: in.Subject, HTML: in.HTML, Text: plainText(in.HTML)}, nil
	}
	source := in.MJML
	if kind == "block" {
		if strings.Contains(strings.ToLower(source), "flenoq-block") || !templates.ValidMJMLTemplate(source) {
			return DraftResult{}, ErrTemplateInvalid
		}
		source = "<mjml><mj-body>" + source + "</mj-body></mjml>"
	} else if !templates.ValidMJMLTemplate(source) || (in.Subject != "" && !templates.ValidMJMLTemplate(in.Subject)) {
		return DraftResult{}, ErrTemplateInvalid
	}
	if db == nil && blockRef.MatchString(source) {
		return DraftResult{}, ErrTemplateInvalid
	}
	expanded, err := expandBlocks(ctx, db, source)
	if err != nil || !templates.ValidMJMLTemplate(expanded) {
		return DraftResult{}, ErrTemplateInvalid
	}
	subject, body := in.Subject, expanded
	if len(in.Variables) > 0 {
		rendered, err := templates.Render(templates.Source{Subject: in.Subject, HTML: expanded}, in.Variables)
		if err != nil {
			return DraftResult{}, ErrTemplateInvalid
		}
		subject, body = rendered.Subject, rendered.HTML
	} else {
		body = templates.ValidationSource(expanded)
	}
	compiled, err := templates.CompileMJML(ctx, body)
	if err != nil {
		var detail *templates.CompileError
		if errors.As(err, &detail) {
			return DraftResult{Errors: detail.Errors}, ErrTemplateInvalid
		}
		return DraftResult{}, ErrTemplateInvalid
	}
	return DraftResult{Subject: subject, HTML: compiled.HTML, Text: compiled.Text}, nil
}

func (s *Service) compileDraft(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var in DraftInput
	if !decode(w, r, &in) {
		return
	}
	out, err := CompileDraft(r.Context(), db, in)
	if errors.Is(err, ErrTemplateInvalid) {
		if len(out.Errors) > 0 {
			response(w, 400, map[string]any{"code": "invalid_template", "errors": out.Errors})
			return
		}
		http.Error(w, "invalid template or MJML compiler unavailable", 400)
		return
	}
	if err != nil {
		failed(w)
		return
	}
	response(w, 200, out)
}
