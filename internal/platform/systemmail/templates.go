package systemmail

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"
)

// Template is operator-controlled plain text, not a workspace template.
// The only interpolation supported is {{.ActionURL}} in the body.
type Template struct {
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

const (
	Invitation        = "invitation"
	PasswordReset     = "password_reset"
	actionPlaceholder = "{{.ActionURL}}"
)

var errTemplates = errors.New("invalid system mail templates")

func defaultTemplates() map[string]Template {
	return map[string]Template{
		Invitation:    {"Flenoq workspace invitation", "Accept your invitation within 24 hours:\n" + actionPlaceholder},
		PasswordReset: {"Reset your Flenoq password", "Use this link within 30 minutes to reset your password:\n" + actionPlaceholder + "\nIf you did not request this, ignore this email."},
	}
}

func validTemplate(t Template) bool {
	if strings.TrimSpace(t.Subject) == "" || len(t.Subject) > 200 || len(t.Body) > 7000 ||
		strings.Count(t.Body, actionPlaceholder) != 1 || strings.ContainsAny(t.Subject, "{}") {
		return false
	}
	rest := strings.Replace(t.Body, actionPlaceholder, "", 1)
	if strings.ContainsAny(rest, "{}") {
		return false
	}
	for _, c := range t.Subject {
		if unicode.IsControl(c) {
			return false
		}
	}
	for _, c := range rest {
		if unicode.IsControl(c) && c != '\n' && c != '\t' {
			return false
		}
	}
	return true
}

func loadTemplates(path string) (map[string]Template, error) {
	out := defaultTemplates()
	if path == "" {
		return out, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errTemplates
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 32769))
	if err != nil || len(raw) > 32768 {
		return nil, errTemplates
	}
	var overrides map[string]Template
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&overrides) != nil || overrides == nil || d.Decode(&struct{}{}) != io.EOF {
		return nil, errTemplates
	}
	for kind, t := range overrides {
		if _, ok := out[kind]; !ok || !validTemplate(t) {
			return nil, errTemplates
		}
		out[kind] = t
	}
	return out, nil
}

// EnqueueTemplate constructs links exclusively from the configured platform
// origin and fixed routes. Neither callers nor templates can supply a URL.
func (s *Service) EnqueueTemplate(ctx context.Context, tx pgx.Tx, to, kind, token string) error {
	subject, body, err := s.renderTemplate(kind, token)
	if err != nil {
		return err
	}
	return s.Enqueue(ctx, tx, to, subject, body)
}

func (s *Service) renderTemplate(kind, token string) (string, string, error) {
	path := ""
	switch kind {
	case Invitation:
		path = "/accept-invitation"
	case PasswordReset:
		path = "/reset-password"
	default:
		return "", "", errTemplates
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != token {
		return "", "", errors.New("invalid system mail token")
	}
	u, err := url.Parse(s.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" {
		return "", "", errors.New("invalid system mail origin")
	}
	u.Path = path
	u.Fragment = "token=" + token
	templates := s.templates
	if templates == nil {
		templates = defaultTemplates()
	}
	t, ok := templates[kind]
	if !ok || !validTemplate(t) {
		return "", "", errTemplates
	}
	return t.Subject, strings.Replace(t.Body, actionPlaceholder, u.String(), 1), nil
}
