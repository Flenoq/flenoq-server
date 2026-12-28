package templates

import (
	"errors"
	"fmt"
	"html/template"
	"strings"
	texttemplate "text/template"
)

type Source struct{ Subject, HTML string }
type Rendered struct {
	Subject string `json:"subject"`
	HTML    string `json:"html"`
	Text    string `json:"text"`
}

// Only these pure, bounded functions are available to templates.
func templateFunctions() map[string]any {
	return map[string]any{
		"upper": strings.ToUpper, "lower": strings.ToLower, "trim": strings.TrimSpace,
		"split": func(value, sep string) ([]string, error) {
			if sep == "" || len(sep) > 8 || len(value) > 64<<10 {
				return nil, fmt.Errorf("invalid split")
			}
			parts := strings.SplitN(value, sep, 51)
			if len(parts) > 50 {
				return nil, fmt.Errorf("too many items")
			}
			return parts, nil
		},
	}
}

// Render treats HTML source as trusted template syntax and escapes variable values.
func Render(src Source, values map[string]string) (Rendered, error) {
	if len(values) > 100 {
		return Rendered{}, errors.New("too many variables")
	}
	total := 0
	for k, v := range values {
		total += len(k) + len(v)
	}
	if total > 64<<10 {
		return Rendered{}, errors.New("variables too large")
	}
	subject, err := texttemplate.New("subject").Funcs(templateFunctions()).Option("missingkey=error").Parse(src.Subject)
	if err != nil {
		return Rendered{}, errors.New("invalid subject template")
	}
	body, err := template.New("body").Funcs(templateFunctions()).Option("missingkey=error").Parse(src.HTML)
	if err != nil {
		return Rendered{}, errors.New("invalid HTML template")
	}
	s, b := limitedBuffer{remaining: 64 << 10}, limitedBuffer{remaining: 2 << 20}
	if err := subject.Execute(&s, values); err != nil {
		return Rendered{}, errors.New("cannot render subject")
	}
	if strings.ContainsAny(s.String(), "\r\n") {
		return Rendered{}, errors.New("invalid subject")
	}
	if err := body.Execute(&b, values); err != nil {
		return Rendered{}, errors.New("cannot render HTML")
	}
	return Rendered{Subject: s.String(), HTML: b.String()}, nil
}
