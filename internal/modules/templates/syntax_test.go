package templates

import (
	"strings"
	"testing"
)

func TestAdvancedSyntax(t *testing.T) {
	good := `{{if .Name}}Hello {{upper .Name}}{{else}}Guest{{end}} {{range split .Items ","}}[{{trim .}}]{{end}}`
	if !ValidMJMLTemplate(good) {
		t.Fatal("valid syntax rejected")
	}
	out, e := Render(Source{Subject: `{{lower .Name}}`, HTML: good}, map[string]string{"Name": "<Ana>", "Items": "a, b"})
	if e != nil || !strings.Contains(out.HTML, "&lt;ANA&gt;") || !strings.Contains(out.HTML, "[a][b]") {
		t.Fatal(out, e)
	}
	out, e = Render(Source{Subject: "Hello", HTML: good}, map[string]string{"Name": "", "Items": ""})
	if e != nil || !strings.Contains(out.HTML, "Guest") {
		t.Fatal(out, e)
	}
	for _, bad := range []string{
		`{{template "x" .}}`, `{{define "x"}}a{{end}}`, `{{printf "%s" .Name}}`, `{{.Name.Secret}}`,
		`{{range .Items}}{{.}}{{end}}`, `{{range split .Items ","}}{{range split .Items ","}}{{.}}{{end}}{{end}}`,
		`{{.Name | upper}}`, `{{$x := .Name}}{{$x}}`, `{{call .Name}}`, `{{if .Name}}`,
	} {
		if ValidMJMLTemplate(bad) {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, e = Render(Source{Subject: "Hi", HTML: `{{range split .Items ","}}{{.}}{{end}}`}, map[string]string{"Items": strings.Repeat("x,", 51)}); e == nil {
		t.Fatal("split limit not enforced")
	}
	static := ValidationSource(`<mj-text>{{if .Name}}Hi {{.Name}}{{else}}Guest{{end}}</mj-text>`)
	if static != `<mj-text>Hi {{.Name}}Guest</mj-text>` {
		t.Fatal(static)
	}
}
