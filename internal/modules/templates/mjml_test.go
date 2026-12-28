package templates

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func requireCompiler(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(filepath.Dir(compilerPath()), "node_modules", "mjml")); err != nil {
		t.Skip("run npm ci in mjml-compiler to test MJML")
	}
}
func TestMJMLCompiler(t *testing.T) {
	requireCompiler(t)
	src := `<mjml><mj-body><mj-section><mj-column><mj-text>Hello {{.Name}}</mj-text></mj-column></mj-section></mj-body></mjml>`
	rendered, err := Render(Source{Subject: "Hello {{.Name}}", HTML: src}, map[string]string{"Name": "<script>alert(1)</script>"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := CompileMJML(context.Background(), rendered.HTML)
	if err != nil || !strings.Contains(out.HTML, "&lt;script&gt;") || !strings.Contains(out.Text, "Hello") || strings.Contains(out.HTML, "<script>alert") {
		t.Fatalf("compilation failed: %v", err)
	}
	for _, bad := range []string{"<mjml><mj-body><mj-unknown /></mj-body></mjml>", "<mjml><mj-body><mj-include path=\"/etc/passwd\" /></mj-body></mjml>", "<!DOCTYPE mjml><mjml></mjml>", strings.Repeat("x", MaxMJMLSize+1)} {
		if _, err = CompileMJML(context.Background(), bad); err == nil {
			t.Fatal("invalid source accepted")
		}
	}
}

func TestMJMLActionsAndLimits(t *testing.T) {
	for _, src := range []string{"{{.Name}}", "{{ .User_1 }}", "plain"} {
		if !ValidMJMLTemplate(src) {
			t.Fatalf("valid action rejected: %s", src)
		}
	}
	for _, src := range []string{"{{range .Items}}", "{{printf \"x\"}}", "{{.Name"} {
		if ValidMJMLTemplate(src) {
			t.Fatalf("unsafe action accepted: %s", src)
		}
	}
	if _, err := Render(Source{Subject: "Hello", HTML: "{{.Name}}"}, map[string]string{"Name": strings.Repeat("x", 3<<20)}); err == nil {
		t.Fatal("output limit not enforced")
	}
}

func TestMJMLResponsiveLayout(t *testing.T) {
	requireCompiler(t)
	src := `<mjml><mj-head><mj-attributes><mj-all font-family="Arial" /></mj-attributes>
 <mj-style inline="inline">.cta { color: #ffffff !important; }</mj-style></mj-head>
 <mj-body><mj-section><mj-column width="50%"><mj-text>Welcome</mj-text>
 <mj-button css-class="cta" href="https://example.test/account">Continue</mj-button>
 </mj-column><mj-column width="50%"><mj-image src="https://example.test/logo.png" /></mj-column>
 </mj-section></mj-body></mjml>`
	out, err := CompileMJML(context.Background(), src)
	if err != nil || !strings.Contains(out.HTML, "https://example.test/account") || !strings.Contains(out.Text, "Continue") || !strings.Contains(out.HTML, "@media") {
		t.Fatalf("layout compilation failed: %v", err)
	}
}
