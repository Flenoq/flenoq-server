package messaging

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Flenoq/flenoq-server/internal/modules/templates"
)

func requireMJML(t *testing.T) {
	t.Helper()
	compiler := os.Getenv("FLENOQ_MJML_COMPILER")
	if compiler == "" {
		compiler = filepath.Join("..", "..", "..", "mjml-compiler", "compile.cjs")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(compiler), "node_modules", "mjml")); err != nil {
		t.Skip("run npm ci in mjml-compiler to test MJML")
	}
}

func TestCompileDraftTemplateAndBlock(t *testing.T) {
	requireMJML(t)
	ctx := context.Background()
	src := `<mjml><mj-body><mj-section><mj-column><mj-text>Hello {{.Name}}</mj-text></mj-column></mj-section></mj-body></mjml>`
	layout, err := CompileDraft(ctx, nil, DraftInput{Subject: "Hi {{.Name}}", MJML: src})
	if err != nil || !strings.Contains(layout.HTML, "Hello") || layout.Text == "" {
		t.Fatalf("layout preview: %+v %v", layout, err)
	}
	rendered, err := CompileDraft(ctx, nil, DraftInput{Subject: "Hi {{.Name}}", MJML: src, Variables: map[string]string{"Name": "Ada"}})
	if err != nil || rendered.Subject != "Hi Ada" || !strings.Contains(rendered.HTML, "Hello Ada") {
		t.Fatalf("rendered preview: %+v %v", rendered, err)
	}
	block, err := CompileDraft(ctx, nil, DraftInput{Kind: "block", MJML: `<mj-section><mj-column><mj-text>Header</mj-text></mj-column></mj-section>`})
	if err != nil || !strings.Contains(block.HTML, "Header") {
		t.Fatalf("block preview: %+v %v", block, err)
	}
}

func TestCompileDraftRejectsInvalidAndMissingVariables(t *testing.T) {
	requireMJML(t)
	ctx := context.Background()
	if _, err := CompileDraft(ctx, nil, DraftInput{MJML: `<mjml><mj-body><mj-unknown /></mj-body></mjml>`}); err == nil {
		t.Fatal("invalid mjml accepted")
	}
	src := `<mjml><mj-body><mj-section><mj-column><mj-text>Hello {{.Name}}</mj-text></mj-column></mj-section></mj-body></mjml>`
	if _, err := CompileDraft(ctx, nil, DraftInput{Subject: "Hi", MJML: src, Variables: map[string]string{}}); err != nil {
		t.Fatal("empty variables should compile the layout")
	}
	if _, err := CompileDraft(ctx, nil, DraftInput{Subject: "Hi {{.Name}}", MJML: src, Variables: map[string]string{"Other": "x"}}); err == nil {
		t.Fatal("missing variable accepted")
	}
	if _, err := CompileDraft(ctx, nil, DraftInput{Kind: "block", MJML: `<flenoq-block name="header" version="1" />`}); err == nil {
		t.Fatal("nested block accepted")
	}
}

func TestCompileMJMLReportsDiagnostics(t *testing.T) {
	requireMJML(t)
	_, err := templates.CompileMJML(context.Background(), `<mjml><mj-body><mj-unknown /></mj-body></mjml>`)
	var detail *templates.CompileError
	if err == nil || !errors.As(err, &detail) || len(detail.Errors) == 0 {
		t.Fatalf("expected compiler diagnostics, got %v", err)
	}
}
