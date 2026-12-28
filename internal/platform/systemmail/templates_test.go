package systemmail

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemMailTemplates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "templates.json")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"invitation":{"subject":"Invitación","body":"Abrir: {{.ActionURL}}"}}`)
	templates, err := loadTemplates(path)
	if err != nil {
		t.Fatal(err)
	}
	s := Service{Origin: "https://mail.example.test:8443", templates: templates}
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	subject, body, err := s.renderTemplate(Invitation, token)
	if err != nil || subject != "Invitación" || body != "Abrir: https://mail.example.test:8443/accept-invitation#token="+token {
		t.Fatalf("unexpected invitation: %q %q %v", subject, body, err)
	}
	_, body, err = s.renderTemplate(PasswordReset, token)
	if err != nil || !strings.Contains(body, "/reset-password#token="+token) {
		t.Fatal("default reset missing", err)
	}
	for _, invalid := range []string{
		`{"other":{"subject":"a","body":"{{.ActionURL}}"}}`,
		`{"invitation":{"subject":"a\r\nBcc: x","body":"{{.ActionURL}}"}}`,
		`{"invitation":{"subject":"a","body":"{{.Other}}"}}`,
		`{"invitation":{"subject":"a","body":"{{.ActionURL}} {{.ActionURL}}"}}`,
		`{"invitation":{"subject":"a","body":"{{.ActionURL}}","url":"https://evil.test"}}`,
		`{} {}`,
	} {
		write(invalid)
		if _, err := loadTemplates(path); err == nil {
			t.Errorf("accepted invalid template %s", invalid)
		}
	}
	if _, _, err := s.renderTemplate("other", token); err == nil {
		t.Fatal("accepted unknown kind")
	}
	if _, _, err := s.renderTemplate(Invitation, "https://evil.test"); err == nil {
		t.Fatal("accepted invalid token")
	}
	s.Origin = "https://mail.example.test@evil.test/"
	if _, _, err := s.renderTemplate(Invitation, token); err == nil {
		t.Fatal("accepted userinfo")
	}
	s.Origin = "http://mail.example.test"
	if _, _, err := s.renderTemplate(Invitation, token); err == nil {
		t.Fatal("accepted insecure origin")
	}
}
