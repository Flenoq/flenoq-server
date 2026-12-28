package secrets

import (
	"bytes"
	"testing"
)

func TestRotationAndScope(t *testing.T) {
	keys := map[string][]byte{"old": bytes.Repeat([]byte{1}, 32), "new": bytes.Repeat([]byte{2}, 32)}
	old, _ := New("old", keys)
	blob, err := old.Seal([]byte("value"), "workspace:a")
	if err != nil {
		t.Fatal(err)
	}
	current, _ := New("new", keys)
	plain, err := current.Open(blob, "workspace:a")
	if err != nil || string(plain) != "value" {
		t.Fatal("rotation failed")
	}
	if _, err := current.Open(blob, "workspace:b"); err == nil {
		t.Fatal("scope not enforced")
	}
}
