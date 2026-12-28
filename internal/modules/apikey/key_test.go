package apikey

import "testing"

func TestIssue(t *testing.T) {
	secret, hash, err := Issue()
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := Issue()
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(secret, hash) || Verify(other, hash) || Verify("", hash) {
		t.Fatal("invalid verification")
	}
}
