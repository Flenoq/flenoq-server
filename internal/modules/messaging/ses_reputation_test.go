package messaging

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestSESReputationReadOnly(t *testing.T) {
	cfg := SMTPConfig{Type: "ses", Region: "eu-west-1", Username: "ACCESS", From: "mail@example.com", ConfigurationSet: "transactional"}
	client := &http.Client{Transport: nativeRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.String() != "https://email.eu-west-1.amazonaws.com/v2/email/configuration-sets/transactional" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
		}
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") || !strings.Contains(auth, "/eu-west-1/ses/aws4_request") || strings.Contains(auth, "secret-value") {
			t.Error("invalid signature header")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"Name":"transactional","DeliveryOptions":{"SendingPoolName":"transactional-pool"},"SendingOptions":{"SendingEnabled":true},"ReputationOptions":{"ReputationMetricsEnabled":true}}`))}, nil
	})}
	got, err := checkSESReputation(context.Background(), cfg, "secret-value", client)
	if err != nil || !got.SendingEnabled || !got.ReputationMetricsEnabled || got.SendingPoolName != "transactional-pool" {
		t.Fatalf("%+v %v", got, err)
	}
	cfg.ConfigurationSet = "../other"
	if _, err = checkSESReputation(context.Background(), cfg, "secret-value", client); !errors.Is(err, ErrProviderInvalid) {
		t.Fatal(err)
	}
	cfg.ConfigurationSet = "transactional"
	client.Transport = nativeRoundTripper(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"Name":"other","SendingOptions":{"SendingEnabled":true},"ReputationOptions":{"ReputationMetricsEnabled":true}}`))}, nil
	})
	if _, err = checkSESReputation(context.Background(), cfg, "secret-value", client); !errors.Is(err, ErrProviderConnection) {
		t.Fatal("mismatched set accepted")
	}
}
