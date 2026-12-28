package messaging

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNativeWebhookVerification(t *testing.T) {
	now := time.Now()
	ts := fmt.Sprint(now.Unix())
	raw := []byte(`[{"event":"delivered"}]`)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.StdEncoding.EncodeToString(der)
	digest := sha256.Sum256(append([]byte(ts), raw...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("X-Twilio-Email-Event-Webhook-Timestamp", ts)
	r.Header.Set("X-Twilio-Email-Event-Webhook-Signature", base64.StdEncoding.EncodeToString(sig))
	if _, ok := verifyNative("sendgrid", pub, r, raw, now); !ok {
		t.Fatal("valid signature rejected")
	}
	if _, ok := verifyNative("sendgrid", pub, r, []byte("tampered"), now); ok {
		t.Fatal("tampered body accepted")
	}
	if _, ok := verifyNative("sendgrid", pub, r, raw, now.Add(25*time.Hour)); ok {
		t.Fatal("expired signature accepted")
	}
	mac := hmac.New(sha256.New, []byte("signing-key"))
	mac.Write([]byte(ts + "long-enough-random-token"))
	mg := []byte(fmt.Sprintf(`{"signature":{"timestamp":%q,"token":"long-enough-random-token","signature":%q},"event-data":{}}`, ts, hex.EncodeToString(mac.Sum(nil))))
	token, ok := verifyNative("mailgun", "signing-key", r, mg, now)
	if !ok || len(token) != 32 {
		t.Fatal("valid Mailgun signature rejected")
	}
	if _, ok = verifyNative("mailgun", "wrong", r, mg, now); ok {
		t.Fatal("forged Mailgun signature accepted")
	}
	r.SetBasicAuth("flenoq", "a-secret")
	if _, ok = verifyNative("postmark", "a-secret", r, nil, now); !ok {
		t.Fatal("valid basic rejected")
	}
	r.SetBasicAuth("flenoq", "bad")
	if _, ok = verifyNative("mailjet", "a-secret", r, nil, now); ok {
		t.Fatal("invalid basic accepted")
	}
}

func TestNativeWebhookPayloads(t *testing.T) {
	id := "00000000-0000-0000-0000-000000000001"
	cases := []struct{ kind, raw, want string }{
		{"sendgrid", fmt.Sprintf(`[{"event":"spamreport","email":"a@example.com","timestamp":1700000000,"sg_event_id":"x","flenoq_message_id":%q}]`, id), "complaint"},
		{"mailgun", fmt.Sprintf(`{"event-data":{"event":"failed","severity":"permanent","recipient":"a@example.com","timestamp":1700000000,"id":"x","user-variables":{"flenoq_message_id":%q}}}`, id), "hard_bounce"},
		{"postmark", fmt.Sprintf(`{"RecordType":"Bounce","Type":"HardBounce","Email":"a@example.com","BouncedAt":"2024-01-01T00:00:00Z","Metadata":{"flenoq_message_id":%q}}`, id), "hard_bounce"},
		{"mailjet", fmt.Sprintf(`{"event":"spam","email":"a@example.com","time":1700000000,"CustomID":%q}`, id), "complaint"},
		{"sparkpost", fmt.Sprintf(`[{"msys":{"message_event":{"type":"delivery","rcpt_to":"a@example.com","timestamp":1700000000,"event_id":"x","rcpt_meta":{"flenoq_message_id":%q}}}}]`, id), "delivered"},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			events, err := parseNativeEvents(tc.kind, []byte(tc.raw))
			if err != nil || len(events) != 1 || events[0].ID != id || events[0].Kind != tc.want {
				t.Fatalf("%+v %v", events, err)
			}
		})
	}
	_ = context.Background()
}
