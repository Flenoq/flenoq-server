package messaging

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
)

func TestEnvelopeValidation(t *testing.T) {
	for _, e := range []Envelope{
		{CC: []string{"to@example.test"}},
		{CC: []string{"a@example.test"}, BCC: []string{"A@example.test"}},
		{ReplyTo: "a@example.test\r\nBcc: bad@example.test"},
		{Attachments: []Attachment{{Name: "../file", ContentType: "text/plain", Data: []byte("x")}}},
		{Attachments: []Attachment{{Name: "file", ContentType: "text/html", Data: []byte("x")}}},
		{Attachments: []Attachment{{Name: "x", ContentType: "image/png", ContentID: "bad\r\n", Data: []byte("x")}}},
		{Attachments: []Attachment{{Name: "x", ContentType: "text/plain", Data: make([]byte, (1<<20)+1)}}},
	} {
		if normalizeEnvelope("to@example.test", &e) == nil {
			t.Errorf("accepted invalid envelope: %+v", e.CC)
		}
	}
}
func TestEnvelopeMIME(t *testing.T) {
	e := Envelope{CC: []string{"cc@example.test"}, BCC: []string{"secret@example.test"}, ReplyTo: "reply@example.test",
		Attachments: []Attachment{{Name: "logo.png", ContentType: "image/png", Data: []byte("image"), ContentID: "logo"}, {Name: "file.pdf", ContentType: "application/pdf", Data: []byte("pdf")}}}
	raw, err := buildEnvelopeMessage("from@example.test", "to@example.test", "Hello", "<img src=\"cid:logo\">", "Hello", "", e)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("secret@example.test")) {
		t.Fatal("bcc leaked")
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if msg.Header.Get("Cc") != "cc@example.test" || msg.Header.Get("Reply-To") != "reply@example.test" || msg.Header.Get("Bcc") != "" {
		t.Fatal("incorrect headers")
	}
	var visit func(string, io.Reader)
	seen := map[string]int{}
	visit = func(ct string, r io.Reader) {
		kind, params, e := mime.ParseMediaType(ct)
		if e != nil {
			t.Fatal(e)
		}
		seen[kind]++
		if strings.HasPrefix(kind, "multipart/") {
			m := multipart.NewReader(r, params["boundary"])
			for {
				p, e := m.NextPart()
				if e == io.EOF {
					break
				}
				if e != nil {
					t.Fatal(e)
				}
				if p.Header.Get("Content-Transfer-Encoding") == "base64" {
					data, e := io.ReadAll(base64.NewDecoder(base64.StdEncoding, p))
					if e != nil {
						t.Fatal(e)
					}
					if p.Header.Get("Content-ID") == "<logo>" && string(data) != "image" {
						t.Fatal("invalid inline data")
					}
				} else {
					visit(p.Header.Get("Content-Type"), p)
				}
			}
		}
	}
	visit(msg.Header.Get("Content-Type"), msg.Body)
	for _, kind := range []string{"multipart/mixed", "multipart/alternative", "multipart/related", "text/plain", "text/html"} {
		if seen[kind] != 1 {
			t.Errorf("missing %s: %v", kind, seen)
		}
	}
}
