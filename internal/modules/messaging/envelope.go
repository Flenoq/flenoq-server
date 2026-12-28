package messaging

import (
	"bytes"
	"encoding/base64"
	"errors"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"regexp"
	"strings"
)

type Attachment struct {
	Name        string `json:"name"`
	ContentType string `json:"content_type"`
	Data        []byte `json:"data"`
	ContentID   string `json:"content_id,omitempty"`
}
type Envelope struct {
	CC          []string     `json:"cc,omitempty"`
	BCC         []string     `json:"bcc,omitempty"`
	ReplyTo     string       `json:"reply_to,omitempty"`
	Attachments []Attachment `json:"attachments,omitempty"`
}

var contentIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$`)

func normalizeEnvelope(primary string, e *Envelope) error {
	seen := map[string]bool{primary: true}
	if len(e.CC)+len(e.BCC) > 50 || len(e.Attachments) > 10 {
		return errors.New("envelope limit exceeded")
	}
	for _, group := range [][]string{e.CC, e.BCC} {
		for i, s := range group {
			a, err := mail.ParseAddress(s)
			if err != nil || strings.ContainsAny(s, "\r\n") || a.Address != s || len(a.Address) > 254 {
				return errors.New("invalid recipient")
			}
			addr := strings.ToLower(a.Address)
			if seen[addr] {
				return errors.New("duplicate recipient")
			}
			seen[addr] = true
			group[i] = addr
		}
	}
	if e.ReplyTo != "" {
		a, err := mail.ParseAddress(e.ReplyTo)
		if err != nil || a.Address != e.ReplyTo || strings.ContainsAny(e.ReplyTo, "\r\n") {
			return errors.New("invalid reply-to")
		}
		e.ReplyTo = strings.ToLower(a.Address)
	}
	total := 0
	ids := map[string]bool{}
	for i, a := range e.Attachments {
		if a.Name == "" || len(a.Name) > 200 || strings.ContainsAny(a.Name, "/\\\r\n\x00") || len(a.Data) == 0 {
			return errors.New("invalid attachment")
		}
		mt, params, err := mime.ParseMediaType(a.ContentType)
		if err != nil || len(params) != 0 || strings.ContainsAny(a.ContentType, "\r\n") {
			return errors.New("invalid attachment type")
		}
		switch mt {
		case "application/pdf", "application/octet-stream", "text/plain", "text/csv", "image/png", "image/jpeg":
		default:
			return errors.New("unsupported attachment type")
		}
		e.Attachments[i].ContentType = mt
		if a.ContentID != "" {
			if !contentIDPattern.MatchString(a.ContentID) || ids[a.ContentID] || (mt != "image/png" && mt != "image/jpeg") {
				return errors.New("invalid inline attachment")
			}
			ids[a.ContentID] = true
		}
		total += len(a.Data)
		if total > 1<<20 {
			return errors.New("attachments too large")
		}
	}
	return nil
}

// buildEnvelopeMessage constructs MIME before opening SMTP DATA. BCC is envelope-only.
func buildEnvelopeMessage(from, to, subject, body, text, id string, e Envelope) ([]byte, error) {
	f, err := mail.ParseAddress(from)
	if err != nil {
		return nil, err
	}
	dest, err := mail.ParseAddress(to)
	if err != nil {
		return nil, err
	}
	if strings.ContainsAny(subject+from+to, "\r\n") || (id != "" && !validProviderID(id)) {
		return nil, errors.New("invalid headers")
	}
	if err = normalizeEnvelope(strings.ToLower(dest.Address), &e); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.WriteString("From: " + f.String() + "\r\nTo: " + dest.String() + "\r\nSubject: " + mime.QEncoding.Encode("UTF-8", subject) + "\r\nMIME-Version: 1.0\r\n")
	if len(e.CC) > 0 {
		out.WriteString("Cc: " + strings.Join(e.CC, ",\r\n ") + "\r\n")
	}
	if e.ReplyTo != "" {
		out.WriteString("Reply-To: " + e.ReplyTo + "\r\n")
	}
	if id != "" {
		out.WriteString("X-Flenoq-Message-ID: " + id + "\r\n")
	}
	var inline, files []Attachment
	for _, a := range e.Attachments {
		if a.ContentID != "" {
			inline = append(inline, a)
		} else {
			files = append(files, a)
		}
	}
	// Construct nested alternative/related/mixed entities with independent boundaries.
	type entity struct {
		header textproto.MIMEHeader
		data   []byte
	}
	multipartEntity := func(kind string, children []entity) (entity, error) {
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		for _, c := range children {
			p, err := w.CreatePart(c.header)
			if err != nil {
				return entity{}, err
			}
			if _, err = p.Write(c.data); err != nil {
				return entity{}, err
			}
		}
		if err := w.Close(); err != nil {
			return entity{}, err
		}
		return entity{textproto.MIMEHeader{"Content-Type": {mime.FormatMediaType("multipart/"+kind, map[string]string{"boundary": w.Boundary()})}}, buf.Bytes()}, nil
	}
	textEntity := func(kind, content string) (entity, error) {
		var buf bytes.Buffer
		w := quotedprintable.NewWriter(&buf)
		if _, err := w.Write([]byte(content)); err != nil {
			return entity{}, err
		}
		if err := w.Close(); err != nil {
			return entity{}, err
		}
		return entity{textproto.MIMEHeader{"Content-Type": {kind + "; charset=UTF-8"}, "Content-Transfer-Encoding": {"quoted-printable"}}, buf.Bytes()}, nil
	}
	attachmentEntity := func(a Attachment) entity {
		encoded := base64.StdEncoding.EncodeToString(a.Data)
		var buf bytes.Buffer
		for len(encoded) > 76 {
			buf.WriteString(encoded[:76] + "\r\n")
			encoded = encoded[76:]
		}
		buf.WriteString(encoded + "\r\n")
		disposition := "attachment"
		if a.ContentID != "" {
			disposition = "inline"
		}
		h := textproto.MIMEHeader{"Content-Type": {a.ContentType}, "Content-Transfer-Encoding": {"base64"}, "Content-Disposition": {mime.FormatMediaType(disposition, map[string]string{"filename": a.Name})}}
		if a.ContentID != "" {
			h.Set("Content-ID", "<"+a.ContentID+">")
		}
		return entity{h, buf.Bytes()}
	}
	plain, err := textEntity("text/plain", text)
	if err != nil {
		return nil, err
	}
	html, err := textEntity("text/html", body)
	if err != nil {
		return nil, err
	}
	if len(inline) > 0 {
		children := []entity{html}
		for _, a := range inline {
			children = append(children, attachmentEntity(a))
		}
		html, err = multipartEntity("related", children)
		if err != nil {
			return nil, err
		}
	}
	root, err := multipartEntity("alternative", []entity{plain, html})
	if err != nil {
		return nil, err
	}
	if len(files) > 0 {
		children := []entity{root}
		for _, a := range files {
			children = append(children, attachmentEntity(a))
		}
		root, err = multipartEntity("mixed", children)
		if err != nil {
			return nil, err
		}
	}
	for k, values := range root.header {
		for _, v := range values {
			out.WriteString(k + ": " + v + "\r\n")
		}
	}
	out.WriteString("\r\n")
	out.Write(root.data)
	return out.Bytes(), nil
}
