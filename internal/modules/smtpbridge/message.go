package smtpbridge

import (
	"bytes"
	"encoding/base64"
	"errors"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"

	"github.com/Flenoq/flenoq-server/internal/modules/messaging"
)

var errMessage = errors.New("invalid MIME message")

type mimeParts struct {
	html, plain  string
	attachments  []messaging.Attachment
	count, total int
}

func (p *mimeParts) read(header map[string][]string, body io.Reader, depth int) error {
	if depth > 5 {
		return errMessage
	}
	p.count++
	if p.count > 30 {
		return errMessage
	}
	get := func(key string) string {
		v := header[textproto.CanonicalMIMEHeaderKey(key)]
		if len(v) > 0 {
			return v[0]
		}
		return ""
	}
	encoding := strings.ToLower(strings.TrimSpace(get("Content-Transfer-Encoding")))
	switch encoding {
	case "", "7bit", "8bit", "binary":
	case "base64":
		body = base64.NewDecoder(base64.StdEncoding, body)
	case "quoted-printable":
		body = quotedprintable.NewReader(body)
	default:
		return errMessage
	}
	ct := get("Content-Type")
	if ct == "" {
		ct = "text/plain"
	}
	typ, params, err := mime.ParseMediaType(ct)
	if err != nil {
		return errMessage
	}
	if strings.HasPrefix(typ, "multipart/") {
		if params["boundary"] == "" || (typ != "multipart/mixed" && typ != "multipart/alternative" && typ != "multipart/related") {
			return errMessage
		}
		reader := multipart.NewReader(body, params["boundary"])
		for {
			part, err := reader.NextRawPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				return errMessage
			}
			err = p.read(part.Header, part, depth+1)
			part.Close()
			if err != nil {
				return err
			}
		}
		return nil
	}
	disposition, dp := "", map[string]string{}
	if d := get("Content-Disposition"); d != "" {
		disposition, dp, err = mime.ParseMediaType(d)
		if err != nil {
			return errMessage
		}
	}
	filename := dp["filename"]
	if filename == "" {
		filename = params["name"]
	}
	cid := strings.Trim(strings.TrimSpace(get("Content-ID")), "<>")
	data, err := io.ReadAll(io.LimitReader(body, MaxMessageBytes+1))
	if err != nil || len(data) > MaxMessageBytes {
		return errMessage
	}
	if disposition == "attachment" || disposition == "inline" && cid != "" || filename != "" || cid != "" {
		if filename == "" {
			filename = cid
		}
		p.total += len(data)
		if p.total > 1<<20 || len(p.attachments) >= 10 {
			return errMessage
		}
		p.attachments = append(p.attachments, messaging.Attachment{Name: filename, ContentType: typ, Data: data, ContentID: cid})
		return nil
	}
	if cs := strings.ToLower(params["charset"]); cs != "" && cs != "utf-8" && cs != "us-ascii" {
		return errMessage
	}
	switch typ {
	case "text/html":
		if p.html != "" {
			return errMessage
		}
		p.html = string(data)
	case "text/plain":
		if p.plain != "" {
			return errMessage
		}
		p.plain = string(data)
	default:
		return errMessage
	}
	return nil
}

func parseMessage(raw []byte, recipients []string) (Message, error) {
	var out Message
	if len(raw) == 0 || len(raw) > MaxMessageBytes || len(recipients) == 0 || len(recipients) > 51 {
		return out, errMessage
	}
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return out, errMessage
	}
	subject, err := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if err != nil || subject == "" || strings.ContainsAny(subject, "\r\n") || len(subject) > 998 {
		return out, errMessage
	}
	var parts mimeParts
	if err = parts.read(m.Header, m.Body, 0); err != nil {
		return out, err
	}
	body := parts.html
	if body == "" && parts.plain != "" {
		body = "<p>" + strings.ReplaceAll(html.EscapeString(parts.plain), "\n", "<br>") + "</p>"
	}
	if body == "" {
		return out, errMessage
	}
	// Choose only an actual To address as primary; never promote a Bcc to To.
	to, err := m.Header.AddressList("To")
	if err != nil {
		return out, errMessage
	}
	actual := map[string]bool{}
	for _, r := range recipients {
		actual[strings.ToLower(r)] = true
	}
	for _, a := range to {
		candidate := strings.ToLower(a.Address)
		if actual[candidate] {
			out.To = candidate
			break
		}
	}
	if out.To == "" {
		return out, errMessage
	}
	cc := map[string]bool{}
	if m.Header.Get("Cc") != "" {
		list, err := m.Header.AddressList("Cc")
		if err != nil {
			return out, errMessage
		}
		for _, a := range list {
			cc[strings.ToLower(a.Address)] = true
		}
	}
	for _, r := range recipients {
		r = strings.ToLower(r)
		if r == out.To {
			continue
		}
		if cc[r] {
			out.Envelope.CC = append(out.Envelope.CC, r)
		} else {
			out.Envelope.BCC = append(out.Envelope.BCC, r)
		}
	}
	if m.Header.Get("Reply-To") != "" {
		a, err := mail.ParseAddress(m.Header.Get("Reply-To"))
		if err != nil {
			return out, errMessage
		}
		out.Envelope.ReplyTo = strings.ToLower(a.Address)
	}
	out.Subject = subject
	out.HTML = body
	out.Envelope.Attachments = parts.attachments
	return out, nil
}
