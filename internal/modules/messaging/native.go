package messaging

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/mail"
	"net/textproto"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

var nativeDomain = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?\.[a-zA-Z]{2,63}$`)
var nativeConfigurationSet = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
var nativeRegion = regexp.MustCompile(`^(us|eu|ap|sa|ca|me|af|il|mx)-(?:[a-z]+-){1,2}[0-9]+$`)

func (c SMTPConfig) providerType() string {
	if c.Type == "" {
		return "smtp"
	}
	return c.Type
}
func (c SMTPConfig) needsSecret() bool {
	t := c.providerType()
	return t != "smtp" && t != "test"
}
func (c SMTPConfig) validProvider() bool {
	if c.providerType() == "smtp" {
		return c.Valid() && c.Region == "" && c.Domain == "" && c.ConfigurationSet == ""
	}
	if c.RatePerSecond < 0 || c.RatePerSecond > 10000 || strings.ContainsAny(c.From+c.Username, "\r\n") || c.Host != "" || c.Port != 0 || c.TLS != "" {
		return false
	}
	if _, err := mail.ParseAddress(c.From); err != nil {
		return false
	}
	if c.ConfigurationSet != "" && (c.providerType() != "ses" || !nativeConfigurationSet.MatchString(c.ConfigurationSet)) {
		return false
	}
	switch c.providerType() {
	case "test":
		return c.Username == "" && c.Region == "" && c.Domain == "" && c.ConfigurationSet == ""
	case "ses":
		return c.Username != "" && nativeRegion.MatchString(c.Region) && c.Domain == ""
	case "mailgun":
		return nativeDomain.MatchString(c.Domain) && c.Region == "" && c.Username == ""
	case "postmark", "sendgrid", "sparkpost":
		return c.Region == "" && c.Domain == "" && c.Username == ""
	case "mailjet":
		return c.Username != "" && c.Region == "" && c.Domain == ""
	}
	return false
}

var nativeHTTP = &http.Client{Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func nativeEndpoint(c SMTPConfig, test bool) (method, endpoint string) {
	switch c.providerType() {
	case "ses":
		if test {
			return "GET", "https://email." + c.Region + ".amazonaws.com/v2/email/account"
		}
		return "POST", "https://email." + c.Region + ".amazonaws.com/v2/email/outbound-emails"
	case "mailgun":
		if test {
			return "GET", "https://api.mailgun.net/v4/domains/" + c.Domain
		}
		return "POST", "https://api.mailgun.net/v3/" + c.Domain + "/messages"
	case "postmark":
		if test {
			return "GET", "https://api.postmarkapp.com/server"
		}
		return "POST", "https://api.postmarkapp.com/email"
	case "sendgrid":
		if test {
			return "GET", "https://api.sendgrid.com/v3/scopes"
		}
		return "POST", "https://api.sendgrid.com/v3/mail/send"
	case "sparkpost":
		if test {
			return "GET", "https://api.sparkpost.com/api/v1/account"
		}
		return "POST", "https://api.sparkpost.com/api/v1/transmissions"
	case "mailjet":
		if test {
			return "GET", "https://api.mailjet.com/v3/REST/myprofile"
		}
		return "POST", "https://api.mailjet.com/v3.1/send"
	}
	return "", ""
}
func nativeAddress(s string) map[string]string {
	a, _ := mail.ParseAddress(s)
	if a == nil {
		return nil
	}
	v := map[string]string{"email": a.Address}
	if a.Name != "" {
		v["name"] = a.Name
	}
	return v
}
func nativeAddresses(ss []string) []map[string]string {
	out := make([]map[string]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, nativeAddress(s))
	}
	return out
}
func jetAddress(s string) map[string]string {
	a := nativeAddress(s)
	if a == nil {
		return nil
	}
	b := map[string]string{"Email": a["email"]}
	if a["name"] != "" {
		b["Name"] = a["name"]
	}
	return b
}
func jetAddresses(ss []string) []map[string]string {
	out := make([]map[string]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, jetAddress(s))
	}
	return out
}

// nativeRequest builds requests exclusively for fixed provider hosts. Credentials
// never appear in URLs, logs or returned errors. Test requests are read-only.
func nativeRequest(ctx context.Context, c SMTPConfig, secret, to, subject, body, plain, id string, e Envelope, test bool) (*http.Request, error) {
	if !c.validProvider() || c.providerType() == "smtp" || secret == "" {
		return nil, fmt.Errorf("invalid provider")
	}
	method, endpoint := nativeEndpoint(c, test)
	if endpoint == "" {
		return nil, fmt.Errorf("invalid provider")
	}
	var buf bytes.Buffer
	contentType := "application/json"
	if !test {
		dest, err := mail.ParseAddress(to)
		if err != nil || strings.ContainsAny(subject+to, "\r\n") || (id != "" && !validProviderID(id)) || normalizeEnvelope(strings.ToLower(dest.Address), &e) != nil {
			return nil, fmt.Errorf("invalid message")
		}
		var payload any
		switch c.providerType() {
		case "ses", "sparkpost":
			raw, err := buildEnvelopeMessage(c.From, to, subject, body, plain, id, e)
			if err != nil {
				return nil, err
			}
			if c.providerType() == "ses" {
				addresses := append([]string{dest.Address}, e.CC...)
				addresses = append(addresses, e.BCC...)
				payload = map[string]any{"FromEmailAddress": c.From, "Destination": map[string]any{"ToAddresses": addresses}, "Content": map[string]any{"Raw": map[string]string{"Data": base64.StdEncoding.EncodeToString(raw)}}}
				if c.ConfigurationSet != "" {
					payload.(map[string]any)["ConfigurationSetName"] = c.ConfigurationSet
				}
			} else {
				primary := map[string]any{"address": dest.Address}
				if id != "" {
					primary["metadata"] = map[string]string{"flenoq_message_id": id}
				}
				recipients := []any{primary}
				for _, a := range e.CC {
					recipients = append(recipients, map[string]any{"address": map[string]string{"email": a, "header_to": dest.Address}})
				}
				for _, a := range e.BCC {
					recipients = append(recipients, map[string]any{"address": map[string]string{"email": a, "header_to": dest.Address}})
				}
				payload = map[string]any{"content": map[string]string{"email_rfc822": string(raw)}, "recipients": recipients, "options": map[string]bool{"open_tracking": false, "click_tracking": false}}
				if id != "" {
					payload.(map[string]any)["metadata"] = map[string]string{"flenoq_message_id": id}
				}
			}
		case "sendgrid":
			personalization := map[string]any{"to": []any{nativeAddress(to)}}
			if len(e.CC) > 0 {
				personalization["cc"] = nativeAddresses(e.CC)
			}
			if len(e.BCC) > 0 {
				personalization["bcc"] = nativeAddresses(e.BCC)
			}
			content := []any{map[string]string{"type": "text/plain", "value": plain}, map[string]string{"type": "text/html", "value": body}}
			p := map[string]any{"personalizations": []any{personalization}, "from": nativeAddress(c.From), "subject": subject, "content": content, "tracking_settings": map[string]any{"open_tracking": map[string]bool{"enable": false}, "click_tracking": map[string]bool{"enable": false}}}
			if id != "" {
				p["custom_args"] = map[string]string{"flenoq_message_id": id}
			}
			if e.ReplyTo != "" {
				p["reply_to"] = nativeAddress(e.ReplyTo)
			}
			var files []any
			for _, a := range e.Attachments {
				v := map[string]string{"content": base64.StdEncoding.EncodeToString(a.Data), "type": a.ContentType, "filename": a.Name, "disposition": "attachment"}
				if a.ContentID != "" {
					v["disposition"] = "inline"
					v["content_id"] = a.ContentID
				}
				files = append(files, v)
			}
			if len(files) > 0 {
				p["attachments"] = files
			}
			payload = p
		case "postmark":
			p := map[string]any{"From": c.From, "To": to, "Subject": subject, "HtmlBody": body, "TextBody": plain, "TrackOpens": false, "TrackLinks": "None"}
			if len(e.CC) > 0 {
				p["Cc"] = strings.Join(e.CC, ",")
			}
			if len(e.BCC) > 0 {
				p["Bcc"] = strings.Join(e.BCC, ",")
			}
			if e.ReplyTo != "" {
				p["ReplyTo"] = e.ReplyTo
			}
			if id != "" {
				p["Metadata"] = map[string]string{"flenoq_message_id": id}
			}
			var files []any
			for _, a := range e.Attachments {
				v := map[string]string{"Name": a.Name, "Content": base64.StdEncoding.EncodeToString(a.Data), "ContentType": a.ContentType}
				if a.ContentID != "" {
					v["ContentID"] = "cid:" + a.ContentID
				}
				files = append(files, v)
			}
			if len(files) > 0 {
				p["Attachments"] = files
			}
			payload = p
		case "mailjet":
			p := map[string]any{"From": jetAddress(c.From), "To": []any{jetAddress(to)}, "Subject": subject, "HTMLPart": body, "TextPart": plain, "TrackOpens": "disabled", "TrackClicks": "disabled"}
			if len(e.CC) > 0 {
				p["Cc"] = jetAddresses(e.CC)
			}
			if len(e.BCC) > 0 {
				p["Bcc"] = jetAddresses(e.BCC)
			}
			if e.ReplyTo != "" {
				p["ReplyTo"] = jetAddress(e.ReplyTo)
			}
			if id != "" {
				p["CustomID"] = id
			}
			var files, inline []any
			for _, a := range e.Attachments {
				v := map[string]string{"ContentType": a.ContentType, "Filename": a.Name, "Base64Content": base64.StdEncoding.EncodeToString(a.Data)}
				if a.ContentID != "" {
					v["ContentID"] = a.ContentID
					inline = append(inline, v)
				} else {
					files = append(files, v)
				}
			}
			if len(files) > 0 {
				p["Attachments"] = files
			}
			if len(inline) > 0 {
				p["InlinedAttachments"] = inline
			}
			payload = map[string]any{"Messages": []any{p}}
		case "mailgun":
			w := multipart.NewWriter(&buf)
			contentType = w.FormDataContentType()
			fields := map[string]string{"from": c.From, "to": to, "subject": subject, "html": body, "text": plain, "o:tracking": "no"}
			if len(e.CC) > 0 {
				fields["cc"] = strings.Join(e.CC, ",")
			}
			if len(e.BCC) > 0 {
				fields["bcc"] = strings.Join(e.BCC, ",")
			}
			if e.ReplyTo != "" {
				fields["h:Reply-To"] = e.ReplyTo
			}
			if id != "" {
				fields["v:flenoq_message_id"] = id
			}
			for k, v := range fields {
				if err = w.WriteField(k, v); err != nil {
					return nil, err
				}
			}
			for _, a := range e.Attachments {
				kind := "attachment"
				if a.ContentID != "" {
					kind = "inline"
				}
				h := textproto.MIMEHeader{}
				filename := a.Name
				if a.ContentID != "" {
					filename = a.ContentID
				}
				h.Set("Content-Disposition", mime.FormatMediaType("form-data", map[string]string{"name": kind, "filename": filename}))
				h.Set("Content-Type", a.ContentType)
				part, err := w.CreatePart(h)
				if err != nil {
					return nil, err
				}
				if _, err = part.Write(a.Data); err != nil {
					return nil, err
				}
			}
			if err = w.Close(); err != nil {
				return nil, err
			}
		}
		if payload != nil {
			if err := json.NewEncoder(&buf).Encode(payload); err != nil {
				return nil, err
			}
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(buf.Bytes()))
	if err != nil {
		return nil, err
	}
	if !test {
		req.Header.Set("Content-Type", contentType)
	}
	switch c.providerType() {
	case "ses":
		hash := sha256.Sum256(buf.Bytes())
		err = v4.NewSigner().SignHTTP(ctx, aws.Credentials{AccessKeyID: c.Username, SecretAccessKey: secret}, req, hex.EncodeToString(hash[:]), "ses", c.Region, time.Now().UTC())
	case "mailgun":
		req.SetBasicAuth("api", secret)
	case "postmark":
		req.Header.Set("X-Postmark-Server-Token", secret)
	case "sendgrid":
		req.Header.Set("Authorization", "Bearer "+secret)
	case "sparkpost":
		req.Header.Set("Authorization", secret)
	case "mailjet":
		req.SetBasicAuth(c.Username, secret)
	}
	return req, err
}

func deliverNative(ctx context.Context, c SMTPConfig, secret, to, subject, body, plain, id string, e Envelope, test bool, client *http.Client) outcome {
	return attemptNative(ctx, c, secret, to, subject, body, plain, id, e, test, client).result
}
func attemptNative(ctx context.Context, c SMTPConfig, secret, to, subject, body, plain, id string, e Envelope, test bool, client *http.Client) deliveryAttempt {
	req, err := nativeRequest(ctx, c, secret, to, subject, body, plain, id, e, test)
	if err != nil {
		return deliveryAttempt{result: permanent, code: "provider_rejected"}
	}
	resp, err := client.Do(req)
	if err != nil {
		return deliveryAttempt{result: unknown, code: "provider_unreachable"}
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if resp.StatusCode == 429 || resp.StatusCode == 420 {
		return deliveryAttempt{result: transient, code: "provider_rate_limited"}
	}
	if resp.StatusCode >= 500 {
		return deliveryAttempt{result: unknown, code: "provider_unavailable"}
	}
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return deliveryAttempt{result: permanent, code: "provider_auth_failed"}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return deliveryAttempt{result: permanent, code: "provider_rejected"}
	}
	if test {
		return deliveryAttempt{result: accepted}
	}
	switch c.providerType() {
	case "postmark":
		var r struct{ ErrorCode *int }
		if json.Unmarshal(data, &r) != nil || r.ErrorCode == nil {
			return deliveryAttempt{result: unknown, code: "smtp_outcome_unknown"}
		}
		if *r.ErrorCode != 0 {
			return deliveryAttempt{result: permanent, code: "provider_rejected"}
		}
	case "mailjet":
		var r struct{ Messages []struct{ Status string } }
		if json.Unmarshal(data, &r) != nil || len(r.Messages) != 1 {
			return deliveryAttempt{result: unknown, code: "smtp_outcome_unknown"}
		}
		if r.Messages[0].Status != "success" {
			return deliveryAttempt{result: permanent, code: "provider_rejected"}
		}
	case "sparkpost":
		var r struct {
			Results struct {
				Accepted int `json:"total_accepted_recipients"`
				Rejected int `json:"total_rejected_recipients"`
			}
		}
		if json.Unmarshal(data, &r) != nil || r.Results.Accepted == 0 {
			return deliveryAttempt{result: unknown, code: "smtp_outcome_unknown"}
		}
		if r.Results.Rejected > 0 {
			return deliveryAttempt{result: unknown, code: "smtp_outcome_unknown"}
		}
	}
	return deliveryAttempt{result: accepted}
}

func probeNative(ctx context.Context, c SMTPConfig, secret string, client *http.Client) error {
	req, err := nativeRequest(ctx, c, secret, "", "", "", "", "", Envelope{}, true)
	if err != nil {
		return probeError("provider_connection_failed")
	}
	resp, err := client.Do(req)
	if err != nil {
		return probeError("provider_unreachable")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 65537))
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return probeError("provider_auth_failed")
	case resp.StatusCode == 429 || resp.StatusCode == 420:
		return probeError("provider_rate_limited")
	case resp.StatusCode >= 500:
		return probeError("provider_unavailable")
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return probeError("provider_rejected")
	}
	return nil
}
