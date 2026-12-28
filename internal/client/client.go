package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

var uuid = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type Config struct{ URL, Tenant, Workspace, Token, CAFile string }
type Client struct {
	base                     string
	tenant, workspace, token string
	http                     *http.Client
}

func New(c Config) (*Client, error) {
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("invalid API URL")
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if u.Scheme != "https" && !(u.Scheme == "http" && (host == "localhost" || (ip != nil && ip.IsLoopback()))) {
		return nil, errors.New("HTTPS required except on loopback")
	}
	if c.Tenant != "" && !uuid.MatchString(c.Tenant) || c.Workspace != "" && !uuid.MatchString(c.Workspace) {
		return nil, errors.New("invalid tenant or workspace UUID")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, errors.New("cannot read CA")
		}
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("invalid CA")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	h := &http.Client{Transport: transport, Timeout: 35 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Client{strings.TrimRight(c.URL, "/"), c.Tenant, c.Workspace, c.Token, h}, nil
}

func (c *Client) path() (string, error) {
	if !uuid.MatchString(c.Tenant()) || !uuid.MatchString(c.Workspace()) || c.token == "" {
		return "", errors.New("tenant, workspace and API key required")
	}
	return "/v1/tenants/" + c.tenant + "/workspaces/" + c.workspace, nil
}
func (c *Client) Tenant() string    { return c.tenant }
func (c *Client) Workspace() string { return c.workspace }

func (c *Client) request(ctx context.Context, method, path, key string, body any, auth bool) (json.RawMessage, error) {
	return c.requestHeaders(ctx, method, path, key, body, auth, nil)
}

func (c *Client) requestHeaders(ctx context.Context, method, path, key string, body any, auth bool, headers *http.Header) (json.RawMessage, error) {
	var data io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, errors.New("invalid request")
		}
		data = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, data)
	if err != nil {
		return nil, errors.New("invalid request")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if auth {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, errors.New("API connection failed; check message status or retry with the same idempotency key")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil, fmt.Errorf("API returned HTTP %d", res.StatusCode)
	}
	if headers != nil {
		*headers = res.Header.Clone()
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 4<<20+1))
	if err != nil || len(b) > 4<<20 {
		return nil, errors.New("invalid API response")
	}
	if len(b) == 0 {
		return json.RawMessage("null"), nil
	}
	if !json.Valid(b) {
		return nil, errors.New("invalid API response")
	}
	return json.RawMessage(b), nil
}

func (c *Client) Status(ctx context.Context) (json.RawMessage, error) {
	result := map[string]any{}
	for _, p := range []string{"live", "ready"} {
		req, err := http.NewRequestWithContext(ctx, "GET", c.base+"/health/"+p, nil)
		if err != nil {
			return nil, errors.New("invalid API URL")
		}
		res, err := c.http.Do(req)
		if err != nil {
			return nil, errors.New("API connection failed")
		}
		res.Body.Close()
		result[p] = map[string]any{"http_status": res.StatusCode, "ok": res.StatusCode >= 200 && res.StatusCode < 300}
	}
	return json.Marshal(result)
}

// HealthyStatus reports whether both health checks succeeded. Keep the
// structured response available to callers even when readiness is false.
func HealthyStatus(raw json.RawMessage) bool {
	var status map[string]struct {
		OK bool `json:"ok"`
	}
	if json.Unmarshal(raw, &status) != nil {
		return false
	}
	live, hasLive := status["live"]
	ready, hasReady := status["ready"]
	return hasLive && hasReady && live.OK && ready.OK
}

func (c *Client) ListMessages(ctx context.Context, cursor string) (json.RawMessage, error) {
	return c.ListMessagesFiltered(ctx, cursor, "", "", "")
}
func (c *Client) ListMessagesFiltered(ctx context.Context, cursor, status, notification, origin string) (json.RawMessage, error) {
	p, err := c.path()
	if err != nil {
		return nil, err
	}
	if len(cursor) > 2048 {
		return nil, errors.New("invalid cursor")
	}
	p += "/messages"
	q := url.Values{}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	if status != "" {
		switch status {
		case "queued", "processing", "accepted", "failed", "unknown", "held", "discarded":
			q.Set("status", status)
		default:
			return nil, errors.New("invalid message status")
		}
	}
	if notification != "" {
		if !notificationKey.MatchString(notification) {
			return nil, errors.New("invalid notification key")
		}
		q.Set("notification", notification)
	}
	if origin != "" {
		switch origin {
		case "transactional", "other":
			q.Set("origin", origin)
		default:
			return nil, errors.New("invalid message origin")
		}
	}
	if len(q) > 0 {
		p += "?" + q.Encode()
	}
	return c.request(ctx, "GET", p, "", nil, true)
}
func (c *Client) GetMessage(ctx context.Context, id string) (json.RawMessage, error) {
	p, err := c.path()
	if err != nil {
		return nil, err
	}
	if !uuid.MatchString(id) {
		return nil, errors.New("invalid message UUID")
	}
	return c.request(ctx, "GET", p+"/messages/"+id, "", nil, true)
}

// ListTemplates and GetTemplate require the separate templates:read scope.
func (c *Client) ListTemplates(ctx context.Context, cursor string) (json.RawMessage, error) {
	p, err := c.path()
	if err != nil {
		return nil, err
	}
	if cursor != "" && !uuid.MatchString(cursor) {
		return nil, errors.New("invalid template cursor")
	}
	p += "/templates"
	if cursor != "" {
		p += "?" + url.Values{"cursor": {cursor}}.Encode()
	}
	return c.request(ctx, "GET", p, "", nil, true)
}
func (c *Client) GetTemplate(ctx context.Context, id string) (json.RawMessage, error) {
	p, err := c.path()
	if err != nil {
		return nil, err
	}
	if !uuid.MatchString(id) {
		return nil, errors.New("invalid template UUID")
	}
	return c.request(ctx, "GET", p+"/templates/"+id, "", nil, true)
}

type Attachment struct {
	Name        string `json:"name"`
	ContentType string `json:"content_type"`
	Data        []byte `json:"data"`
	ContentID   string `json:"content_id,omitempty"`
}
type ContactEnrichment struct {
	ContactID string            `json:"contact_id"`
	Fields    map[string]string `json:"fields"`
}

type SendRequest struct {
	Provider          string             `json:"provider,omitempty"`
	WebVersion        bool               `json:"web_version,omitempty"`
	ContactEnrichment *ContactEnrichment `json:"contact_enrichment,omitempty"`
	Locale            string             `json:"locale,omitempty"`
	CC                []string           `json:"cc,omitempty"`
	BCC               []string           `json:"bcc,omitempty"`
	ReplyTo           string             `json:"reply_to,omitempty"`
	Attachments       []Attachment       `json:"attachments,omitempty"`
	Notification      string             `json:"notification_id,omitempty"`
	Tracking          bool               `json:"tracking,omitempty"`
	To                string             `json:"to"`
	Subject           string             `json:"subject,omitempty"`
	HTML              string             `json:"html,omitempty"`
	TemplateVersion   string             `json:"template_version_id,omitempty"`
	Variables         map[string]string  `json:"variables,omitempty"`
}

func (c *Client) Send(ctx context.Context, key string, body SendRequest) (json.RawMessage, error) {
	p, err := c.path()
	if err != nil {
		return nil, err
	}
	if key == "" || len(key) > 200 || strings.ContainsAny(key, "\r\n") {
		return nil, errors.New("valid idempotency key required")
	}
	if body.To == "" || (body.Notification != "" && (body.TemplateVersion != "" || body.Subject != "" || body.HTML != "")) || (body.Notification == "" && body.TemplateVersion == "" && (body.Subject == "" || body.HTML == "")) ||
		(body.TemplateVersion != "" && (!uuid.MatchString(body.TemplateVersion) || body.Subject != "" || body.HTML != "")) {
		return nil, errors.New("invalid message")
	}
	return c.request(ctx, "POST", p+"/messages", key, body, true)
}
func NewIdempotencyKey() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
func Env() Config {
	return Config{URL: os.Getenv("FLENOQ_API_URL"), Tenant: os.Getenv("FLENOQ_TENANT_ID"), Workspace: os.Getenv("FLENOQ_WORKSPACE_ID"), Token: os.Getenv("FLENOQ_API_KEY"), CAFile: os.Getenv("FLENOQ_CA_FILE")}
}

// TestMode reads the configured workspace's delivery hold setting.
func (c *Client) TestMode(ctx context.Context) (json.RawMessage, error) {
	p, err := c.path()
	if err != nil {
		return nil, err
	}
	return c.request(ctx, "GET", p+"/test-mode", "", nil, true)
}
