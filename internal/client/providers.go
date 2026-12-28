package client

import (
	"context"
	"encoding/json"
	"errors"
)

type ProviderConfig struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Username      string `json:"username"`
	From          string `json:"from"`
	TLS           string `json:"tls"`
	RatePerSecond int    `json:"rate_per_second"`
}
type ProviderInput struct {
	Name string `json:"name"`
	ProviderConfig
	Password string `json:"password,omitempty"`
}

func (c *Client) providerPath(id string) (string, error) {
	p, e := c.path()
	if e != nil {
		return "", e
	}
	if id != "" && !uuid.MatchString(id) {
		return "", errors.New("invalid provider UUID")
	}
	p += "/providers"
	if id != "" {
		p += "/" + id
	}
	return p, nil
}
func (c *Client) ListProviders(ctx context.Context) (json.RawMessage, error) {
	p, e := c.providerPath("")
	if e != nil {
		return nil, e
	}
	return c.request(ctx, "GET", p, "", nil, true)
}
func (c *Client) GetProvider(ctx context.Context, id string) (json.RawMessage, error) {
	if id == "" {
		return nil, errors.New("provider UUID required")
	}
	p, e := c.providerPath(id)
	if e != nil {
		return nil, e
	}
	return c.request(ctx, "GET", p, "", nil, true)
}
func (c *Client) SaveProvider(ctx context.Context, id string, b ProviderInput) (json.RawMessage, error) {
	p, e := c.providerPath(id)
	if e != nil {
		return nil, e
	}
	method := "POST"
	if id != "" {
		method = "PUT"
	}
	return c.request(ctx, method, p, "", b, true)
}
func (c *Client) ProviderAction(ctx context.Context, id, action string) (json.RawMessage, error) {
	if id == "" {
		return nil, errors.New("provider UUID required")
	}
	p, e := c.providerPath(id)
	if e != nil {
		return nil, e
	}
	switch action {
	case "delete":
		return c.request(ctx, "DELETE", p, "", nil, true)
	case "test", "default":
		return c.request(ctx, "POST", p+"/"+action, "", nil, true)
	default:
		return nil, errors.New("invalid provider action")
	}
}
