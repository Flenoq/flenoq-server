package client

import (
	"context"
	"encoding/json"
	"errors"
)

type Translation struct {
	Subject string `json:"subject"`
	HTML    string `json:"html,omitempty"`
	MJML    string `json:"mjml,omitempty"`
}
type TemplateInput struct {
	Translations map[string]Translation `json:"translations,omitempty"`
	Name         string                 `json:"name"`
	Subject      string                 `json:"subject"`
	HTML         string                 `json:"html,omitempty"`
	MJML         string                 `json:"mjml,omitempty"`
}

func (c *Client) SaveTemplate(ctx context.Context, id string, b TemplateInput) (json.RawMessage, error) {
	p, err := c.path()
	if err != nil {
		return nil, err
	}
	method := "POST"
	p += "/templates"
	if id != "" {
		if !uuid.MatchString(id) {
			return nil, errors.New("invalid template UUID")
		}
		method = "PUT"
		p += "/" + id
	}
	return c.request(ctx, method, p, "", b, true)
}
func (c *Client) RenderTemplate(ctx context.Context, id string, vars map[string]string) (json.RawMessage, error) {
	return c.RenderTemplateLocale(ctx, id, vars, "")
}
func (c *Client) RenderTemplateLocale(ctx context.Context, id string, vars map[string]string, locale string) (json.RawMessage, error) {
	p, err := c.path()
	if err != nil {
		return nil, err
	}
	if !uuid.MatchString(id) {
		return nil, errors.New("invalid template UUID")
	}
	return c.request(ctx, "POST", p+"/templates/"+id+"/render", "", map[string]any{"variables": vars, "locale": locale}, true)
}
