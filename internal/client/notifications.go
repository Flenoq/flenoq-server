package client

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
)

var notificationKey = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

type NotificationInput struct {
	TemplateVersionID string   `json:"template_version_id"`
	RequiredVariables []string `json:"required_variables"`
	Enabled           bool     `json:"enabled"`
}

func (c *Client) Notifications(ctx context.Context, key string, body *NotificationInput) (json.RawMessage, error) {
	p, e := c.path()
	if e != nil {
		return nil, e
	}
	p += "/notifications"
	if key != "" {
		if !notificationKey.MatchString(key) {
			return nil, errors.New("invalid notification key")
		}
		p += "/" + key
	}
	if body != nil {
		if key == "" {
			return nil, errors.New("notification key required")
		}
		return c.request(ctx, "PUT", p, "", body, true)
	}
	return c.request(ctx, "GET", p, "", nil, true)
}
