package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
)

func (c *Client) CampaignOperation(ctx context.Context, op, id, cursor, key string, body any) (json.RawMessage, error) {
	p, e := c.path()
	if e != nil {
		return nil, e
	}
	if id != "" && !uuid.MatchString(id) {
		return nil, errors.New("invalid UUID")
	}
	p += "/campaigns"
	method := "GET"
	switch op {
	case "list":
		p += "?" + url.Values{"cursor": {cursor}}.Encode()
	case "create":
		method = "POST"
	case "preview":
		method = "POST"
		p += "/preview"
	case "get", "update", "report", "schedule", "pause", "resume", "cancel", "finalize", "retry", "test":
		if id == "" {
			return nil, errors.New("campaign required")
		}
		p += "/" + id
		switch op {
		case "get":
		case "update":
			method = "PUT"
		case "report":
			p += "/report?" + url.Values{"variant": {cursor}}.Encode()
		default:
			method = "POST"
			p += "/" + op
		}
	default:
		return nil, errors.New("invalid operation")
	}
	return c.request(ctx, method, p, key, body, true)
}
