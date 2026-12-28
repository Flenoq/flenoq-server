package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
)

// SegmentOperation restricts requests to the configured workspace and known routes.
func (c *Client) SegmentOperation(ctx context.Context, op, id, cursor string, body any) (json.RawMessage, error) {
	p, e := c.path()
	if e != nil {
		return nil, e
	}
	if id != "" && !uuid.MatchString(id) {
		return nil, errors.New("invalid UUID")
	}
	method := "GET"
	switch op {
	case "event-create":
		p += "/events"
		method = "POST"
	case "contact-events":
		if id == "" {
			return nil, errors.New("contact required")
		}
		p += "/contacts/" + id + "/events?" + url.Values{"cursor": {cursor}}.Encode()
	case "segment-list":
		p += "/segments?" + url.Values{"cursor": {cursor}}.Encode()
	case "segment-create":
		p += "/segments"
		method = "POST"
	case "segment-preview":
		p += "/segments/preview"
		method = "POST"
	case "segment-get", "segment-update", "segment-delete", "segment-members", "segment-eligible-members":
		if id == "" {
			return nil, errors.New("segment required")
		}
		p += "/segments/" + id
		switch op {
		case "segment-update":
			method = "PUT"
		case "segment-delete":
			method = "DELETE"
		case "segment-members", "segment-eligible-members":
			query := url.Values{"cursor": {cursor}}
			if op == "segment-eligible-members" {
				query.Set("eligible_only", "true")
			}
			p += "/members?" + query.Encode()
		}
	default:
		return nil, errors.New("invalid operation")
	}
	return c.request(ctx, method, p, "", body, true)
}
