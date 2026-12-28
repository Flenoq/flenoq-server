package client

import (
	"context"
	"encoding/json"
	"errors"
)

func (c *Client) DeliveryOperation(ctx context.Context, op, id string, body any) (json.RawMessage, error) {
	p, e := c.path()
	if e != nil {
		return nil, e
	}
	if id != "" && !uuid.MatchString(id) {
		return nil, errors.New("invalid UUID")
	}
	method := "GET"
	switch op {
	case "settings":
		p += "/delivery/settings"
	case "set-settings":
		p += "/delivery/settings"
		method = "PUT"
	case "message":
		if id == "" {
			return nil, errors.New("message required")
		}
		p += "/delivery/messages/" + id
	case "metrics":
		p += "/delivery/metrics"
	case "domain":
		p += "/delivery/domain"
	case "set-domain":
		p += "/delivery/domain"
		method = "PUT"
	case "verify-domain":
		p += "/delivery/domain/verify"
		method = "POST"
	case "delete-domain":
		p += "/delivery/domain"
		method = "DELETE"
	case "consent":
		if id == "" {
			return nil, errors.New("contact required")
		}
		p += "/contacts/" + id + "/tracking-consent"
		method = "PUT"
	case "get-ses", "set-ses", "delete-ses":
		if id == "" {
			return nil, errors.New("provider required")
		}
		p += "/providers/" + id + "/ses-events"
		if op == "get-ses" {
		} else if op == "set-ses" {
			method = "PUT"
		} else {
			method = "DELETE"
		}
	default:
		return nil, errors.New("invalid operation")
	}
	return c.request(ctx, method, p, "", body, true)
}
