package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
)

// ContactTimelinePage preserves the continuation header for MCP callers.
func (c *Client) ContactTimelinePage(ctx context.Context, id, cursor string, limit int) (json.RawMessage, string, error) {
	p, err := c.path()
	if err != nil {
		return nil, "", err
	}
	if !uuid.MatchString(id) || len(cursor) > 2048 || limit < 0 || limit > 200 {
		return nil, "", errors.New("invalid timeline parameters")
	}
	q := url.Values{}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	if limit != 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	p += "/contacts/" + id + "/timeline"
	if len(q) != 0 {
		p += "?" + q.Encode()
	}
	var headers http.Header
	body, err := c.requestHeaders(ctx, "GET", p, "", nil, true, &headers)
	return body, headers.Get("X-Flenoq-Timeline-Next-Cursor"), err
}

// ContactOperation only permits fixed API paths; identifiers cannot override the workspace.
func (c *Client) ContactOperation(ctx context.Context, op, id, list, cursor, search string, body any) (json.RawMessage, error) {
	p, e := c.path()
	if e != nil {
		return nil, e
	}
	if id != "" && !uuid.MatchString(id) || list != "" && !uuid.MatchString(list) {
		return nil, errors.New("invalid UUID")
	}
	method := "GET"
	switch op {
	case "list":
		p += "/contacts?" + url.Values{"cursor": {cursor}, "search": {search}}.Encode()
	case "get", "delete", "timeline", "subscriptions":
		if id == "" {
			return nil, errors.New("contact required")
		}
		p += "/contacts/" + id
		switch op {
		case "delete":
			method = "DELETE"
		case "timeline", "subscriptions":
			p += "/" + op
		}
	case "upsert":
		p += "/contacts"
		method = "POST"
	case "lists":
		p += "/lists"
	case "save-list":
		p += "/lists"
		method = "POST"
		if id != "" {
			p += "/" + id
			method = "PUT"
		}
	case "delete-list":
		if id == "" {
			return nil, errors.New("list required")
		}
		p += "/lists/" + id
		method = "DELETE"
	case "subscribe":
		if id == "" || list == "" {
			return nil, errors.New("contact and list required")
		}
		p += "/contacts/" + id + "/subscriptions/" + list
		method = "PUT"
	default:
		return nil, errors.New("invalid contact operation")
	}
	return c.request(ctx, method, p, "", body, true)
}
