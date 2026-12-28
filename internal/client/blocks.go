package client

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
)

type BlockInput struct {
	MJML string `json:"mjml"`
}

func (c *Client) Blocks(ctx context.Context, key string, version int, body *BlockInput) (json.RawMessage, error) {
	p, e := c.path()
	if e != nil {
		return nil, e
	}
	p += "/blocks"
	if key != "" {
		if !notificationKey.MatchString(key) {
			return nil, errors.New("invalid block key")
		}
		p += "/" + key
	}
	if body != nil {
		if key == "" || version != 0 {
			return nil, errors.New("invalid block request")
		}
		return c.request(ctx, "PUT", p, "", body, true)
	}
	if version < 0 || (version > 0 && key == "") {
		return nil, errors.New("invalid block version")
	}
	if version > 0 {
		p += "?version=" + strconv.Itoa(version)
	}
	return c.request(ctx, "GET", p, "", nil, true)
}
