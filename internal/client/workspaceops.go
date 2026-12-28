package client

import (
	"context"
	"encoding/json"
	"github.com/Flenoq/flenoq-server/internal/workspaceops"
)

func (c *Client) WorkspaceOperation(ctx context.Context, in workspaceops.Input, write bool) (json.RawMessage, error) {
	spec, p, e := workspaceops.Resolve(in, write)
	if e != nil {
		return nil, e
	}
	base, e := c.path()
	if e != nil {
		return nil, e
	}
	var body any
	if len(in.Body) > 0 {
		body = in.Body
	}
	return c.request(ctx, spec.Method, base+p, "", body, true)
}
