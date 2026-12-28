package mcpremote

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"encoding/json"
	"github.com/Flenoq/flenoq-server/internal/client"
	"github.com/Flenoq/flenoq-server/internal/mcmptemplates"
	"github.com/Flenoq/flenoq-server/internal/mcpblocks"
	"github.com/Flenoq/flenoq-server/internal/mcpcampaigns"
	"github.com/Flenoq/flenoq-server/internal/mcpcontacts"
	"github.com/Flenoq/flenoq-server/internal/mcpproviders"
	"github.com/Flenoq/flenoq-server/internal/mcpworkspace"
	"github.com/Flenoq/flenoq-server/internal/modules/assets"
	"github.com/Flenoq/flenoq-server/internal/modules/automation"
	"github.com/Flenoq/flenoq-server/internal/modules/campaigns"
	"github.com/Flenoq/flenoq-server/internal/modules/contacts"
	"github.com/Flenoq/flenoq-server/internal/modules/mcpauth"
	"github.com/Flenoq/flenoq-server/internal/modules/messaging"
	"github.com/Flenoq/flenoq-server/internal/modules/metrics"
	"github.com/Flenoq/flenoq-server/internal/modules/operations"
	"github.com/Flenoq/flenoq-server/internal/modules/webanalytics"
	"github.com/Flenoq/flenoq-server/internal/modules/webhooks"
	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/Flenoq/flenoq-server/internal/workspaceops"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"net/http/httptest"
	"strings"
)

type Server struct {
	Auth   *mcpauth.Service
	Access *workspaceaccess.Service
	Assets *assets.Store
}
type funcResult struct {
	db      *pgxpool.Pool
	release func()
}
type empty struct{}
type listInput struct {
	Status       string `json:"status,omitempty"`
	Cursor       string `json:"cursor,omitempty"`
	Notification string `json:"notification,omitempty"`
	Origin       string `json:"origin,omitempty"`
}
type getInput struct {
	ID string `json:"id"`
}

// ServeHTTP authenticates every request. No MCP session or principal is shared
// between callers; the server closure is bound to this request's validated grant.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if origin := r.Header.Get("Origin"); origin != "" && origin != s.Auth.Origin {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
	p, ok := s.Auth.Authenticate(r)
	if !ok {
		s.Auth.Challenge(w)
		return
	}
	server := s.server(p)
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	handler.ServeHTTP(w, r)
}
func (s *Server) server(p mcpauth.Principal) *mcp.Server {
	origin := ""
	if s.Auth != nil {
		origin = s.Auth.Origin
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "flenoq", Version: "0.2.0"}, nil)
	read := &mcp.ToolAnnotations{ReadOnlyHint: true}
	// Both the consented scope and the user's current permissions are required.
	acquire := func(ctx context.Context, permission string) (funcResult, error) {
		if !p.Allows(permission) {
			return funcResult{}, errors.New("insufficient scope")
		}
		db, release, err := s.Access.AcquireForUser(ctx, p.User, p.Tenant, p.Workspace, permission)
		if err != nil {
			return funcResult{}, errors.New("access denied")
		}
		return funcResult{db: db, release: release}, nil
	}
	mcp.AddTool(server, &mcp.Tool{Name: "flenoq_test_mode", Description: "Read test mode in the authorized workspace.", Annotations: read},
		func(ctx context.Context, _ *mcp.CallToolRequest, _ empty) (*mcp.CallToolResult, any, error) {
			a, e := acquire(ctx, "test:read")
			if e != nil {
				return nil, nil, e
			}
			defer a.release()
			out, e := messaging.ReadMode(ctx, a.db)
			return nil, out, safeError(e)
		})
	mcp.AddTool(server, &mcp.Tool{Name: "flenoq_messages_list", Description: "List message metadata in the authorized workspace.", Annotations: read},
		func(ctx context.Context, _ *mcp.CallToolRequest, in listInput) (*mcp.CallToolResult, any, error) {
			a, e := acquire(ctx, "messages:read")
			if e != nil {
				return nil, nil, e
			}
			defer a.release()
			out, status := messaging.ReadHistory(ctx, a.db, in.Cursor, in.Status, in.Notification, in.Origin)
			if status != 200 {
				return nil, nil, errors.New("invalid request or operation failed")
			}
			return nil, out, nil
		})
	mcp.AddTool(server, &mcp.Tool{Name: "flenoq_message_get", Description: "Read a message status in the authorized workspace.", Annotations: read},
		func(ctx context.Context, _ *mcp.CallToolRequest, in getInput) (*mcp.CallToolResult, any, error) {
			a, e := acquire(ctx, "messages:read")
			if e != nil {
				return nil, nil, e
			}
			defer a.release()
			out, e := messaging.ReadMessage(ctx, a.db, in.ID)
			return nil, out, safeError(e)
		})
	if p.Allows("messages:send") {
		yes := true
		type sendInput struct {
			IdempotencyKey string             `json:"idempotency_key"`
			Message        client.SendRequest `json:"message"`
		}
		mcp.AddTool(server, &mcp.Tool{Name: "flenoq_message_send", Description: "Queue a message. Obtain user approval and reuse the idempotency key on retry.", Annotations: &mcp.ToolAnnotations{DestructiveHint: &yes, IdempotentHint: true}},
			func(ctx context.Context, _ *mcp.CallToolRequest, in sendInput) (*mcp.CallToolResult, any, error) {
				if in.IdempotencyKey == "" || len(in.IdempotencyKey) > 200 || strings.ContainsAny(in.IdempotencyKey, "\r\n") {
					return nil, nil, errors.New("invalid idempotency key")
				}
				ctx = workspaceaccess.WithDelegatedPrincipal(ctx, p.User, p.Tenant, p.Workspace, p.Allows)
				raw, err := json.Marshal(in.Message)
				if err != nil {
					return nil, nil, errors.New("invalid message")
				}
				req, err := http.NewRequestWithContext(ctx, "POST", "/v1/tenants/"+p.Tenant+"/workspaces/"+p.Workspace+"/messages", strings.NewReader(string(raw)))
				if err != nil {
					return nil, nil, errors.New("invalid request")
				}
				req.Header.Set("Idempotency-Key", in.IdempotencyKey)
				mux := http.NewServeMux()
				(&messaging.Service{Access: s.Access, Vault: s.Access.Vault, Origin: origin}).Register(mux)
				rec := httptest.NewRecorder()
				operations.AuditMiddleware(s.Access, mux, slog.Default()).ServeHTTP(rec, req)
				if rec.Code != http.StatusAccepted {
					return nil, nil, errors.New("message submission failed")
				}
				var out map[string]any
				if json.Unmarshal(rec.Body.Bytes(), &out) != nil {
					return nil, nil, errors.New("invalid response")
				}
				return nil, out, nil
			})
	}
	mcpworkspace.Register(server, func(ctx context.Context, in workspaceops.Input, write bool) (any, error) {
		spec, path, e := workspaceops.Resolve(in, write)
		if e != nil {
			return nil, errors.New("invalid operation")
		}
		if !p.Allows(spec.Permission) {
			return nil, errors.New("insufficient scope")
		}
		ctx = workspaceaccess.WithDelegatedPrincipal(ctx, p.User, p.Tenant, p.Workspace, p.Allows)
		raw, _ := json.Marshal(in.Body)
		req, e := http.NewRequestWithContext(ctx, spec.Method, "/v1/tenants/"+p.Tenant+"/workspaces/"+p.Workspace+path, strings.NewReader(string(raw)))
		if e != nil {
			return nil, errors.New("invalid operation")
		}
		mux := http.NewServeMux()
		(&messaging.Service{Access: s.Access, Vault: s.Access.Vault, Origin: origin}).Register(mux)
		(&campaigns.Service{Access: s.Access, Vault: s.Access.Vault}).Register(mux)
		(&metrics.Service{Access: s.Access}).Register(mux)
		(&operations.Service{Access: s.Access}).Register(mux)
		(&assets.Service{Access: s.Access, Store: s.Assets}).Register(mux)
		(&contacts.Service{Access: s.Access, Store: contacts.Store{Vault: s.Access.Vault}}).Register(mux)
		(&webhooks.Service{Access: s.Access, Vault: s.Access.Vault}).Register(mux)
		(&automation.Service{Access: s.Access, Vault: s.Access.Vault, EnqueueWebhook: webhooks.EnqueueAutomation}).Register(mux)
		(&webanalytics.Service{Access: s.Access, Vault: s.Access.Vault}).Register(mux)
		rec := httptest.NewRecorder()
		operations.AuditMiddleware(s.Access, mux, slog.Default()).ServeHTTP(rec, req)
		if rec.Code < 200 || rec.Code >= 300 {
			return nil, errors.New("workspace operation failed")
		}
		if rec.Body.Len() == 0 {
			return map[string]bool{"ok": true}, nil
		}
		var out any
		if json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			return nil, errors.New("invalid response")
		}
		return out, nil
	}, true)
	mcpblocks.Register(server, func(ctx context.Context, op string, in mcpblocks.Input) (any, error) {
		permission := "templates:read"
		if op == "put" {
			permission = "templates:write"
		}
		a, e := acquire(ctx, permission)
		if e != nil {
			return nil, e
		}
		defer a.release()
		switch op {
		case "list":
			out, e := messaging.ListBlocks(ctx, a.db)
			return out, safeError(e)
		case "get":
			out, e := messaging.GetBlock(ctx, a.db, in.Key, in.Version)
			return out, safeError(e)
		case "put":
			out, e := messaging.SaveBlock(ctx, a.db, in.Key, in.MJML)
			if e == nil {
				auditDirect(ctx, a.db, p, "blocks", op, "")
			}
			return out, safeError(e)
		}
		return nil, errors.New("invalid request")
	}, true)
	s.registerNotifications(server, p, acquire)
	mcpcampaigns.Register(server, func(ctx context.Context, op string, in mcpcampaigns.Input) (any, error) {
		a, e := acquire(ctx, campaigns.Permission(op))
		if e != nil {
			return nil, e
		}
		defer a.release()
		raw, e := json.Marshal(in)
		if e != nil {
			return nil, errors.New("invalid request")
		}
		var input campaigns.Input
		if json.Unmarshal(raw, &input) != nil {
			return nil, errors.New("invalid request")
		}
		svc := campaigns.Service{Vault: s.Access.Vault}
		out, e := svc.Execute(ctx, a.db, p.Workspace, op, input, func(perm string) bool {
			return p.Allows(perm) && s.Access.CheckUser(ctx, p.User, p.Tenant, p.Workspace, perm) == nil
		})
		if e != nil {
			return nil, errors.New("campaign operation denied or failed")
		}
		auditDirect(ctx, a.db, p, "campaigns", op, in.ID, out)
		return out, nil
	}, true, true)
	mcpcontacts.Register(server, func(ctx context.Context, op string, in mcpcontacts.Input) (any, error) {
		permission := "contacts:read"
		if op == "lists" {
			permission = "lists:read"
		}
		if op == "upsert" {
			permission = "contacts:write"
		}
		if op == "save-list" || op == "subscribe" {
			permission = "lists:write"
		}
		a, e := acquire(ctx, permission)
		if e != nil {
			return nil, e
		}
		defer a.release()
		store := contacts.Store{}
		// Vault is needed only for subscription writes.
		store.Vault = s.Access.Vault
		var out any
		switch op {
		case "list":
			items, next, err := store.ListContacts(ctx, a.db, in.Cursor, in.Search)
			out = map[string]any{"items": items, "next_cursor": next}
			e = err
		case "get":
			out, e = store.Get(ctx, a.db, in.ID)
		case "lists":
			out, e = store.Lists(ctx, a.db)
		case "subscriptions":
			out, e = store.Subscriptions(ctx, a.db, in.ID)
		case "timeline":
			allowed := func(permission string) bool {
				return p.Allows(permission) && s.Access.CheckUser(ctx, p.User, p.Tenant, p.Workspace, permission) == nil
			}
			access := contacts.TimelineAccess{Messages: allowed("messages:read"), Lists: allowed("lists:read"), Events: allowed("events:read"), Segments: allowed("segments:read"), Tracking: allowed("tracking:read"), Analytics: allowed("analytics:read")}
			limit := in.Limit
			if limit == 0 {
				limit = 200
			}
			items, next, err := store.TimelinePage(ctx, a.db, in.ID, access, limit, in.Cursor, p.Tenant+"/"+p.Workspace)
			out = map[string]any{"items": items, "next_cursor": next}
			e = err
		case "upsert":
			patch := map[string]any{}
			if in.FirstName != "" {
				patch["first_name"] = in.FirstName
			}
			if in.LastName != "" {
				patch["last_name"] = in.LastName
			}
			out, e = store.Upsert(ctx, a.db, in.Email, patch)
		case "save-list":
			out, e = store.SaveList(ctx, a.db, in.ID, in.Name, in.Public)
		case "subscribe":
			e = store.SetSubscription(ctx, a.db, p.Workspace, in.ID, in.List, in.Status, in.Source)
			out = map[string]bool{"ok": e == nil}
		}
		if e != nil {
			return nil, errors.New("invalid request or operation failed")
		}
		auditDirect(ctx, a.db, p, "contacts", op, in.ID, out)
		return out, nil
	}, true)
	mcmptemplates.Register(server, func(ctx context.Context, op string, in mcmptemplates.Input) (any, error) {
		permission := "templates:write"
		if op == "list" || op == "get" {
			permission = "templates:read"
		}
		a, err := acquire(ctx, permission)
		if err != nil {
			return nil, err
		}
		defer a.release()
		var out any
		switch op {
		case "list":
			out, err = messaging.ListTemplates(ctx, a.db, in.Cursor)
		case "get":
			out, err = messaging.GetTemplate(ctx, a.db, in.ID)
		case "create", "update":
			if (op == "create" && in.ID != "") || (op == "update" && in.ID == "") {
				return nil, errors.New("invalid template id")
			}
			b := in.Template
			translations := map[string]messaging.Translation{}
			for locale, tr := range b.Translations {
				translations[locale] = messaging.Translation{Subject: tr.Subject, HTML: tr.HTML, MJML: tr.MJML}
			}
			out, err = messaging.SaveTemplate(ctx, a.db, in.ID, messaging.TemplateInput{Name: b.Name, Subject: b.Subject, HTML: b.HTML, MJML: b.MJML, Translations: translations})
		case "render":
			out, err = messaging.RenderTemplateLocale(ctx, a.db, in.ID, in.Variables, in.Locale)
		}
		if err != nil {
			return nil, safeError(err)
		}
		auditDirect(ctx, a.db, p, "templates", op, in.ID, out)
		return out, nil
	}, true, true)
	mcpproviders.Register(server, func(ctx context.Context, op string, in mcpproviders.Input) (any, error) {
		permission := "providers:manage"
		if op == "list" || op == "get" {
			permission = "providers:read"
		}
		a, err := acquire(ctx, permission)
		if err != nil {
			return nil, err
		}
		defer a.release()
		service := &messaging.Service{Vault: s.Access.Vault}
		var out any
		switch op {
		case "list":
			var items []messaging.ProviderView
			items, err = messaging.ListProviders(ctx, a.db)
			out = map[string]any{"items": items}
		case "get":
			out, err = messaging.GetProvider(ctx, a.db, in.ID)
		case "add", "update":
			id := in.ID
			if (op == "add" && id != "") || (op == "update" && id == "") {
				return nil, errors.New("invalid provider id")
			}
			b := in.Config
			var saved string
			saved, err = service.SaveProvider(ctx, a.db, p.Workspace, id, messaging.ProviderInput{Name: in.Name, SMTPConfig: messaging.SMTPConfig{Host: b.Host, Port: b.Port, Username: b.Username, From: b.From, TLS: b.TLS, RatePerSecond: b.RatePerSecond}})
			out = map[string]any{"id": saved}
		case "delete":
			err = messaging.DeleteProvider(ctx, a.db, in.ID)
		case "test":
			err = service.TestProvider(ctx, a.db, p.Workspace, in.ID)
		case "set_default":
			err = messaging.SetDefaultProvider(ctx, a.db, in.ID)
		}
		if err != nil {
			return nil, safeError(err)
		}
		auditDirect(ctx, a.db, p, "providers", op, in.ID, out)
		if out == nil {
			out = map[string]any{"ok": true}
		}
		return out, nil
	}, true)
	s.registerSegments(server, p, acquire)
	s.registerDelivery(server, p, acquire)
	return server
}
func safeError(err error) error {
	if err != nil {
		return errors.New("operation failed or resource not found")
	}
	return nil
}
