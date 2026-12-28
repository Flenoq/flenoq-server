package contacts

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/Flenoq/flenoq-server/internal/modules/workspaceaccess"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Service struct {
	Store
	Access *workspaceaccess.Service
	Origin string
}

var idPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type operation func(http.ResponseWriter, *http.Request, *pgxpool.Pool, string)

func (s *Service) route(permission string, mutate bool, fn operation) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenant, ws := r.PathValue("tenant"), r.PathValue("workspace")
		if !idPattern.MatchString(tenant) || !idPattern.MatchString(ws) {
			http.NotFound(w, r)
			return
		}
		for _, k := range []string{"contact", "list"} {
			if v := r.PathValue(k); v != "" && !idPattern.MatchString(v) {
				http.NotFound(w, r)
				return
			}
		}
		db, release, e := s.Access.Acquire(r, tenant, ws, permission, mutate)
		if e != nil {
			http.Error(w, "forbidden", 403)
			return
		}
		defer release()
		w.Header().Set("Cache-Control", "no-store")
		fn(w, r, db, ws)
	}
}
func (s *Service) public(fn operation) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ws := r.PathValue("workspace")
		if !idPattern.MatchString(ws) {
			http.NotFound(w, r)
			return
		}
		db, release, e := s.Access.AcquirePublicWorkspace(r.Context(), ws)
		if e != nil {
			http.NotFound(w, r)
			return
		}
		defer release()
		w.Header().Set("Cache-Control", "no-store")
		fn(w, r, db, ws)
	}
}
func (s *Service) Register(m *http.ServeMux) {
	p := "/v1/tenants/{tenant}/workspaces/{workspace}"
	s.registerTurnstile(m, p)
	m.HandleFunc("GET "+p+"/contacts", s.route("contacts:read", false, s.list))
	m.HandleFunc("POST "+p+"/contacts", s.route("contacts:write", true, s.upsert))
	m.HandleFunc("GET "+p+"/contacts/{contact}", s.route("contacts:read", false, s.get))
	m.HandleFunc("DELETE "+p+"/contacts/{contact}", s.route("contacts:erase", true, s.delete))
	m.HandleFunc("GET "+p+"/contacts/{contact}/timeline", s.route("contacts:read", false, s.timeline))
	m.HandleFunc("GET "+p+"/contacts/{contact}/subscriptions", s.route("contacts:read", false, s.subscriptions))
	m.HandleFunc("PUT "+p+"/contacts/{contact}/subscriptions/{list}", s.route("lists:write", true, s.subscribe))
	m.HandleFunc("POST "+p+"/contacts/import", s.route("contacts:write", true, s.importCSV))
	m.HandleFunc("GET "+p+"/contacts/export", s.route("contacts:read", false, s.exportCSV))
	m.HandleFunc("POST "+p+"/contacts/{contact}/subscriptions/{list}/unsubscribe-link", s.route("lists:write", true, s.unsubscribeLink))
	m.HandleFunc("GET "+p+"/lists", s.route("lists:read", false, s.lists))
	m.HandleFunc("POST "+p+"/lists", s.route("lists:write", true, s.saveList))
	m.HandleFunc("PUT "+p+"/lists/{list}", s.route("lists:write", true, s.saveList))
	m.HandleFunc("DELETE "+p+"/lists/{list}", s.route("lists:write", true, s.deleteList))
	m.HandleFunc("GET /v1/public/workspaces/{workspace}/lists", s.public(s.publicLists))
	m.HandleFunc("POST /v1/public/workspaces/{workspace}/subscribe", s.public(s.requestConfirm))
	m.HandleFunc("POST /v1/public/workspaces/{workspace}/preferences/request", s.public(s.requestPreferences))
	m.HandleFunc("POST /v1/public/workspaces/{workspace}/unsubscribe", s.public(s.oneClick))
	m.HandleFunc("POST /v1/public/workspaces/{workspace}/confirm", s.public(s.confirm))
	m.HandleFunc("POST /v1/public/workspaces/{workspace}/preferences", s.public(s.preferences))
}
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "invalid request", 400)
		return false
	}
	return true
}
func result(w http.ResponseWriter, v any, e error) {
	if e != nil {
		switch {
		case errors.Is(e, ErrInvalid):
			http.Error(w, "invalid input", 400)
		case errors.Is(e, ErrMissing):
			http.Error(w, "not found", 404)
		case errors.Is(e, ErrConsent):
			http.Error(w, "consent required or invalid token", 409)
		default:
			http.Error(w, "operation failed", 500)
		}
		return
	}
	if v == nil {
		w.WriteHeader(204)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func (s *Service) list(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	a, n, e := s.ListContacts(r.Context(), db, r.URL.Query().Get("cursor"), r.URL.Query().Get("search"))
	result(w, map[string]any{"items": a, "next_cursor": n}, e)
}
func (s *Service) upsert(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var b struct {
		Email   string         `json:"email"`
		Profile map[string]any `json:"profile"`
	}
	if !decode(w, r, &b) {
		return
	}
	c, e := s.Upsert(r.Context(), db, b.Email, b.Profile)
	result(w, c, e)
}
func (s *Service) get(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	c, e := s.Get(r.Context(), db, r.PathValue("contact"))
	result(w, c, e)
}
func (s *Service) delete(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	result(w, nil, s.Delete(r.Context(), db, ws, r.PathValue("contact")))
}
func (s *Service) timeline(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	allowed := func(permission string) bool {
		return s.Access.Authorize(r, r.PathValue("tenant"), r.PathValue("workspace"), permission, false) == nil
	}
	access := TimelineAccess{Messages: allowed("messages:read"), Lists: allowed("lists:read"), Events: allowed("events:read"), Segments: allowed("segments:read"), Tracking: allowed("tracking:read"), Analytics: allowed("analytics:read")}
	limit := 200
	if q := r.URL.Query().Get("limit"); q != "" {
		n, e := strconv.Atoi(q)
		if e != nil || n < 1 || n > 200 {
			result(w, nil, ErrInvalid)
			return
		}
		limit = n
	}
	scope := r.PathValue("tenant") + "/" + r.PathValue("workspace")
	v, next, e := s.TimelinePage(r.Context(), db, r.PathValue("contact"), access, limit, r.URL.Query().Get("cursor"), scope)
	if next != "" {
		w.Header().Set("X-Flenoq-Timeline-Truncated", "true")
		w.Header().Set("X-Flenoq-Timeline-Next-Cursor", next)
	}
	result(w, v, e)
}
func (s *Service) subscriptions(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	v, e := s.Subscriptions(r.Context(), db, r.PathValue("contact"))
	result(w, v, e)
}
func (s *Service) subscribe(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	var b struct {
		Status string `json:"status"`
		Source string `json:"source"`
	}
	if !decode(w, r, &b) {
		return
	}
	result(w, nil, s.SetSubscription(r.Context(), db, ws, r.PathValue("contact"), r.PathValue("list"), b.Status, b.Source))
}
func (s *Service) lists(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	v, e := s.Lists(r.Context(), db)
	result(w, v, e)
}
func (s *Service) saveList(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	var b struct {
		Name   string `json:"name"`
		Public bool   `json:"public"`
	}
	if !decode(w, r, &b) {
		return
	}
	v, e := s.SaveList(r.Context(), db, r.PathValue("list"), b.Name, b.Public)
	result(w, v, e)
}
func (s *Service) deleteList(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	result(w, nil, s.DeleteList(r.Context(), db, r.PathValue("list")))
}
func (s *Service) publicLists(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	lists, e := s.Lists(r.Context(), db)
	if e != nil {
		result(w, nil, e)
		return
	}
	out := []List{}
	for _, l := range lists {
		if l.Public {
			out = append(out, l)
		}
	}
	result(w, out, nil)
}
func (s *Service) requestLink(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws, purpose string) {
	var b struct {
		Email          string `json:"email"`
		List           string `json:"list_id"`
		TurnstileToken string `json:"turnstile_token"`
	}
	if !decode(w, r, &b) {
		return
	}
	action := "flenooq_subscribe"
	if purpose == "preferences" {
		action = "flenooq_preferences"
	}
	if !s.verifyTurnstile(w, r, db, ws, b.TurnstileToken, action) {
		return
	}
	// Do not disclose whether the address or list exists.
	e := s.RequestLink(r.Context(), db, s.Origin, ws, b.Email, b.List, purpose)
	if e != nil && !errors.Is(e, ErrInvalid) {
		http.Error(w, "operation failed", 503)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
func (s *Service) requestConfirm(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	s.requestLink(w, r, db, ws, "confirm")
}
func (s *Service) requestPreferences(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	s.requestLink(w, r, db, ws, "preferences")
}
func (s *Service) confirm(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	var b struct {
		Token string `json:"token"`
	}
	if !decode(w, r, &b) {
		return
	}
	result(w, nil, s.Confirm(r.Context(), db, ws, b.Token))
}
func (s *Service) preferences(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	var b struct {
		Token  string `json:"token"`
		Action string `json:"action"`
		List   string `json:"list_id"`
	}
	if !decode(w, r, &b) {
		return
	}
	if (b.Action == "unsubscribe" || b.Action == "subscribe") && !idPattern.MatchString(b.List) {
		result(w, nil, ErrInvalid)
		return
	}
	v, e := s.Preferences(r.Context(), db, ws, b.Token, b.Action, b.List)
	result(w, v, e)
}
func validProfileMap(p map[string]any) bool {
	allowed := map[string]bool{"first_name": true, "last_name": true, "external_id": true, "language": true, "timezone": true, "custom": true}
	for k := range p {
		if !allowed[k] {
			return false
		}
	}
	b, e := json.Marshal(p)
	var profile Profile
	return e == nil && len(b) <= 16384 && json.Unmarshal(b, &profile) == nil && validProfile(profile)
}
func (s *Service) exportCSV(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename=contacts.csv")
	out := csv.NewWriter(w)
	_ = out.Write([]string{"email", "profile_json"})
	cursor := ""
	for {
		items, next, e := s.ListContacts(r.Context(), db, cursor, "")
		if e != nil {
			return
		}
		for _, c := range items {
			p, _ := json.Marshal(c.Profile)
			email := c.Email
			if len(email) > 0 && strings.ContainsAny(email[:1], "=+-@\t\r") {
				email = "'" + email
			}
			_ = out.Write([]string{email, string(p)})
		}
		out.Flush()
		if out.Error() != nil || next == "" {
			return
		}
		cursor = next
	}
}

func (s *Service) unsubscribeLink(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	link, e := s.UnsubscribeLink(r.Context(), db, s.Origin, ws, r.PathValue("contact"), r.PathValue("list"))
	result(w, map[string]string{"url": link}, e)
}
func (s *Service) oneClick(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	var parseErr error
	if media == "multipart/form-data" {
		parseErr = r.ParseMultipartForm(1024)
		if r.MultipartForm != nil {
			defer r.MultipartForm.RemoveAll()
		}
	} else {
		parseErr = r.ParseForm()
	}
	if parseErr != nil || r.PostForm.Get("List-Unsubscribe") != "One-Click" {
		result(w, nil, ErrInvalid)
		return
	}
	// Repeated clicks are harmless; do not reveal token validity.
	e := s.OneClick(r.Context(), db, ws, r.URL.Query().Get("token"))
	if e != nil && !errors.Is(e, ErrConsent) {
		result(w, nil, e)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
