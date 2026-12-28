package campaigns

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Flenoq/flenoq-server/internal/platform/publicdomain"
	googleuuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var errSourceUnavailable = errors.New("campaign data source unavailable")
var variableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

type DataSource struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	URL       string `json:"url"`
	HasBearer bool   `json:"has_bearer"`
	Revision  int64  `json:"revision"`
}
type DataSourceInput struct {
	Name   string  `json:"name"`
	URL    string  `json:"url"`
	Bearer *string `json:"bearer_token,omitempty"`
}

func sourceURL(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Port() != "" && u.Port() != "443") {
		return nil, false
	}
	if !publicdomain.Valid(strings.ToLower(u.Hostname())) {
		return nil, false
	}
	return u, true
}
func sourcePublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, prefix := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "2001::/23", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "192.88.99.0/24"} {
		if netip.MustParsePrefix(prefix).Contains(ip) {
			return false
		}
	}
	return true
}
func publicSourceIPs(ips []netip.Addr) bool {
	if len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !sourcePublicIP(ip) {
			return false
		}
	}
	return true
}

// resolve and pin each connection to the validated public address, without
// environment proxies or redirects. Never expose upstream errors or tokens.
func fetchSource(ctx context.Context, raw, token string) (map[string]map[string]string, error) {
	u, ok := sourceURL(raw)
	if !ok {
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	if err != nil || !publicSourceIPs(ips) {
		return nil, errSourceUnavailable
	}
	dial := net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dial.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), "443"))
		}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 7 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return nil, errSourceUnavailable
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errSourceUnavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, errSourceUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return nil, errSourceUnavailable
	}
	return parseSourceValues(data)
}
func parseSourceValues(data []byte) (map[string]map[string]string, error) {
	if len(data) > 1<<20 {
		return nil, errSourceUnavailable
	}
	var values map[string]map[string]string
	if json.Unmarshal(data, &values) != nil || values == nil || len(values) > 10000 {
		return nil, errSourceUnavailable
	}
	for id, vars := range values {
		if !validID(id) || id != strings.ToLower(id) || len(vars) > 100 || vars == nil {
			return nil, errSourceUnavailable
		}
		for name, value := range vars {
			if !variableName.MatchString(name) || len(value) > 8192 {
				return nil, errSourceUnavailable
			}
		}
	}
	return values, nil
}
func (s Service) loadSource(ctx context.Context, db *pgxpool.Pool, ws, id string) (map[string]map[string]string, int64, error) {
	if !validID(id) {
		return nil, 0, ErrInvalid
	}
	var raw string
	var sealed []byte
	var revision int64
	if err := db.QueryRow(ctx, "SELECT url,bearer_secret,revision FROM campaign_data_sources WHERE id=$1", id).Scan(&raw, &sealed, &revision); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, 0, ErrInvalid
		}
		return nil, 0, err
	}
	token := ""
	if len(sealed) > 0 {
		b, err := s.Vault.Open(sealed, "campaign-source:"+ws+":"+id)
		if err != nil {
			return nil, 0, err
		}
		token = string(b)
	}
	fetch := fetchSource
	if s.sourceFetcher != nil {
		fetch = s.sourceFetcher
	}
	values, err := fetch(ctx, raw, token)
	return values, revision, err
}
func (s Service) registerSources(m *http.ServeMux) {
	p := "/v1/tenants/{tenant}/workspaces/{workspace}/campaign-data-sources"
	for method, action := range map[string]string{"GET " + p: "list", "POST " + p: "create", "PUT " + p + "/{source}": "update", "DELETE " + p + "/{source}": "delete"} {
		m.HandleFunc(method, func(w http.ResponseWriter, r *http.Request) { s.sourceHTTP(w, r, action) })
	}
}
func (s Service) sourceHTTP(w http.ResponseWriter, r *http.Request, action string) {
	tenant, ws, id := r.PathValue("tenant"), r.PathValue("workspace"), r.PathValue("source")
	if !validID(tenant) || !validID(ws) || (action != "list" && action != "create" && !validID(id)) {
		http.NotFound(w, r)
		return
	}
	permission := "providers:read"
	if action != "list" {
		permission = "providers:manage"
	}
	db, release, err := s.Access.Acquire(r, tenant, ws, permission, action != "list")
	if err != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	defer release()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	fail := func() { http.Error(w, "data source operation failed", 500) }
	if action == "list" {
		rows, err := db.Query(r.Context(), "SELECT id,name,url,bearer_secret IS NOT NULL,revision FROM campaign_data_sources ORDER BY name,id LIMIT 100")
		if err != nil {
			fail()
			return
		}
		defer rows.Close()
		items := []DataSource{}
		for rows.Next() {
			var v DataSource
			if rows.Scan(&v.ID, &v.Name, &v.URL, &v.HasBearer, &v.Revision) != nil {
				fail()
				return
			}
			items = append(items, v)
		}
		if rows.Err() != nil {
			fail()
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
		return
	}
	if action == "delete" {
		tag, err := db.Exec(r.Context(), "DELETE FROM campaign_data_sources WHERE id=$1", id)
		if err != nil {
			fail()
			return
		}
		if tag.RowsAffected() == 0 {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(204)
		return
	}
	var in DataSourceInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || dec.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "invalid source", 400)
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	_, valid := sourceURL(in.URL)
	if !valid || in.Name == "" || len(in.Name) > 120 || strings.ContainsAny(in.Name, "\r\n") || in.Bearer != nil && (len(*in.Bearer) > 4096 || strings.ContainsAny(*in.Bearer, "\r\n")) {
		http.Error(w, "invalid source", 400)
		return
	}
	if action == "create" {
		id = googleuuid.NewString()
	}
	tx, err := db.Begin(r.Context())
	if err != nil {
		fail()
		return
	}
	defer tx.Rollback(context.Background())
	var sealed []byte
	if action == "update" {
		var oldURL string
		err = tx.QueryRow(r.Context(), "SELECT url,bearer_secret FROM campaign_data_sources WHERE id=$1 FOR UPDATE", id).Scan(&oldURL, &sealed)
		if errors.Is(err, pgx.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			fail()
			return
		}
		if oldURL != in.URL && len(sealed) > 0 && in.Bearer == nil {
			http.Error(w, "new credential or explicit clearing required", 409)
			return
		}
	}
	if in.Bearer != nil {
		sealed = nil
		if *in.Bearer != "" {
			sealed, err = s.Vault.Seal([]byte(*in.Bearer), "campaign-source:"+ws+":"+id)
			if err != nil {
				fail()
				return
			}
		}
	}
	var out DataSource
	if action == "create" {
		err = tx.QueryRow(r.Context(), `INSERT INTO campaign_data_sources(id,name,url,bearer_secret) VALUES($1,$2,$3,$4)
   RETURNING id,name,url,bearer_secret IS NOT NULL,revision`, id, in.Name, in.URL, sealed).Scan(&out.ID, &out.Name, &out.URL, &out.HasBearer, &out.Revision)
	} else {
		err = tx.QueryRow(r.Context(), `UPDATE campaign_data_sources SET name=$2,url=$3,bearer_secret=$4,revision=revision+1,updated_at=now() WHERE id=$1
   RETURNING id,name,url,bearer_secret IS NOT NULL,revision`, id, in.Name, in.URL, sealed).Scan(&out.ID, &out.Name, &out.URL, &out.HasBearer, &out.Revision)
	}
	if err != nil || tx.Commit(r.Context()) != nil {
		fail()
		return
	}
	if action == "create" {
		w.WriteHeader(201)
	}
	_ = json.NewEncoder(w).Encode(out)
}

// A deterministic sample for template validation; actual values are resolved
// from the frozen source per recipient at materialization.
func applySampleSource(vars map[string]string, values map[string]map[string]string) {
	ids := make([]string, 0, len(values))
	for id := range values {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) == 0 {
		return
	}
	for k, v := range values[ids[0]] {
		vars[k] = v
	}
}
