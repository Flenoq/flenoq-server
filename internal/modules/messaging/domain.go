package messaging

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/Flenoq/flenoq-server/internal/platform/publicdomain"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func validDomain(d string) bool { return publicdomain.Valid(d) }
func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "64:ff9b::/96", "2002::/16"} {
		if netip.MustParsePrefix(p).Contains(ip) {
			return false
		}
	}
	return true
}
func (s *Service) domainChallenge(w http.ResponseWriter, r *http.Request) {
	ws := r.PathValue("workspace")
	if r.Method != "GET" || !validProviderID(ws) {
		http.NotFound(w, r)
		return
	}
	if _, ok := verifyTrackingToken(s.Vault, ws, r.PathValue("token")); !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(204)
}
func (s *Service) SaveDomain(ctx context.Context, db *pgxpool.Pool, ws, domain string) (map[string]string, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if !validDomain(domain) {
		return nil, ErrDeliveryInput
	}
	token, _, e := trackingToken(s.Vault, ws)
	if e != nil {
		return nil, e
	}
	_, e = db.Exec(ctx, `INSERT INTO delivery_domain(singleton,domain,challenge) VALUES(true,$1,$2)
 ON CONFLICT(singleton) DO UPDATE SET domain=excluded.domain,challenge=excluded.challenge,verified_at=NULL`, domain, token)
	if e != nil {
		return nil, e
	}
	return map[string]string{"domain": domain, "dns_name": "_flenoq-tracking." + domain, "dns_value": "flenoq=" + token}, nil
}
func (s *Service) setDomain(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	var b struct {
		Domain string `json:"domain"`
	}
	if !decode(w, r, &b) {
		return
	}
	out, e := s.SaveDomain(r.Context(), db, ws, b.Domain)
	if e != nil {
		deliveryError(w, e)
		return
	}
	response(w, 200, out)
}
func verifyDomain(ctx context.Context, domain, token, ws string) error {
	if !validDomain(domain) {
		return errors.New("invalid domain")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	txt, e := net.DefaultResolver.LookupTXT(ctx, "_flenoq-tracking."+domain)
	if e != nil {
		return e
	}
	found := false
	for _, v := range txt {
		if v == "flenoq="+token {
			found = true
		}
	}
	if !found {
		return errors.New("missing DNS proof")
	}
	ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", domain)
	if e != nil || len(ips) == 0 {
		return errors.New("invalid DNS")
	}
	// Reject mixed private/public answers and pin the resolved IP for the TLS request.
	for _, ip := range ips {
		if !publicIP(ip) {
			return errors.New("non-public address")
		}
	}
	dialer := net.Dialer{Timeout: 4 * time.Second}
	tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), "443"))
		}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, e := http.NewRequestWithContext(ctx, "GET", "https://"+domain+"/.well-known/flenoq-tracking/"+ws+"/"+token, nil)
	if e != nil {
		return e
	}
	res, e := client.Do(req)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if res.StatusCode != 204 {
		return errors.New("domain not routed to Flenoq")
	}
	return nil
}
func VerifyDomain(ctx context.Context, db *pgxpool.Pool, ws string) error {
	var domain, token string
	if e := db.QueryRow(ctx, "SELECT domain,challenge FROM delivery_domain WHERE singleton").Scan(&domain, &token); e != nil {
		return e
	}
	if verifyDomain(ctx, domain, token, ws) != nil {
		return ErrDeliveryInput
	}
	tag, e := db.Exec(ctx, "UPDATE delivery_domain SET verified_at=now() WHERE singleton AND domain=$1 AND challenge=$2", domain, token)
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return ErrDeliveryInput
	}
	return nil
}
func (s *Service) verifyDomain(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, ws string) {
	if e := VerifyDomain(r.Context(), db, ws); e != nil {
		deliveryError(w, e)
		return
	}
	w.WriteHeader(204)
}
func DeleteDomain(ctx context.Context, db *pgxpool.Pool) error {
	_, e := db.Exec(ctx, "DELETE FROM delivery_domain WHERE singleton")
	return e
}
func (s *Service) deleteDomain(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	if e := DeleteDomain(r.Context(), db); e != nil {
		failed(w)
		return
	}
	w.WriteHeader(204)
}
func ReadDomain(ctx context.Context, db *pgxpool.Pool) (map[string]any, error) {
	var domain, token string
	var verified *time.Time
	e := db.QueryRow(ctx, "SELECT domain,challenge,verified_at FROM delivery_domain WHERE singleton").Scan(&domain, &token, &verified)
	if errors.Is(e, pgx.ErrNoRows) {
		return map[string]any{"domain": "", "verified_at": nil}, nil
	}
	if e != nil {
		return nil, e
	}
	return map[string]any{"domain": domain, "verified_at": verified, "dns_name": "_flenoq-tracking." + domain, "dns_value": "flenoq=" + token}, nil
}
func (s *Service) getDomain(w http.ResponseWriter, r *http.Request, db *pgxpool.Pool, _ string) {
	out, e := ReadDomain(r.Context(), db)
	if e != nil {
		failed(w)
		return
	}
	response(w, 200, out)
}
