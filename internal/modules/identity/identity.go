package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/Flenoq/flenoq-server/internal/platform/secrets"
	"github.com/Flenoq/flenoq-server/internal/platform/systemmail"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/oauth2"
)

type Service struct {
	db         *pgxpool.Pool
	vault      *secrets.Vault
	oauth      oauth2.Config
	verifier   *oidc.IDTokenVerifier
	origin     string
	roleClaim  string
	mappings   []roleMapping
	systemMail *systemmail.Service
}

func NewLocal(db *pgxpool.Pool, vault *secrets.Vault, origin string) *Service {
	return &Service{db: db, vault: vault, origin: origin}
}

func New(ctx context.Context, db *pgxpool.Pool, vault *secrets.Vault, issuer, clientID, clientSecret, redirect string) (*Service, error) {
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, errors.New("OIDC discovery failed")
	}
	return &Service{db: db, vault: vault, oauth: oauth2.Config{ClientID: clientID, ClientSecret: clientSecret, RedirectURL: redirect, Endpoint: provider.Endpoint(), Scopes: []string{oidc.ScopeOpenID}}, verifier: provider.Verifier(&oidc.Config{ClientID: clientID})}, nil
}

func random() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func hash(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }
func cookie(w http.ResponseWriter, name, value string, age int, httpOnly bool) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: httpOnly, SameSite: http.SameSiteLaxMode, MaxAge: age})
}
func fail(w http.ResponseWriter) { http.Error(w, "authentication failed", http.StatusUnauthorized) }

func (s *Service) Register(mux *http.ServeMux) {
	s.registerLocal(mux)
	mux.HandleFunc("GET /auth/login", s.login)
	mux.HandleFunc("GET /auth/callback", s.callback)
	mux.HandleFunc("POST /auth/logout", s.logout)
	mux.HandleFunc("GET /v1/me", func(w http.ResponseWriter, r *http.Request) {
		user, err := s.User(r, false)
		if err != nil {
			fail(w)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		var local bool
		if err := s.db.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM local_credentials WHERE user_id=$1)", user).Scan(&local); err != nil {
			fail(w)
			return
		}
		out := map[string]any{"id": user, "local": local}
		var email string
		err = s.db.QueryRow(r.Context(), "SELECT email FROM local_credentials WHERE user_id=$1", user).Scan(&email)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			fail(w)
			return
		}
		if email != "" {
			out["email"] = email
		}
		_ = json.NewEncoder(w).Encode(out)
	})
}

func (s *Service) login(w http.ResponseWriter, r *http.Request) {
	if s.verifier == nil {
		http.Error(w, "OIDC not configured", http.StatusNotFound)
		return
	}
	s.startOIDC(w, r, "")
}

func (s *Service) startOIDC(w http.ResponseWriter, r *http.Request, linkUser string) {
	_, _ = s.db.Exec(r.Context(), "DELETE FROM oidc_flows WHERE expires_at<=now()")
	state, e := random()
	if e != nil {
		fail(w)
		return
	}
	browser, e := random()
	if e != nil {
		fail(w)
		return
	}
	nonce, e := random()
	if e != nil {
		fail(w)
		return
	}
	verifier := oauth2.GenerateVerifier()
	sealed, e := s.vault.Seal([]byte(verifier), "oidc:"+state)
	if e != nil {
		fail(w)
		return
	}
	var link any
	if linkUser != "" {
		link = linkUser
	}
	_, e = s.db.Exec(r.Context(), "INSERT INTO oidc_flows(state_hash,browser_hash,nonce,verifier,expires_at,link_user_id) VALUES($1,$2,$3,$4,now()+interval '10 minutes',$5)", hash(state), hash(browser), nonce, sealed, link)
	if e != nil {
		fail(w)
		return
	}
	cookie(w, "__Host-flenoq-flow", browser, 600, true)
	target := s.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
	if linkUser != "" {
		writeJSON(w, map[string]string{"url": target})
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *Service) callback(w http.ResponseWriter, r *http.Request) {
	if s.verifier == nil {
		fail(w)
		return
	}
	state := r.URL.Query().Get("state")
	browser, e := r.Cookie("__Host-flenoq-flow")
	if e != nil || state == "" || r.URL.Query().Get("code") == "" {
		fail(w)
		return
	}
	var nonce string
	var sealed []byte
	var linkUser *string
	e = s.db.QueryRow(r.Context(), "DELETE FROM oidc_flows WHERE state_hash=$1 AND browser_hash=$2 AND expires_at>now() RETURNING nonce,verifier,link_user_id::text", hash(state), hash(browser.Value)).Scan(&nonce, &sealed, &linkUser)
	if e != nil {
		fail(w)
		return
	}
	cookie(w, "__Host-flenoq-flow", "", -1, true)
	verifier, e := s.vault.Open(sealed, "oidc:"+state)
	if e != nil {
		fail(w)
		return
	}
	token, e := s.oauth.Exchange(r.Context(), r.URL.Query().Get("code"), oauth2.VerifierOption(string(verifier)))
	if e != nil {
		fail(w)
		return
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		fail(w)
		return
	}
	id, e := s.verifier.Verify(r.Context(), raw)
	if e != nil || id.Nonce != nonce || id.Subject == "" {
		fail(w)
		return
	}
	if linkUser != nil {
		current, err := s.User(r, false)
		if err != nil || current != *linkUser {
			fail(w)
			return
		}
	}
	user, e := s.resolveOIDC(r.Context(), id.Issuer, id.Subject, linkUser)
	if e != nil {
		fail(w)
		return
	}
	if e = s.syncRoles(r.Context(), id, user); e != nil {
		fail(w)
		return
	}
	s.issueSession(w, r, user)
}

var mcpReturnPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

func (s *Service) issueSession(w http.ResponseWriter, r *http.Request, user string) {
	session, e := random()
	if e != nil {
		fail(w)
		return
	}
	csrf, e := random()
	if e != nil {
		fail(w)
		return
	}
	_, e = s.db.Exec(r.Context(), "INSERT INTO sessions(token_hash,user_id,csrf_hash,expires_at) VALUES($1,$2,$3,now()+interval '8 hours')", hash(session), user, hash(csrf))
	if e != nil {
		fail(w)
		return
	}
	cookie(w, "__Host-flenoq-session", session, 28800, true)
	cookie(w, "__Host-flenoq-csrf", csrf, 28800, false)
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == "/auth/callback" && s.origin != "" && strings.Contains(r.Header.Get("Accept"), "text/html") {
		target := "/"
		if c, err := r.Cookie("__Host-flenoq-mcp-return"); err == nil && mcpReturnPattern.MatchString(c.Value) {
			target = "/oauth/consent?request=" + c.Value
			cookie(w, "__Host-flenoq-mcp-return", "", -1, true)
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// User validates a server-side session and requires CSRF protection for mutations.
func (s *Service) User(r *http.Request, mutate bool) (string, error) {
	c, e := r.Cookie("__Host-flenoq-session")
	if e != nil {
		return "", errors.New("unauthorized")
	}
	var user string
	var csrf []byte
	e = s.db.QueryRow(r.Context(), "SELECT user_id,csrf_hash FROM sessions WHERE token_hash=$1 AND expires_at>now() AND revoked_at IS NULL", hash(c.Value)).Scan(&user, &csrf)
	if e != nil {
		return "", errors.New("unauthorized")
	}
	if mutate {
		h := r.Header.Get("X-CSRF-Token")
		if h == "" || subtle.ConstantTimeCompare(hash(h), csrf) != 1 {
			return "", errors.New("invalid csrf")
		}
	}
	return user, nil
}
func (s *Service) logout(w http.ResponseWriter, r *http.Request) {
	if _, e := s.User(r, true); e != nil {
		fail(w)
		return
	}
	c, _ := r.Cookie("__Host-flenoq-session")
	if _, e := s.db.Exec(r.Context(), "UPDATE sessions SET revoked_at=now() WHERE token_hash=$1", hash(c.Value)); e != nil {
		fail(w)
		return
	}
	cookie(w, "__Host-flenoq-session", "", -1, true)
	cookie(w, "__Host-flenoq-csrf", "", -1, false)
	w.WriteHeader(http.StatusNoContent)
}
