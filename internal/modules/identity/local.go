package identity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/mail"
	"strings"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

const localIssuer = "urn:flenoq:local"

// A fixed dummy hash keeps unknown-account verification comparable to a real login.
const dummyPasswordHash = "$2a$12$0Pu1u1.qRES7uK06a/SlwOFiHB4a8vXJNomiPsgA34NWPzHQZciiG"

// EnsureBootstrap creates a single installation-wide token, shared by replicas.
// It returns the token only while the installation has no tenant.
func (s *Service) EnsureBootstrap(ctx context.Context) (string, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(68423109)"); err != nil {
		return "", err
	}
	var exists bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM tenants)").Scan(&exists); err != nil {
		return "", err
	}
	if exists {
		if _, err = tx.Exec(ctx, "UPDATE installation_bootstrap SET consumed_at=now(),token_sealed=$1 WHERE singleton AND consumed_at IS NULL", []byte{}); err != nil {
			return "", err
		}
		return "", tx.Commit(ctx)
	}
	var sealed []byte
	var consumed bool
	err = tx.QueryRow(ctx, "SELECT token_sealed,consumed_at IS NOT NULL FROM installation_bootstrap WHERE singleton").Scan(&sealed, &consumed)
	if errors.Is(err, pgx.ErrNoRows) {
		token, err := random()
		if err != nil {
			return "", err
		}
		sealed, err = s.vault.Seal([]byte(token), "installation-bootstrap")
		if err != nil {
			return "", err
		}
		if _, err = tx.Exec(ctx, "INSERT INTO installation_bootstrap(singleton,token_hash,token_sealed) VALUES(true,$1,$2)", hash(token), sealed); err != nil {
			return "", err
		}
		return token, tx.Commit(ctx)
	}
	if err != nil {
		return "", err
	}
	if consumed {
		return "", tx.Commit(ctx)
	}
	token, err := s.vault.Open(sealed, "installation-bootstrap")
	if err != nil {
		return "", err
	}
	return string(token), tx.Commit(ctx)
}

func (s *Service) SetOrigin(origin string) { s.origin = origin }

func (s *Service) sameOrigin(r *http.Request) bool {
	return s.origin != "" && r.Header.Get("Origin") == s.origin
}

func (s *Service) registerLocal(m *http.ServeMux) {
	m.HandleFunc("GET /auth/options", s.setupOptions)
	m.HandleFunc("POST /auth/bootstrap/token", s.setupToken)
	m.HandleFunc("POST /auth/bootstrap/owner", s.setupOwner)
	m.HandleFunc("POST /auth/bootstrap/tenant", s.setupTenant)
	m.HandleFunc("POST /auth/bootstrap/finish", s.setupFinish)
	m.HandleFunc("POST /auth/local", s.localLogin)
	m.HandleFunc("POST /auth/password", s.changePassword)
	m.HandleFunc("POST /auth/password/forgot", s.forgotPassword)
	m.HandleFunc("POST /auth/password/reset", s.resetPassword)
	s.registerMFA(m)
	m.HandleFunc("POST /auth/link/oidc", func(w http.ResponseWriter, r *http.Request) {
		user, err := s.User(r, true)
		if err != nil || !s.sameOrigin(r) || s.verifier == nil {
			fail(w)
			return
		}
		var b struct {
			Password string `json:"password"`
		}
		if !decodeBody(w, r, &b) || len(b.Password) > 72 ||
			!s.attempt(r.Context(), "link:"+user, 10) {
			fail(w)
			return
		}
		var password []byte
		if err = s.db.QueryRow(r.Context(), "SELECT password_hash FROM local_credentials WHERE user_id=$1", user).Scan(&password); err != nil ||
			bcrypt.CompareHashAndPassword(password, []byte(b.Password)) != nil {
			fail(w)
			return
		}
		s.startOIDC(w, r, user)
	})
}

func (s *Service) changePassword(w http.ResponseWriter, r *http.Request) {
	user, err := s.User(r, true)
	if err != nil || !s.sameOrigin(r) {
		fail(w)
		return
	}
	var b struct {
		Current  string `json:"current"`
		Password string `json:"password"`
	}
	if !decodeBody(w, r, &b) || !validPassword(b.Password) || len(b.Current) > 72 ||
		!s.attempt(r.Context(), "password:"+user, 10) {
		fail(w)
		return
	}
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		fail(w)
		return
	}
	defer tx.Rollback(ctx)
	var old []byte
	if err = tx.QueryRow(ctx, "SELECT password_hash FROM local_credentials WHERE user_id=$1 FOR UPDATE", user).Scan(&old); err != nil ||
		bcrypt.CompareHashAndPassword(old, []byte(b.Current)) != nil {
		fail(w)
		return
	}
	password, err := bcrypt.GenerateFromPassword([]byte(b.Password), 12)
	if err != nil {
		fail(w)
		return
	}
	if _, err = tx.Exec(ctx, "UPDATE local_credentials SET password_hash=$1 WHERE user_id=$2", password, user); err != nil {
		fail(w)
		return
	}
	session, _ := r.Cookie("__Host-flenoq-session")
	if _, err = tx.Exec(ctx, "UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND token_hash<>$2 AND revoked_at IS NULL", user, hash(session.Value)); err != nil {
		fail(w)
		return
	}
	if _, err = tx.Exec(ctx, "DELETE FROM password_reset_tokens WHERE user_id=$1", user); err != nil {
		fail(w)
		return
	}
	if err = tx.Commit(ctx); err != nil {
		fail(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func normalizedEmail(raw string) string {
	email := strings.ToLower(strings.TrimSpace(raw))
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email || len(email) > 254 {
		return ""
	}
	return email
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	d.DisallowUnknownFields()
	return d.Decode(v) == nil
}

func validPassword(p string) bool { return len(p) >= 12 && len(p) <= 72 }

// CreateLocalUser creates a new credential in the caller's authorized transaction.
// Existing email addresses are never linked or overwritten.
func CreateLocalUser(ctx context.Context, tx pgx.Tx, rawEmail, password string) (string, error) {
	email := normalizedEmail(rawEmail)
	if email == "" || !validPassword(password) {
		return "", errors.New("invalid credentials")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return "", err
	}
	var user string
	if err = tx.QueryRow(ctx, "INSERT INTO users(issuer,subject) VALUES($1,$2) RETURNING id", localIssuer, email).Scan(&user); err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx, "INSERT INTO local_credentials(user_id,email,password_hash) VALUES($1,$2,$3)", user, email, hash)
	return user, err
}

// A shared database throttle also applies across API replicas.
func (s *Service) attempt(ctx context.Context, key string, limit int) bool {
	var n int
	err := s.db.QueryRow(ctx, `INSERT INTO login_attempts(key_hash,window_start,attempts) VALUES($1,now(),1)
 ON CONFLICT(key_hash) DO UPDATE SET attempts=CASE WHEN login_attempts.window_start < now()-interval '10 minutes'
 THEN 1 ELSE least(login_attempts.attempts+1,1000000) END,
 window_start=CASE WHEN login_attempts.window_start < now()-interval '10 minutes' THEN now() ELSE login_attempts.window_start END
 RETURNING attempts`, hash(key)).Scan(&n)
	return err == nil && n <= limit
}

func (s *Service) localLogin(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if !s.sameOrigin(r) || !decodeBody(w, r, &b) {
		fail(w)
		return
	}
	email := normalizedEmail(b.Email)
	if !s.attempt(r.Context(), "login-global", 200) || !s.attempt(r.Context(), "login:"+email, 10) {
		http.Error(w, "try again later", 429)
		return
	}
	// Serialize password login with MFA enrollment so a login cannot issue
	// an unprotected session after enrollment has revoked old sessions.
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		fail(w)
		return
	}
	defer tx.Rollback(context.Background())
	var user string
	var password []byte
	err = tx.QueryRow(ctx, "SELECT user_id,password_hash FROM local_credentials WHERE email=$1 FOR SHARE", email).Scan(&user, &password)
	if err != nil {
		password = []byte(dummyPasswordHash)
	}
	valid := bcrypt.CompareHashAndPassword(password, []byte(b.Password)) == nil
	if err != nil || len(b.Password) > 72 || !valid {
		fail(w)
		return
	}
	_, _ = s.db.Exec(r.Context(), "DELETE FROM login_attempts WHERE key_hash=$1", hash("login:"+email))
	var enabled bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM local_mfa WHERE user_id=$1 AND enabled)", user).Scan(&enabled); err != nil {
		fail(w)
		return
	}
	if enabled {
		s.startMFAChallenge(w, r, user)
		return
	}
	s.issueSession(w, r, user)
}

// Link only after authenticating the existing session; never match by email.
func (s *Service) resolveOIDC(ctx context.Context, issuer, subject string, link *string) (string, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 68423110))", issuer+"\x1f"+subject); err != nil {
		return "", err
	}
	var user string
	err = tx.QueryRow(ctx, "SELECT user_id FROM oidc_identities WHERE issuer=$1 AND subject=$2", issuer, subject).Scan(&user)
	if err == nil {
		if link != nil && user != *link {
			return "", errors.New("identity already linked")
		}
		return user, tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	if link != nil {
		user = *link
	} else if err = tx.QueryRow(ctx, "INSERT INTO users(issuer,subject) VALUES($1,$2) RETURNING id", issuer, subject).Scan(&user); err != nil {
		return "", err
	}
	if _, err = tx.Exec(ctx, "INSERT INTO oidc_identities(issuer,subject,user_id) VALUES($1,$2,$3)", issuer, subject, user); err != nil {
		return "", err
	}
	return user, tx.Commit(ctx)
}
