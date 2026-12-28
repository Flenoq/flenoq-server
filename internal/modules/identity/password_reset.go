package identity

import (
	"context"
	"net/http"

	"github.com/Flenoq/flenoq-server/internal/platform/systemmail"
	"golang.org/x/crypto/bcrypt"
)

func (s *Service) SetSystemMail(mail *systemmail.Service) { s.systemMail = mail }

func (s *Service) forgotPassword(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.sameOrigin(r) {
		fail(w)
		return
	}
	if s.systemMail == nil {
		http.Error(w, "system mail unavailable", 503)
		return
	}
	var b struct {
		Email string `json:"email"`
	}
	if !decodeBody(w, r, &b) {
		return
	}
	// Do not disclose whether the address exists or whether a request was throttled.
	email := normalizedEmail(b.Email)
	defer w.WriteHeader(http.StatusAccepted)
	ctx := r.Context()
	if !s.attempt(ctx, "reset-global", 200) || !s.attempt(ctx, "reset:"+email, 5) || email == "" {
		return
	}
	tx, e := s.db.Begin(ctx)
	if e != nil {
		return
	}
	defer tx.Rollback(context.Background())
	var user string
	if tx.QueryRow(ctx, "SELECT user_id FROM local_credentials WHERE email=$1 FOR UPDATE", email).Scan(&user) != nil {
		return
	}
	token, e := random()
	if e != nil {
		return
	}
	if _, e = tx.Exec(ctx, "DELETE FROM password_reset_tokens WHERE user_id=$1", user); e != nil {
		return
	}
	if _, e = tx.Exec(ctx, "INSERT INTO password_reset_tokens(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '30 minutes')", hash(token), user); e != nil {
		return
	}
	if e = s.systemMail.EnqueueTemplate(ctx, tx, email, systemmail.PasswordReset, token); e != nil {
		return
	}
	_ = tx.Commit(ctx)
}

func (s *Service) resetPassword(w http.ResponseWriter, r *http.Request) {
	if !s.sameOrigin(r) {
		fail(w)
		return
	}
	var b struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if !decodeBody(w, r, &b) || len(b.Token) != 43 || !validPassword(b.Password) {
		fail(w)
		return
	}
	ctx := r.Context()
	if !s.attempt(ctx, "reset-verify-global", 200) || !s.attempt(ctx, "reset-verify:"+b.Token, 10) {
		http.Error(w, "try again later", 429)
		return
	}
	tx, e := s.db.Begin(ctx)
	if e != nil {
		fail(w)
		return
	}
	defer tx.Rollback(context.Background())
	var user string
	// Lock the credential first, matching the request and login paths.
	e = tx.QueryRow(ctx, `SELECT c.user_id FROM local_credentials c JOIN password_reset_tokens t ON t.user_id=c.user_id
 WHERE t.token_hash=$1 AND t.expires_at>now() FOR UPDATE OF c,t`, hash(b.Token)).Scan(&user)
	if e != nil {
		fail(w)
		return
	}
	password, e := bcrypt.GenerateFromPassword([]byte(b.Password), 12)
	if e != nil {
		fail(w)
		return
	}
	if _, e = tx.Exec(ctx, "UPDATE local_credentials SET password_hash=$1 WHERE user_id=$2", password, user); e != nil {
		fail(w)
		return
	}
	for _, q := range []string{
		"DELETE FROM password_reset_tokens WHERE user_id=$1",
		"UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL",
		"UPDATE mcp_oauth_grants SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL",
	} {
		if _, e = tx.Exec(ctx, q, user); e != nil {
			fail(w)
			return
		}
	}
	if _, e = tx.Exec(ctx, "INSERT INTO administrative_audit(action,resource_id,actor_id) VALUES('local-password-reset',$1,$1)", user); e != nil || tx.Commit(ctx) != nil {
		fail(w)
		return
	}
	// MFA is deliberately preserved. A subsequent login still requires it.
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
