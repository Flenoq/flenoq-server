package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func totpCode(secret []byte, step int64) string {
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(counter[:])
	digest := mac.Sum(nil)
	offset := digest[len(digest)-1] & 15
	n := binary.BigEndian.Uint32(digest[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1000000)
}

func verifyTOTP(secret []byte, code string, last int64, now time.Time) (int64, bool) {
	if len(code) != 6 {
		return 0, false
	}
	step := now.Unix() / 30
	for _, n := range []int64{step, step - 1, step + 1} {
		if n > last && subtle.ConstantTimeCompare([]byte(totpCode(secret, n)), []byte(code)) == 1 {
			return n, true
		}
	}
	return 0, false
}

func (s *Service) registerMFA(m *http.ServeMux) {
	m.HandleFunc("GET /auth/mfa", s.mfaStatus)
	m.HandleFunc("POST /auth/mfa/enroll", s.mfaEnroll)
	m.HandleFunc("POST /auth/mfa/confirm", s.mfaConfirm)
	m.HandleFunc("POST /auth/mfa/disable", s.mfaDisable)
	m.HandleFunc("POST /auth/mfa/verify", s.mfaVerify)
}

func (s *Service) mfaStatus(w http.ResponseWriter, r *http.Request) {
	user, err := s.User(r, false)
	if err != nil {
		fail(w)
		return
	}
	var local, enabled bool
	err = s.db.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM local_credentials WHERE user_id=$1),
 EXISTS(SELECT 1 FROM local_mfa WHERE user_id=$1 AND enabled)`, user).Scan(&local, &enabled)
	if err != nil {
		fail(w)
		return
	}
	writeJSON(w, map[string]bool{"local": local, "enabled": enabled})
}

// All changes require a human session, same-origin and CSRF protection.
func (s *Service) mfaActor(w http.ResponseWriter, r *http.Request) (string, bool) {
	user, err := s.User(r, true)
	if err != nil || !s.sameOrigin(r) || !s.attempt(r.Context(), "mfa-admin:"+user, 10) {
		fail(w)
		return "", false
	}
	return user, true
}

func (s *Service) mfaEnroll(w http.ResponseWriter, r *http.Request) {
	user, ok := s.mfaActor(w, r)
	if !ok {
		return
	}
	var b struct {
		Password string `json:"password"`
	}
	if !decodeBody(w, r, &b) || len(b.Password) > 72 {
		fail(w)
		return
	}
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		fail(w)
		return
	}
	defer tx.Rollback(context.Background())
	var password []byte
	var email string
	if tx.QueryRow(ctx, "SELECT password_hash,email FROM local_credentials WHERE user_id=$1 FOR UPDATE", user).Scan(&password, &email) != nil || bcrypt.CompareHashAndPassword(password, []byte(b.Password)) != nil {
		fail(w)
		return
	}
	secret := make([]byte, 20)
	if _, err = rand.Read(secret); err != nil {
		fail(w)
		return
	}
	sealed, err := s.vault.Seal(secret, "local-mfa:"+user)
	if err != nil {
		fail(w)
		return
	}
	tag, err := tx.Exec(ctx, `INSERT INTO local_mfa(user_id,secret_sealed,expires_at) VALUES($1,$2,now()+interval '10 minutes')
 ON CONFLICT(user_id) DO UPDATE SET secret_sealed=excluded.secret_sealed,expires_at=excluded.expires_at,last_step=-1
 WHERE NOT local_mfa.enabled`, user, sealed)
	if err != nil || tag.RowsAffected() != 1 || tx.Commit(ctx) != nil {
		fail(w)
		return
	}
	key := totpEncoding.EncodeToString(secret)
	u := url.URL{Scheme: "otpauth", Host: "totp", Path: "/Flenoq:" + email}
	q := url.Values{}
	q.Set("secret", key)
	q.Set("issuer", "Flenoq")
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	u.RawQuery = q.Encode()
	writeJSON(w, map[string]string{"secret": key, "uri": u.String()})
}

func (s *Service) mfaConfirm(w http.ResponseWriter, r *http.Request) {
	user, ok := s.mfaActor(w, r)
	if !ok {
		return
	}
	var b struct {
		Code string `json:"code"`
	}
	if !decodeBody(w, r, &b) {
		fail(w)
		return
	}
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		fail(w)
		return
	}
	defer tx.Rollback(context.Background())
	// Match localLogin's credential lock before enabling the factor.
	var locked string
	if tx.QueryRow(ctx, "SELECT user_id FROM local_credentials WHERE user_id=$1 FOR UPDATE", user).Scan(&locked) != nil {
		fail(w)
		return
	}
	var sealed []byte
	if tx.QueryRow(ctx, "SELECT secret_sealed FROM local_mfa WHERE user_id=$1 AND NOT enabled AND expires_at>now() FOR UPDATE", user).Scan(&sealed) != nil {
		fail(w)
		return
	}
	secret, err := s.vault.Open(sealed, "local-mfa:"+user)
	if err != nil {
		fail(w)
		return
	}
	step, valid := verifyTOTP(secret, b.Code, -1, time.Now())
	if !valid {
		fail(w)
		return
	}
	codes := make([]string, 0, 10)
	for i := 0; i < 10; i++ {
		code, e := random()
		if e != nil {
			fail(w)
			return
		}
		if _, e = tx.Exec(ctx, "INSERT INTO local_mfa_recovery(user_id,code_hash) VALUES($1,$2)", user, hash(code)); e != nil {
			fail(w)
			return
		}
		codes = append(codes, code)
	}
	if _, err = tx.Exec(ctx, "UPDATE local_mfa SET enabled=true,expires_at=NULL,last_step=$2 WHERE user_id=$1", user, step); err != nil || !revokeOtherSessions(ctx, tx, r, user, "local-mfa-enabled") || tx.Commit(ctx) != nil {
		fail(w)
		return
	}
	writeJSON(w, map[string]any{"recovery_codes": codes})
}

// Changing MFA invalidates other sessions and delegated grants, including
// credentials created before the second factor was enrolled.
func revokeOtherSessions(ctx context.Context, tx pgx.Tx, r *http.Request, user, action string) bool {
	session, err := r.Cookie("__Host-flenoq-session")
	if err != nil {
		return false
	}
	if _, err = tx.Exec(ctx, "UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND token_hash<>$2 AND revoked_at IS NULL", user, hash(session.Value)); err != nil {
		return false
	}
	if _, err = tx.Exec(ctx, "UPDATE mcp_oauth_grants SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL", user); err != nil {
		return false
	}
	_, err = tx.Exec(ctx, "INSERT INTO administrative_audit(action,resource_id,actor_id) VALUES($1,$2,$2)", action, user)
	return err == nil
}

// consumeFactor runs under the row lock. Recovery codes and TOTP time steps
// are consumed transactionally, including across simultaneous API replicas.
func (s *Service) consumeFactor(ctx context.Context, tx pgx.Tx, user, code string) bool {
	var sealed []byte
	var last int64
	if tx.QueryRow(ctx, "SELECT secret_sealed,last_step FROM local_mfa WHERE user_id=$1 AND enabled FOR UPDATE", user).Scan(&sealed, &last) != nil {
		return false
	}
	secret, err := s.vault.Open(sealed, "local-mfa:"+user)
	if err != nil {
		return false
	}
	if step, ok := verifyTOTP(secret, code, last, time.Now()); ok {
		_, err = tx.Exec(ctx, "UPDATE local_mfa SET last_step=$2 WHERE user_id=$1", user, step)
		return err == nil
	}
	if len(code) != 43 {
		return false
	}
	tag, err := tx.Exec(ctx, "DELETE FROM local_mfa_recovery WHERE user_id=$1 AND code_hash=$2", user, hash(code))
	return err == nil && tag.RowsAffected() == 1
}

func (s *Service) mfaDisable(w http.ResponseWriter, r *http.Request) {
	user, ok := s.mfaActor(w, r)
	if !ok {
		return
	}
	var b struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !decodeBody(w, r, &b) || len(b.Password) > 72 {
		fail(w)
		return
	}
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		fail(w)
		return
	}
	defer tx.Rollback(context.Background())
	var password []byte
	if tx.QueryRow(ctx, "SELECT password_hash FROM local_credentials WHERE user_id=$1 FOR UPDATE", user).Scan(&password) != nil || bcrypt.CompareHashAndPassword(password, []byte(b.Password)) != nil || !s.consumeFactor(ctx, tx, user, b.Code) {
		fail(w)
		return
	}
	if _, err = tx.Exec(ctx, "DELETE FROM local_mfa WHERE user_id=$1", user); err != nil || !revokeOtherSessions(ctx, tx, r, user, "local-mfa-disabled") || tx.Commit(ctx) != nil {
		fail(w)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) startMFAChallenge(w http.ResponseWriter, r *http.Request, user string) {
	token, err := random()
	if err != nil {
		fail(w)
		return
	}
	_, _ = s.db.Exec(r.Context(), "DELETE FROM local_mfa_challenges WHERE expires_at<=now()")
	tag, err := s.db.Exec(r.Context(), `INSERT INTO local_mfa_challenges(token_hash,user_id,expires_at)
 SELECT $1,user_id,now()+interval '5 minutes' FROM local_mfa WHERE user_id=$2 AND enabled`, hash(token), user)
	if err != nil || tag.RowsAffected() != 1 {
		fail(w)
		return
	}
	cookie(w, "__Host-flenoq-mfa", token, 300, true)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{"mfa_required":true}`))
}

func (s *Service) mfaVerify(w http.ResponseWriter, r *http.Request) {
	if !s.sameOrigin(r) {
		fail(w)
		return
	}
	c, err := r.Cookie("__Host-flenoq-mfa")
	if err != nil || len(c.Value) != 43 {
		fail(w)
		return
	}
	var b struct {
		Code string `json:"code"`
	}
	if !decodeBody(w, r, &b) {
		fail(w)
		return
	}
	ctx := r.Context()
	// Rate limit per challenge and globally, shared across replicas.
	if !s.attempt(ctx, "mfa-verify-global", 200) || !s.attempt(ctx, "mfa-challenge:"+c.Value, 5) {
		http.Error(w, "try again later", 429)
		return
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		fail(w)
		return
	}
	defer tx.Rollback(context.Background())
	var user string
	if tx.QueryRow(ctx, "SELECT user_id FROM local_mfa_challenges WHERE token_hash=$1 AND expires_at>now() FOR UPDATE", hash(c.Value)).Scan(&user) != nil || !s.consumeFactor(ctx, tx, user, b.Code) {
		fail(w)
		return
	}
	if _, err = tx.Exec(ctx, "DELETE FROM local_mfa_challenges WHERE token_hash=$1", hash(c.Value)); err != nil || tx.Commit(ctx) != nil {
		fail(w)
		return
	}
	cookie(w, "__Host-flenoq-mfa", "", -1, true)
	s.issueSession(w, r, user)
}
