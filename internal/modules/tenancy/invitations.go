package tenancy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/Flenoq/flenoq-server/internal/platform/systemmail"
	"github.com/jackc/pgx/v5"
)

func (s *Service) invite(ctx context.Context, user, tenant, target, role string) (string, error) {
	if role != "admin" && role != "member" {
		return "", ErrDenied
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(context.Background())
	var id, actor string
	if err = tx.QueryRow(ctx, "SELECT id FROM tenants WHERE id=$1 FOR UPDATE", tenant).Scan(&id); err != nil {
		return "", ErrDenied
	}
	if err = tx.QueryRow(ctx, "SELECT role FROM tenant_memberships WHERE tenant_id=$1 AND user_id=$2", tenant, user).Scan(&actor); err != nil || (actor != "owner" && (actor != "admin" || role != "member")) {
		return "", ErrDenied
	}
	var exists bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM tenant_memberships WHERE tenant_id=$1 AND user_id=$2)", tenant, target).Scan(&exists); err != nil || exists {
		return "", ErrDenied
	}
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	hash := sha256.Sum256([]byte(token))
	if _, err = tx.Exec(ctx, `INSERT INTO tenant_invitations(token_hash,tenant_id,target_user_id,role,invited_by,expires_at)
 VALUES($1,$2,$3,$4,$5,now()+interval '24 hours')`, hash[:], tenant, target, role, user); err != nil {
		return "", err
	}
	if s.systemMail != nil {
		var email string
		err = tx.QueryRow(ctx, "SELECT email FROM local_credentials WHERE user_id=$1", target).Scan(&email)
		if err == nil {
			if err = s.systemMail.EnqueueTemplate(ctx, tx, email, systemmail.Invitation, token); err != nil {
				return "", err
			}
		} else if err != pgx.ErrNoRows {
			return "", err
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return "", err
	}
	return token, nil
}
func (s *Service) accept(ctx context.Context, user, token string) error {
	hash := sha256.Sum256([]byte(token))
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	var tenant, role, inviter string
	err = tx.QueryRow(ctx, `SELECT tenant_id,role,invited_by FROM tenant_invitations
 WHERE token_hash=$1 AND target_user_id=$2 AND expires_at>now() AND accepted_at IS NULL FOR UPDATE`, hash[:], user).Scan(&tenant, &role, &inviter)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return err
	}
	var id, actor string
	if err = tx.QueryRow(ctx, "SELECT id FROM tenants WHERE id=$1 FOR UPDATE", tenant).Scan(&id); err != nil {
		return ErrDenied
	}
	if err = tx.QueryRow(ctx, "SELECT role FROM tenant_memberships WHERE tenant_id=$1 AND user_id=$2", tenant, inviter).Scan(&actor); err != nil || (actor != "owner" && (actor != "admin" || role != "member")) {
		return ErrDenied
	}
	if _, err = tx.Exec(ctx, "INSERT INTO tenant_memberships(tenant_id,user_id,role) VALUES($1,$2,$3) ON CONFLICT DO NOTHING", tenant, user, role); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "UPDATE tenant_invitations SET accepted_at=now() WHERE token_hash=$1", hash[:]); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Service) inviteHTTP(w http.ResponseWriter, r *http.Request) {
	user, err := s.identity.User(r, true)
	if err != nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	var b struct {
		User string `json:"user_id"`
		Role string `json:"role"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(&b) != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	token, err := s.invite(r.Context(), user, r.PathValue("tenant"), b.User, b.Role)
	if err != nil {
		respondError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(201)
	_ = json.NewEncoder(w).Encode(map[string]string{"token": token})
}
func (s *Service) acceptHTTP(w http.ResponseWriter, r *http.Request) {
	user, err := s.identity.User(r, true)
	if err != nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	var b struct {
		Token string `json:"token"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(&b) != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	if err = s.accept(r.Context(), user, b.Token); err != nil {
		respondError(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Service) requestDeletion(w http.ResponseWriter, r *http.Request) {
	user, err := s.identity.User(r, true)
	if err != nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	tenant, ws := r.PathValue("tenant"), r.PathValue("workspace")
	var b struct {
		Confirm string `json:"confirm"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if d.Decode(&b) != nil || b.Confirm != ws {
		http.Error(w, "confirmation required", 400)
		return
	}
	tag, err := s.db.Exec(r.Context(), `UPDATE workspaces w SET state='deleting',deletion_after=now()+interval '30 days'
 WHERE tenant_id=$1 AND id=$2 AND state='disabled' AND EXISTS(SELECT 1 FROM workspace_memberships m
 WHERE m.tenant_id=w.tenant_id AND m.workspace_id=w.id AND m.user_id=$3 AND m.role='owner')`, tenant, ws, user)
	if err != nil {
		respondError(w, err)
		return
	}
	if tag.RowsAffected() != 1 {
		respondError(w, ErrDenied)
		return
	}
	w.WriteHeader(202)
}
