CREATE TABLE tenant_invitations (
 token_hash bytea PRIMARY KEY,
 tenant_id uuid NOT NULL REFERENCES tenants(id),
 target_user_id uuid NOT NULL REFERENCES users(id),
 role text NOT NULL CHECK (role IN ('admin','member')),
 invited_by uuid NOT NULL REFERENCES users(id),
 expires_at timestamptz NOT NULL,
 accepted_at timestamptz
);
ALTER TABLE workspaces ADD COLUMN deletion_after timestamptz;
