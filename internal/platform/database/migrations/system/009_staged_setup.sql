ALTER TABLE installation_bootstrap
 ADD COLUMN owner_user_id uuid REFERENCES users(id),
 ADD COLUMN initial_tenant_id uuid REFERENCES tenants(id),
 ADD COLUMN completed_at timestamptz;
-- Existing installations must never enter the setup wizard.
UPDATE installation_bootstrap SET completed_at=consumed_at WHERE consumed_at IS NOT NULL;
CREATE TABLE bootstrap_sessions (
 token_hash bytea PRIMARY KEY,
 expires_at timestamptz NOT NULL
);
