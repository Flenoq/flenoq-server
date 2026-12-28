CREATE TABLE local_mfa (
 user_id uuid PRIMARY KEY REFERENCES local_credentials(user_id) ON DELETE CASCADE,
 secret_sealed bytea NOT NULL,
 enabled boolean NOT NULL DEFAULT false,
 expires_at timestamptz,
 last_step bigint NOT NULL DEFAULT -1
);
CREATE TABLE local_mfa_recovery (
 user_id uuid NOT NULL REFERENCES local_mfa(user_id) ON DELETE CASCADE,
 code_hash bytea NOT NULL,
 PRIMARY KEY(user_id,code_hash)
);
CREATE TABLE local_mfa_challenges (
 token_hash bytea PRIMARY KEY,
 user_id uuid NOT NULL REFERENCES local_mfa(user_id) ON DELETE CASCADE,
 expires_at timestamptz NOT NULL
);
CREATE INDEX local_mfa_challenges_expiry ON local_mfa_challenges(expires_at);
