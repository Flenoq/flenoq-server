CREATE TABLE system_mail_jobs (
 id uuid PRIMARY KEY,
 payload_sealed bytea NOT NULL,
 state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','sending','accepted','failed','unknown')),
 attempts integer NOT NULL DEFAULT 0,
 available_at timestamptz NOT NULL DEFAULT now(),
 lease_until timestamptz,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX system_mail_pending ON system_mail_jobs(available_at) WHERE state='pending';
CREATE TABLE password_reset_tokens (
 token_hash bytea PRIMARY KEY,
 user_id uuid NOT NULL REFERENCES local_credentials(user_id) ON DELETE CASCADE,
 expires_at timestamptz NOT NULL
);
CREATE INDEX password_reset_user ON password_reset_tokens(user_id);
