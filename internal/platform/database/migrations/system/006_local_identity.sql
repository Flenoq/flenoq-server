CREATE TABLE local_credentials (
 user_id uuid PRIMARY KEY REFERENCES users(id),
 email text NOT NULL UNIQUE,
 password_hash bytea NOT NULL
);
CREATE TABLE installation_bootstrap (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 token_hash bytea NOT NULL,
 token_sealed bytea NOT NULL,
 consumed_at timestamptz
);
CREATE TABLE oidc_identities (
 issuer text NOT NULL,
 subject text NOT NULL,
 user_id uuid NOT NULL REFERENCES users(id),
 PRIMARY KEY (issuer, subject)
);
INSERT INTO oidc_identities(issuer,subject,user_id)
 SELECT issuer,subject,id FROM users;
ALTER TABLE oidc_flows ADD COLUMN link_user_id uuid REFERENCES users(id);
CREATE TABLE login_attempts (
 key_hash bytea PRIMARY KEY,
 window_start timestamptz NOT NULL,
 attempts integer NOT NULL
);
