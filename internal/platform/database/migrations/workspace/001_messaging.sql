CREATE TABLE api_keys (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 name text NOT NULL,
 secret_hash bytea NOT NULL UNIQUE,
 permissions text[] NOT NULL,
 revoked_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE smtp_providers (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 name text NOT NULL,
 config jsonb NOT NULL,
 secret bytea NOT NULL
);
CREATE TABLE templates (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 name text NOT NULL
);
CREATE TABLE template_versions (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 template_id uuid NOT NULL REFERENCES templates(id),
 version integer NOT NULL,
 subject text NOT NULL,
 html text NOT NULL,
 UNIQUE(template_id,version)
);
CREATE TABLE messages (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 idempotency_key text NOT NULL UNIQUE,
 request_hash bytea NOT NULL,
 template_version_id uuid REFERENCES template_versions(id),
 recipient text NOT NULL,
 subject text NOT NULL,
 html text NOT NULL,
 status text NOT NULL DEFAULT 'queued',
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE delivery_jobs (
 message_id uuid PRIMARY KEY REFERENCES messages(id),
 available_at timestamptz NOT NULL DEFAULT now(),
 lease_until timestamptz,
 lease_token uuid,
 attempts integer NOT NULL DEFAULT 0
);
