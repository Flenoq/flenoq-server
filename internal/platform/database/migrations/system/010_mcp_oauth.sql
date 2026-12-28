CREATE TABLE mcp_oauth_clients (
 id text PRIMARY KEY,
 name text NOT NULL,
 redirect_uris text[] NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE mcp_oauth_grants (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 client_id text NOT NULL REFERENCES mcp_oauth_clients(id),
 user_id uuid NOT NULL REFERENCES users(id),
 tenant_id uuid NOT NULL,
 workspace_id uuid NOT NULL,
 scopes text[] NOT NULL,
 resource text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 expires_at timestamptz NOT NULL,
 revoked_at timestamptz,
 FOREIGN KEY (tenant_id,workspace_id) REFERENCES workspaces(tenant_id,id)
);
CREATE INDEX ON mcp_oauth_grants(user_id);
CREATE TABLE mcp_oauth_requests (
 request_hash bytea PRIMARY KEY,
 client_id text NOT NULL REFERENCES mcp_oauth_clients(id),
 redirect_uri text NOT NULL,
 resource text NOT NULL,
 scopes text[] NOT NULL,
 state text NOT NULL,
 challenge text NOT NULL,
 expires_at timestamptz NOT NULL,
 code_hash bytea UNIQUE,
 code_expires_at timestamptz,
 grant_id uuid REFERENCES mcp_oauth_grants(id),
 consumed_at timestamptz
);
CREATE TABLE mcp_oauth_tokens (
 access_hash bytea PRIMARY KEY,
 refresh_hash bytea UNIQUE NOT NULL,
 grant_id uuid NOT NULL REFERENCES mcp_oauth_grants(id),
 access_expires_at timestamptz NOT NULL,
 refresh_expires_at timestamptz NOT NULL,
 used_at timestamptz
);
