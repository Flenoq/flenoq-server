CREATE TABLE users (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 issuer text NOT NULL,
 subject text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE (issuer, subject)
);
CREATE TABLE tenants (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 name text NOT NULL,
 workspace_limit integer CHECK (workspace_limit >= 0),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE tenant_memberships (
 tenant_id uuid NOT NULL REFERENCES tenants(id),
 user_id uuid NOT NULL REFERENCES users(id),
 role text NOT NULL CHECK (role IN ('owner','admin','member')),
 PRIMARY KEY (tenant_id,user_id)
);
CREATE TABLE workspaces (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 tenant_id uuid NOT NULL REFERENCES tenants(id),
 name text NOT NULL,
 state text NOT NULL DEFAULT 'requested' CHECK (state IN ('requested','provisioning','migrating','active','failed','disabled','deleting')),
 database_name text UNIQUE,
 secret_ref bytea,
 created_by uuid NOT NULL REFERENCES users(id),
 created_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE (tenant_id,id)
);
CREATE TABLE workspace_memberships (
 tenant_id uuid NOT NULL,
 workspace_id uuid NOT NULL,
 user_id uuid NOT NULL REFERENCES users(id),
 role text NOT NULL CHECK (role IN ('owner','admin','editor','viewer')),
 PRIMARY KEY (workspace_id,user_id),
 FOREIGN KEY (tenant_id,workspace_id) REFERENCES workspaces(tenant_id,id),
 FOREIGN KEY (tenant_id,user_id) REFERENCES tenant_memberships(tenant_id,user_id)
);
CREATE TABLE sessions (
 token_hash bytea PRIMARY KEY,
 user_id uuid NOT NULL REFERENCES users(id),
 csrf_hash bytea NOT NULL,
 expires_at timestamptz NOT NULL,
 revoked_at timestamptz
);
CREATE TABLE oidc_flows (
 state_hash bytea PRIMARY KEY,
 browser_hash bytea NOT NULL,
 nonce text NOT NULL,
 verifier bytea NOT NULL,
 expires_at timestamptz NOT NULL
);
CREATE TABLE workspace_jobs (
 workspace_id uuid PRIMARY KEY REFERENCES workspaces(id),
 available_at timestamptz NOT NULL DEFAULT now(),
 lease_until timestamptz,
 attempts integer NOT NULL DEFAULT 0,
 last_error text
);
