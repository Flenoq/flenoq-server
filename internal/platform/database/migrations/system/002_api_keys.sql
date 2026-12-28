CREATE TABLE workspace_api_keys (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 tenant_id uuid NOT NULL,
 workspace_id uuid NOT NULL,
 name text NOT NULL,
 secret_hash bytea NOT NULL UNIQUE,
 permissions text[] NOT NULL,
 revoked_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY (tenant_id,workspace_id) REFERENCES workspaces(tenant_id,id)
);
