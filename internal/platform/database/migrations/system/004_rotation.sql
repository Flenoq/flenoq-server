CREATE TABLE workspace_secret_rotations (
 workspace_id uuid PRIMARY KEY REFERENCES workspaces(id),
 pending_secret bytea NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE administrative_audit (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 action text NOT NULL,
 resource_id uuid NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
