CREATE TABLE oidc_role_grants (
 user_id uuid NOT NULL REFERENCES users(id),
 issuer text NOT NULL,
 tenant_id uuid NOT NULL REFERENCES tenants(id),
 workspace_id uuid,
 role text NOT NULL,
 expires_at timestamptz NOT NULL,
 CHECK ((workspace_id IS NULL AND role IN ('admin','member')) OR
        (workspace_id IS NOT NULL AND role IN ('admin','editor','viewer'))),
 FOREIGN KEY (tenant_id,workspace_id) REFERENCES workspaces(tenant_id,id),
 UNIQUE NULLS NOT DISTINCT (user_id,issuer,tenant_id,workspace_id)
);

-- Internal memberships remain authoritative when they grant a stronger role.
CREATE VIEW effective_tenant_memberships AS
 SELECT DISTINCT ON (tenant_id,user_id) tenant_id,user_id,role FROM (
  SELECT tenant_id,user_id,role FROM tenant_memberships
  UNION ALL
  SELECT tenant_id,user_id,CASE WHEN workspace_id IS NULL THEN role ELSE 'member' END
  FROM oidc_role_grants WHERE expires_at>now()
 ) x ORDER BY tenant_id,user_id,CASE role WHEN 'owner' THEN 3 WHEN 'admin' THEN 2 ELSE 1 END DESC;
CREATE VIEW effective_workspace_memberships AS
 SELECT DISTINCT ON (tenant_id,workspace_id,user_id) tenant_id,workspace_id,user_id,role FROM (
  SELECT tenant_id,workspace_id,user_id,role FROM workspace_memberships
  UNION ALL
  SELECT tenant_id,workspace_id,user_id,role FROM oidc_role_grants
  WHERE workspace_id IS NOT NULL AND expires_at>now()
 ) x ORDER BY tenant_id,workspace_id,user_id,
 CASE role WHEN 'owner' THEN 4 WHEN 'admin' THEN 3 WHEN 'editor' THEN 2 ELSE 1 END DESC;
