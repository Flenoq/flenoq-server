-- Run as the system schema owner after migrate-system. Supply existing roles
-- with psql -v api_role=... -v worker_role=... -v operator_role=...
-- CONNECT on the database is managed separately by the installation operator.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO :"api_role", :"worker_role", :"operator_role";
GRANT SELECT ON flenoq_migrations TO :"api_role", :"worker_role", :"operator_role";
GRANT SELECT, INSERT, UPDATE (subject) ON users TO :"api_role";
GRANT SELECT, INSERT, UPDATE (name) ON tenants TO :"api_role";
GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_memberships, workspace_memberships TO :"api_role";
GRANT SELECT, INSERT (tenant_id,name,created_by), UPDATE (state,deletion_after) ON workspaces TO :"api_role";
GRANT SELECT, INSERT ON workspace_jobs TO :"api_role";
GRANT SELECT, INSERT, UPDATE, DELETE ON sessions, oidc_flows, tenant_invitations, workspace_api_keys TO :"api_role";
GRANT SELECT, INSERT, UPDATE ON local_credentials, installation_bootstrap, oidc_identities TO :"api_role";
GRANT SELECT, INSERT, UPDATE, DELETE ON login_attempts TO :"api_role";
GRANT SELECT, INSERT, DELETE ON bootstrap_sessions TO :"api_role";
GRANT SELECT, INSERT, DELETE ON oidc_role_grants TO :"api_role";
GRANT SELECT ON effective_tenant_memberships, effective_workspace_memberships TO :"api_role";

GRANT SELECT, UPDATE ON workspaces TO :"worker_role";
GRANT SELECT ON tenant_memberships TO :"worker_role";
GRANT SELECT, INSERT ON workspace_memberships TO :"worker_role";
GRANT SELECT, INSERT, UPDATE, DELETE ON workspace_jobs, workspace_secret_rotations TO :"worker_role";
GRANT SELECT, DELETE ON workspace_api_keys TO :"worker_role";
GRANT INSERT ON administrative_audit TO :"worker_role", :"operator_role";
GRANT SELECT, UPDATE (workspace_limit) ON tenants TO :"operator_role";
GRANT SELECT ON workspaces TO :"operator_role";

GRANT SELECT, INSERT ON mcp_oauth_clients, mcp_oauth_grants, mcp_oauth_requests, mcp_oauth_tokens TO :"api_role";
GRANT UPDATE (revoked_at) ON mcp_oauth_grants TO :"api_role";
GRANT UPDATE (code_hash,code_expires_at,grant_id,consumed_at), DELETE ON mcp_oauth_requests TO :"api_role";
GRANT UPDATE (used_at) ON mcp_oauth_tokens TO :"api_role";

-- Local MFA, password recovery, tenant retention and installation mail.
GRANT SELECT, INSERT, UPDATE, DELETE ON local_mfa, local_mfa_recovery, local_mfa_challenges, password_reset_tokens TO :"api_role";
GRANT SELECT, INSERT, UPDATE ON tenant_retention_policies TO :"api_role";
GRANT INSERT ON administrative_audit TO :"api_role";
GRANT INSERT ON system_mail_jobs TO :"api_role";
GRANT SELECT, UPDATE ON system_mail_jobs TO :"worker_role";
-- Operator rewrap uses the system worker connection to re-encrypt stored data.
GRANT SELECT, UPDATE (secret_sealed) ON local_mfa TO :"worker_role";
GRANT SELECT, UPDATE (token_sealed) ON installation_bootstrap TO :"worker_role";
