ALTER TABLE workspace_audit ADD COLUMN actor_kind text NOT NULL DEFAULT 'user'
 CHECK(actor_kind IN ('user','api-key','oauth-user'));
ALTER TABLE workspace_audit ADD COLUMN resource text NOT NULL DEFAULT '';
ALTER TABLE workspace_audit ADD COLUMN resource_id uuid;
