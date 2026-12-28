-- Names are human-readable context selectors. Fail migration rather than
-- silently rename existing tenants or workspaces with conflicting names.
CREATE UNIQUE INDEX tenants_context_name_unique ON tenants (lower(btrim(name)));
CREATE UNIQUE INDEX workspaces_context_name_unique ON workspaces (tenant_id, lower(btrim(name))) WHERE state <> 'deleted';
