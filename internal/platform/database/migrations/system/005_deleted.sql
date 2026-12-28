ALTER TABLE workspaces DROP CONSTRAINT workspaces_state_check;
ALTER TABLE workspaces ADD CONSTRAINT workspaces_state_check
 CHECK (state IN ('requested','provisioning','migrating','active','failed','disabled','deleting','deleted'));
