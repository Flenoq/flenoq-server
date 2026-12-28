ALTER TABLE retention_policies ADD COLUMN inherit boolean NOT NULL DEFAULT true;
UPDATE retention_policies SET inherit=false WHERE days IS NOT NULL;
ALTER TABLE retention_jobs ADD COLUMN tenant_revision bigint NOT NULL DEFAULT 0;
