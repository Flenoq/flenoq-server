CREATE TABLE tenant_retention_policies (
 tenant_id uuid NOT NULL REFERENCES tenants(id),
 category text NOT NULL CHECK(category IN ('message-content','tracking')),
 days integer CHECK(days BETWEEN 1 AND 3650),
 revision bigint NOT NULL DEFAULT 1,
 updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(tenant_id,category)
);
ALTER TABLE administrative_audit ADD COLUMN actor_id uuid REFERENCES users(id);
