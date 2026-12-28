CREATE TABLE retention_policies (
 category text PRIMARY KEY CHECK(category IN ('message-content','tracking')),
 days integer CHECK(days BETWEEN 1 AND 3650),
 updated_at timestamptz NOT NULL DEFAULT now()
);
-- NULL means disabled; no automatic deletion is enabled by default.
INSERT INTO retention_policies(category) VALUES('message-content'),('tracking');
CREATE TABLE retention_jobs (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 category text NOT NULL REFERENCES retention_policies(category),
 cutoff timestamptz NOT NULL,
 days integer NOT NULL,
 state text NOT NULL CHECK(state IN ('preview','scheduled','cancelled','completed')),
 preview_count bigint NOT NULL,
 actor_id uuid NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 execute_after timestamptz,
 finished_at timestamptz,
 affected bigint
);
CREATE INDEX retention_jobs_due ON retention_jobs(state,execute_after);
CREATE INDEX workspace_audit_cursor ON workspace_audit(created_at DESC,id DESC);
ALTER TABLE messages ADD COLUMN content_redacted_at timestamptz;
