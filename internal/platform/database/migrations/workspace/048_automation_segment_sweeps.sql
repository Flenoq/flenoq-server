CREATE TABLE automation_segment_sweeps (
 flow_id uuid PRIMARY KEY REFERENCES automation_flows(id) ON DELETE CASCADE,
 version integer NOT NULL,
 cursor_id uuid,
 ready_at timestamptz,
 next_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY(flow_id,version) REFERENCES automation_versions(flow_id,version)
);
CREATE INDEX automation_segment_sweeps_due ON automation_segment_sweeps(next_at);
-- Existing active segment flows receive a silent baseline, never a backfill.
INSERT INTO automation_segment_sweeps(flow_id,version)
 SELECT f.id,f.current_version FROM automation_flows f JOIN automation_versions v
 ON v.flow_id=f.id AND v.version=f.current_version
 WHERE v.definition->'trigger'->>'kind'='segment' AND v.trigger_rule IS NOT NULL;
