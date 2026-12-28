ALTER TABLE automation_versions ADD COLUMN trigger_rule jsonb;
-- Legacy segment triggers had no authorized snapshot. They must be resaved
-- and explicitly resumed before processing more signals.
UPDATE automation_flows f SET state='paused',updated_at=now()
FROM automation_versions v WHERE v.flow_id=f.id AND v.version=f.current_version
 AND v.definition->'trigger'->>'kind'='segment' AND f.state='active';
