-- Persist a classified delivery failure without storing provider replies.
ALTER TABLE messages ADD COLUMN failure_code text NOT NULL DEFAULT '';
ALTER TABLE messages ADD COLUMN smtp_code integer;
