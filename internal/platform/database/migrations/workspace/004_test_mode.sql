CREATE TABLE workspace_settings (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 test_mode boolean NOT NULL DEFAULT false
);
INSERT INTO workspace_settings(singleton,test_mode) VALUES(true,false);
ALTER TABLE messages ADD COLUMN released_once boolean NOT NULL DEFAULT false;
CREATE TABLE workspace_audit (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 actor_id uuid NOT NULL,
 action text NOT NULL,
 message_id uuid,
 created_at timestamptz NOT NULL DEFAULT now()
);
