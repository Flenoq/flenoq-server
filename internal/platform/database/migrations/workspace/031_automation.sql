CREATE TABLE automation_flows (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text NOT NULL,
 state text NOT NULL CHECK(state IN ('active','paused')),
 current_version integer NOT NULL DEFAULT 1,
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE automation_versions (
 flow_id uuid NOT NULL REFERENCES automation_flows(id), version integer NOT NULL,
 definition jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(flow_id,version)
);
CREATE TABLE automation_signals (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 contact_id uuid NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
 kind text NOT NULL, name text NOT NULL, origin_flow uuid,
 created_at timestamptz NOT NULL DEFAULT now(), processed_at timestamptz
);
CREATE INDEX automation_signals_pending ON automation_signals(created_at,id) WHERE processed_at IS NULL;
CREATE TABLE automation_runs (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), flow_id uuid NOT NULL,
 version integer NOT NULL, contact_id uuid NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
 signal_id uuid NOT NULL REFERENCES automation_signals(id),
 once_only boolean NOT NULL, node text NOT NULL,
 state text NOT NULL DEFAULT 'ready' CHECK(state IN ('ready','waiting','completed','cancelled','failed')),
 available_at timestamptz NOT NULL DEFAULT now(), attempts integer NOT NULL DEFAULT 0,
 error text NOT NULL DEFAULT '', created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY(flow_id,version) REFERENCES automation_versions(flow_id,version),
 UNIQUE(flow_id,signal_id)
);
CREATE UNIQUE INDEX automation_once ON automation_runs(flow_id,contact_id) WHERE once_only;
CREATE INDEX automation_ready ON automation_runs(available_at,id) WHERE state IN ('ready','waiting');
CREATE TABLE automation_steps (
 run_id uuid NOT NULL REFERENCES automation_runs(id) ON DELETE CASCADE,
 node text NOT NULL, result text NOT NULL, message_id uuid REFERENCES messages(id) ON DELETE SET NULL,
 created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(run_id,node)
);
CREATE INDEX automation_step_message ON automation_steps(message_id) WHERE message_id IS NOT NULL;
CREATE TABLE automation_segment_memberships (
 flow_id uuid NOT NULL REFERENCES automation_flows(id), contact_id uuid NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
 matched boolean NOT NULL, PRIMARY KEY(flow_id,contact_id)
);
CREATE FUNCTION automation_contact_signal() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.contact_id IS NOT NULL THEN
  INSERT INTO automation_signals(contact_id,kind,name,origin_flow)
  VALUES(NEW.contact_id, CASE WHEN NEW.list_id IS NULL THEN 'contact' ELSE 'list' END,
   CASE WHEN NEW.list_id IS NULL THEN NEW.kind ELSE NEW.list_id::text||':'||NEW.kind END,
   CASE WHEN NEW.source LIKE 'automation:%' THEN substring(NEW.source from 12)::uuid ELSE NULL END);
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER automation_contact_event AFTER INSERT ON contact_events
 FOR EACH ROW EXECUTE FUNCTION automation_contact_signal();
CREATE FUNCTION automation_business_signal() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO automation_signals(contact_id,kind,name) VALUES(NEW.contact_id,'event',NEW.name);
 RETURN NEW;
END $$;
CREATE TRIGGER automation_business_event AFTER INSERT ON contact_business_events
 FOR EACH ROW EXECUTE FUNCTION automation_business_signal();
CREATE FUNCTION automation_tracking_signal() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE t tracking_tokens%ROWTYPE; origin uuid;
BEGIN
 SELECT * INTO t FROM tracking_tokens WHERE token_hash=NEW.token_hash;
 SELECT r.flow_id INTO origin FROM automation_steps s JOIN automation_runs r ON r.id=s.run_id WHERE s.message_id=t.message_id LIMIT 1;
 INSERT INTO automation_signals(contact_id,kind,name,origin_flow) VALUES(t.contact_id,'email',t.kind,origin);
 RETURN NEW;
END $$;
CREATE TRIGGER automation_tracking_event AFTER INSERT ON tracking_observations
 FOR EACH ROW EXECUTE FUNCTION automation_tracking_signal();
CREATE FUNCTION automation_delivery_signal() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE contact uuid; origin uuid;
BEGIN
 SELECT coalesce(m.campaign_contact_id,c.id) INTO contact FROM messages m
 LEFT JOIN contacts c ON c.email=m.recipient WHERE m.id=NEW.message_id;
 SELECT r.flow_id INTO origin FROM automation_steps s JOIN automation_runs r ON r.id=s.run_id
 WHERE s.message_id=NEW.message_id LIMIT 1;
 IF contact IS NOT NULL THEN
  INSERT INTO automation_signals(contact_id,kind,name,origin_flow) VALUES(contact,'email',NEW.kind,origin);
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER automation_delivery_event AFTER INSERT ON delivery_events
 FOR EACH ROW EXECUTE FUNCTION automation_delivery_signal();
CREATE TABLE automation_replies (
 external_id text PRIMARY KEY, message_id uuid NOT NULL REFERENCES messages(id),
 kind text NOT NULL CHECK(kind IN ('human','auto','bounce')),
 received_at timestamptz NOT NULL DEFAULT now()
);
