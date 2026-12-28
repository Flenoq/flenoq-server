CREATE TABLE contact_business_events (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 contact_id uuid NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
 name text NOT NULL,
 properties jsonb NOT NULL DEFAULT '{}',
 occurred_at timestamptz NOT NULL DEFAULT now(),
 external_id text,
 request_hash bytea NOT NULL,
 goal_type text,
 goal_value numeric,
 goal_currency text,
 UNIQUE(external_id)
);
CREATE INDEX business_events_contact_time ON contact_business_events(contact_id,occurred_at DESC,id DESC);
CREATE INDEX business_events_name_time ON contact_business_events(name,occurred_at,contact_id);
CREATE INDEX business_events_goal ON contact_business_events(contact_id,goal_type,goal_currency,occurred_at);
CREATE TABLE contact_segments (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 name text NOT NULL,
 rules jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now()
);
