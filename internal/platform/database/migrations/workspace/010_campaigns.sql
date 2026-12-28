CREATE TABLE campaigns (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 name text NOT NULL,
 status text NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','scheduled','running','paused','completed','cancelled')),
 definition jsonb NOT NULL,
 scheduled_at timestamptz,
 timezone text NOT NULL DEFAULT 'UTC',
 snapshot_rules jsonb,
 snapshot_exclusions jsonb NOT NULL DEFAULT '[]',
 snapshot_at timestamptz,
 winner text CHECK(winner IN ('a','b')),
 winner_reason text,
 winner_at timestamptz,
 experiment_observe_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX campaigns_schedule ON campaigns(status,scheduled_at);
CREATE TABLE campaign_recipients (
 campaign_id uuid NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
 contact_id uuid NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
 variant text NOT NULL CHECK(variant IN ('a','b','pending')),
 state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','queued','skipped','invalid')),
 reason text NOT NULL DEFAULT '',
 profile_variables jsonb NOT NULL DEFAULT '{}',
 message_id uuid REFERENCES messages(id) ON DELETE SET NULL,
 PRIMARY KEY(campaign_id,contact_id)
);
ALTER TABLE messages ADD COLUMN campaign_id uuid REFERENCES campaigns(id);
ALTER TABLE messages ADD COLUMN campaign_contact_id uuid REFERENCES contacts(id) ON DELETE SET NULL;
ALTER TABLE messages ADD COLUMN campaign_list_id uuid;
ALTER TABLE messages ADD COLUMN campaign_provider_id uuid;
CREATE INDEX messages_campaign ON messages(campaign_id);
CREATE TABLE provider_send_rate (
 provider_id uuid PRIMARY KEY,
 next_at timestamptz NOT NULL
);
ALTER TABLE messages ADD COLUMN campaign_not_before timestamptz;
ALTER TABLE messages ADD COLUMN failure_retryable boolean NOT NULL DEFAULT false;
