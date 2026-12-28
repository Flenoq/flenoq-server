ALTER TABLE messages ADD COLUMN provider_id uuid;
ALTER TABLE messages ADD COLUMN delivery_status text NOT NULL DEFAULT 'unobserved';
ALTER TABLE messages ADD COLUMN tracking_requested boolean NOT NULL DEFAULT false;
CREATE TABLE delivery_settings (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 track_opens boolean NOT NULL DEFAULT false,
 track_clicks boolean NOT NULL DEFAULT false,
 allowed_hosts text[] NOT NULL DEFAULT '{}'
);
INSERT INTO delivery_settings(singleton) VALUES(true);
CREATE TABLE contact_tracking_consent (
 contact_id uuid PRIMARY KEY REFERENCES contacts(id) ON DELETE CASCADE,
 allowed boolean NOT NULL,
 updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE delivery_sources (
 provider_id uuid PRIMARY KEY REFERENCES smtp_providers(id) ON DELETE CASCADE,
 topic_arn text NOT NULL,
 account_id text NOT NULL
);
CREATE TABLE delivery_events (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 message_id uuid NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
 source_id text NOT NULL UNIQUE,
 payload_hash bytea NOT NULL,
 kind text NOT NULL,
 occurred_at timestamptz NOT NULL,
 received_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX delivery_events_message ON delivery_events(message_id,occurred_at);
CREATE TABLE tracking_tokens (
 token_hash bytea PRIMARY KEY,
 message_id uuid NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
 contact_id uuid NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
 kind text NOT NULL CHECK(kind IN ('open','click')),
 destination text,
 expires_at timestamptz NOT NULL
);
CREATE TABLE tracking_observations (
 token_hash bytea PRIMARY KEY REFERENCES tracking_tokens(token_hash) ON DELETE CASCADE,
 observed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX tracking_observations_token ON tracking_observations(token_hash);
CREATE TABLE delivery_domain (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 domain text NOT NULL,
 challenge text NOT NULL,
 verified_at timestamptz
);
