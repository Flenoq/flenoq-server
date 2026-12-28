CREATE TABLE contacts (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 email text NOT NULL UNIQUE,
 profile jsonb NOT NULL DEFAULT '{}',
 created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE contact_lists (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 name text NOT NULL,
 public boolean NOT NULL DEFAULT false,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE contact_subscriptions (
 contact_id uuid NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
 list_id uuid NOT NULL REFERENCES contact_lists(id) ON DELETE CASCADE,
 status text NOT NULL CHECK(status IN ('pending','subscribed','unsubscribed')),
 updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(contact_id,list_id)
);
-- Keep exclusions independently of the contact record and imports.
CREATE TABLE contact_exclusions (
 email_hash bytea NOT NULL,
 scope text NOT NULL,
 reason text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(email_hash,scope)
);
CREATE TABLE contact_events (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 contact_id uuid REFERENCES contacts(id) ON DELETE CASCADE,
 kind text NOT NULL,
 list_id uuid,
 source text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX contact_events_timeline ON contact_events(contact_id,created_at DESC,id DESC);
CREATE TABLE contact_tokens (
 token_hash bytea PRIMARY KEY,
 contact_id uuid NOT NULL REFERENCES contacts(id) ON DELETE CASCADE,
 list_id uuid REFERENCES contact_lists(id) ON DELETE CASCADE,
 purpose text NOT NULL CHECK(purpose IN ('confirm','preferences','unsubscribe')),
 expires_at timestamptz NOT NULL,
 used_at timestamptz
);
CREATE TABLE contact_rate_limits (
 bucket bytea PRIMARY KEY,
 window_start timestamptz NOT NULL,
 attempts integer NOT NULL
);
