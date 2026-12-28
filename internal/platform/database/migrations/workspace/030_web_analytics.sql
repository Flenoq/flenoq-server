CREATE TABLE web_analytics_settings (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 origins text[] NOT NULL DEFAULT '{}',
 excluded_paths text[] NOT NULL DEFAULT '{}',
 enabled boolean NOT NULL DEFAULT false,
 identify_enabled boolean NOT NULL DEFAULT false,
 attribution text NOT NULL DEFAULT 'last_touch' CHECK(attribution IN ('first_touch','last_touch')),
 window_days integer NOT NULL DEFAULT 30 CHECK(window_days BETWEEN 1 AND 90)
);
INSERT INTO web_analytics_settings(singleton) VALUES(true);
CREATE TABLE web_analytics_goals (
 name text PRIMARY KEY, value numeric NOT NULL DEFAULT 0 CHECK(value>=0), currency text NOT NULL DEFAULT ''
);
CREATE TABLE web_analytics_events (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 session_hash bytea NOT NULL,
 contact_id uuid REFERENCES contacts(id) ON DELETE SET NULL,
 kind text NOT NULL CHECK(kind IN ('pageview','conversion')),
 path text NOT NULL, referrer_host text NOT NULL DEFAULT '',
 source text NOT NULL DEFAULT '', medium text NOT NULL DEFAULT '', campaign text NOT NULL DEFAULT '',
 goal text NOT NULL DEFAULT '', value numeric NOT NULL DEFAULT 0, currency text NOT NULL DEFAULT '',
 occurred_at timestamptz NOT NULL DEFAULT now(),
 dedupe_key text NOT NULL UNIQUE
);
CREATE INDEX web_analytics_events_time ON web_analytics_events(occurred_at);
CREATE INDEX web_analytics_events_session ON web_analytics_events(session_hash,occurred_at);
CREATE TABLE web_analytics_annotations (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), at_date date NOT NULL, label text NOT NULL
);
