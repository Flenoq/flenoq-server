CREATE TABLE notification_definitions (
 key text PRIMARY KEY CHECK (key ~ '^[a-z][a-z0-9_-]{0,63}$'),
 template_version_id uuid NOT NULL REFERENCES template_versions(id),
 required_variables text[] NOT NULL DEFAULT '{}',
 enabled boolean NOT NULL DEFAULT true,
 updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE messages ADD COLUMN notification_key text REFERENCES notification_definitions(key);
