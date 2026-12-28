CREATE TABLE web_version_settings (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 enabled boolean NOT NULL DEFAULT false
);
INSERT INTO web_version_settings(singleton) VALUES(true);
ALTER TABLE messages ADD COLUMN web_version_requested boolean NOT NULL DEFAULT false;
CREATE TABLE web_versions (
 token_hash bytea PRIMARY KEY,
 message_id uuid NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
 expires_at timestamptz NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX web_versions_message ON web_versions(message_id);
