CREATE TABLE assets (
 id uuid PRIMARY KEY,
 name text NOT NULL,
 folder text NOT NULL DEFAULT '',
 content_type text NOT NULL,
 size_bytes bigint NOT NULL CHECK (size_bytes > 0),
 sha256 text NOT NULL,
 object_key text NOT NULL UNIQUE,
 state text NOT NULL CHECK (state IN ('pending','active')),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX assets_created_idx ON assets(created_at DESC, id);
