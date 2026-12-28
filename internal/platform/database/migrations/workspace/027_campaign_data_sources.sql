CREATE TABLE campaign_data_sources (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 name text NOT NULL,
 url text NOT NULL,
 bearer_secret bytea,
 revision bigint NOT NULL DEFAULT 1,
 created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now()
);
-- Encrypted at rest until audience materialization. Values are then stored only
-- with the corresponding campaign recipients and this snapshot is deleted.
CREATE TABLE campaign_data_snapshots (
 campaign_id uuid PRIMARY KEY REFERENCES campaigns(id) ON DELETE CASCADE,
 source_id uuid NOT NULL,
 source_revision bigint NOT NULL,
 sealed_values bytea NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
