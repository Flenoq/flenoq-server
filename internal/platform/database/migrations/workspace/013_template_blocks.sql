CREATE TABLE template_block_versions (
 key text NOT NULL CHECK (key ~ '^[a-z][a-z0-9_-]{0,63}$'),
 version integer NOT NULL CHECK (version>0),
 mjml text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(key,version)
);
ALTER TABLE template_versions ADD COLUMN expanded_mjml_source text;
ALTER TABLE template_versions ADD CONSTRAINT expanded_mjml_format CHECK
 (expanded_mjml_source IS NULL OR source_format='mjml');
