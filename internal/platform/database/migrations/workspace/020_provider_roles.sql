-- Optional purpose-specific selections. Legacy default remains the fallback.
CREATE TABLE provider_roles (
 purpose text PRIMARY KEY CHECK (purpose IN ('transactional','marketing')),
 provider_id uuid NOT NULL REFERENCES smtp_providers(id) ON DELETE RESTRICT
);
