ALTER TABLE smtp_providers DROP CONSTRAINT smtp_providers_singleton_key;
ALTER TABLE smtp_providers DROP CONSTRAINT smtp_providers_singleton_check;
ALTER TABLE smtp_providers RENAME COLUMN singleton TO is_default;
ALTER TABLE smtp_providers ALTER COLUMN is_default SET DEFAULT false;
CREATE UNIQUE INDEX smtp_providers_one_default ON smtp_providers (is_default) WHERE is_default;
