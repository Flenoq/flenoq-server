ALTER TABLE smtp_providers ADD COLUMN singleton boolean NOT NULL DEFAULT true UNIQUE CHECK (singleton);
