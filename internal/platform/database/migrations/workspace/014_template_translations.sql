ALTER TABLE template_versions ADD COLUMN translations jsonb NOT NULL DEFAULT '{}';
ALTER TABLE messages ADD COLUMN requested_locale text NOT NULL DEFAULT '';
ALTER TABLE campaign_recipients ADD COLUMN requested_locale text NOT NULL DEFAULT '';
