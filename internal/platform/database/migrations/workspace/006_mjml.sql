ALTER TABLE template_versions ADD COLUMN source_format text NOT NULL DEFAULT 'html'
 CHECK (source_format IN ('html','mjml'));
ALTER TABLE template_versions ADD COLUMN mjml_source text;
ALTER TABLE template_versions ADD CONSTRAINT template_source_format_check
 CHECK ((source_format='mjml' AND mjml_source IS NOT NULL) OR (source_format='html' AND mjml_source IS NULL));
ALTER TABLE messages ADD COLUMN text_body text;
