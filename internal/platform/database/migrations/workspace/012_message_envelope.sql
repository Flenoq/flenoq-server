ALTER TABLE messages ADD COLUMN cc text[] NOT NULL DEFAULT '{}';
ALTER TABLE messages ADD COLUMN bcc text[] NOT NULL DEFAULT '{}';
ALTER TABLE messages ADD COLUMN reply_to text NOT NULL DEFAULT '';
ALTER TABLE messages ADD COLUMN attachments jsonb NOT NULL DEFAULT '[]';
