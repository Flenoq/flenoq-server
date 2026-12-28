-- Keep the requested route distinct from the provider actually attempted.
ALTER TABLE messages ADD COLUMN requested_provider_id uuid;
CREATE INDEX messages_requested_provider_pending ON messages(requested_provider_id)
 WHERE requested_provider_id IS NOT NULL AND status IN ('queued','processing','held');
