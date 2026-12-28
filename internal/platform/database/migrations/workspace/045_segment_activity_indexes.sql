CREATE INDEX tracking_tokens_contact_kind ON tracking_tokens(contact_id,kind);
CREATE INDEX messages_campaign_contact ON messages(campaign_contact_id) WHERE campaign_contact_id IS NOT NULL;
