CREATE INDEX web_analytics_contact_timeline ON web_analytics_events(contact_id,occurred_at DESC)
 WHERE contact_id IS NOT NULL;
