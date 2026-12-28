-- Stable keyset pagination across the unified operations diagnostics.
CREATE INDEX messages_diagnostics_time ON messages(created_at DESC,id DESC);
CREATE INDEX delivery_events_diagnostics_time ON delivery_events(received_at DESC,id DESC);
CREATE INDEX webhook_deliveries_diagnostics_time ON webhook_deliveries(occurred_at DESC,id DESC);
-- Resource-filtered incoming and outgoing diagnostics.
CREATE INDEX delivery_events_diagnostics_resource ON delivery_events(message_id,received_at DESC,id DESC);
CREATE INDEX webhook_deliveries_diagnostics_resource ON webhook_deliveries(resource_id,occurred_at DESC,id DESC);
