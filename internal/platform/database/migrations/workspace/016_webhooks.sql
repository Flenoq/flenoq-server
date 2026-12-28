CREATE TABLE webhook_endpoints (
 id uuid PRIMARY KEY, url text NOT NULL, kinds text[] NOT NULL, secret bytea NOT NULL,
 enabled boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE webhook_deliveries (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(), endpoint_id uuid NOT NULL REFERENCES webhook_endpoints(id) ON DELETE CASCADE,
 event_key text NOT NULL, kind text NOT NULL, resource_id uuid NOT NULL,
 occurred_at timestamptz NOT NULL DEFAULT now(), attempts int NOT NULL DEFAULT 0,
 available_at timestamptz NOT NULL DEFAULT now(), lease_id uuid, lease_until timestamptz,
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','delivered','failed')),
 UNIQUE(endpoint_id,event_key)
);
CREATE INDEX webhook_pending ON webhook_deliveries(available_at) WHERE status='pending';
CREATE FUNCTION enqueue_message_webhook() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' AND NEW.status=OLD.status THEN RETURN NEW; END IF;
 INSERT INTO webhook_deliveries(endpoint_id,event_key,kind,resource_id)
 SELECT id, 'message:'||NEW.id||':'||NEW.status, 'message.'||NEW.status, NEW.id
 FROM webhook_endpoints WHERE enabled AND ('message.'||NEW.status)=ANY(kinds)
 ON CONFLICT(endpoint_id,event_key) DO NOTHING;
 RETURN NEW;
END $$;
CREATE TRIGGER message_webhook AFTER INSERT OR UPDATE OF status ON messages
 FOR EACH ROW EXECUTE FUNCTION enqueue_message_webhook();
CREATE FUNCTION enqueue_delivery_webhook() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO webhook_deliveries(endpoint_id,event_key,kind,resource_id,occurred_at)
 SELECT id, 'delivery:'||NEW.id, 'delivery.'||NEW.kind, NEW.message_id, NEW.occurred_at
 FROM webhook_endpoints WHERE enabled AND ('delivery.'||NEW.kind)=ANY(kinds)
 ON CONFLICT(endpoint_id,event_key) DO NOTHING;
 RETURN NEW;
END $$;
CREATE TRIGGER delivery_webhook AFTER INSERT ON delivery_events
 FOR EACH ROW EXECUTE FUNCTION enqueue_delivery_webhook();
