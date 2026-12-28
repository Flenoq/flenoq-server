CREATE TABLE native_delivery_sources (
 provider_id uuid PRIMARY KEY REFERENCES smtp_providers(id) ON DELETE CASCADE,
 verification_key bytea NOT NULL,
 updated_at timestamptz NOT NULL DEFAULT now()
);
-- Mailgun signatures authenticate a timestamp and token, not the event body.
-- Bind each token to its first received payload to reject altered replays.
CREATE TABLE native_delivery_receipts (
 provider_id uuid NOT NULL REFERENCES smtp_providers(id) ON DELETE CASCADE,
 token_hash bytea NOT NULL,
 payload_hash bytea NOT NULL,
 received_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(provider_id,token_hash)
);
