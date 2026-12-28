-- No contact data or raw client keys are retained in the import ledger.
CREATE TABLE contact_import_batches (
 batch_key bytea PRIMARY KEY CHECK (octet_length(batch_key)=32),
 payload_digest bytea NOT NULL CHECK (octet_length(payload_digest)=32),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE contact_import_rows (
 batch_key bytea NOT NULL REFERENCES contact_import_batches(batch_key) ON DELETE CASCADE,
 row_number integer NOT NULL CHECK (row_number BETWEEN 2 AND 1048576),
 PRIMARY KEY (batch_key,row_number)
);
