CREATE TABLE senders (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 email text NOT NULL UNIQUE,
 domain text NOT NULL,
 selector text NOT NULL,
 challenge text NOT NULL,
 ownership_ok boolean NOT NULL DEFAULT false,
 spf_ok boolean NOT NULL DEFAULT false,
 dkim_ok boolean NOT NULL DEFAULT false,
 dmarc_ok boolean NOT NULL DEFAULT false,
 checked_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE sender_policy (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 require_verified boolean NOT NULL DEFAULT false
);
INSERT INTO sender_policy(singleton) VALUES(true);
CREATE TABLE workspace_brand (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 name text NOT NULL DEFAULT '',
 logo_url text NOT NULL DEFAULT '',
 primary_color text NOT NULL DEFAULT ''
);
INSERT INTO workspace_brand(singleton) VALUES(true);
