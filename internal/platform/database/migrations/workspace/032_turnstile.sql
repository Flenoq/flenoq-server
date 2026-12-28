CREATE TABLE turnstile_settings (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 site_key text NOT NULL, hostname text NOT NULL, secret bytea NOT NULL,
 enabled boolean NOT NULL DEFAULT false
);
