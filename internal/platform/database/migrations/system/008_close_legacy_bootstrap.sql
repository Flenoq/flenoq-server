-- Never reopen installation bootstrap for an already initialized installation,
-- even if its tenants are subsequently removed by an operator.
INSERT INTO installation_bootstrap(singleton,token_hash,token_sealed,consumed_at)
 SELECT true,decode('','hex'),decode('','hex'),now()
 WHERE EXISTS (SELECT 1 FROM tenants)
 ON CONFLICT (singleton) DO UPDATE SET consumed_at=COALESCE(installation_bootstrap.consumed_at,now()),
 token_sealed=decode('','hex');
