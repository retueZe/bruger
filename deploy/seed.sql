INSERT INTO client (id, name, audience, hashed_secrets, redirect_uri, created_at)
VALUES (
    convert_to('local-client', 'UTF8'),
    'Local test client',
    ARRAY['https://test-api.bruger.test'],
    ARRAY[sha256(convert_to('local-secret', 'UTF8'))],
    'https://test.bruger.test:9000/callback',
    now()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    audience = EXCLUDED.audience,
    hashed_secrets = EXCLUDED.hashed_secrets,
    redirect_uri = EXCLUDED.redirect_uri;

INSERT INTO client (id, name, redirect_uri, created_at)
VALUES (
    convert_to('account-page', 'UTF8'),
    'your account',
    'https://bruger.test:8000/account/callback',
    now()
)
ON CONFLICT (id) DO UPDATE SET
    name = EXCLUDED.name,
    audience = EXCLUDED.audience,
    hashed_secrets = EXCLUDED.hashed_secrets,
    redirect_uri = EXCLUDED.redirect_uri;
