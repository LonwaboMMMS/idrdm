-- Register Shop Reverb Daily as a public OAuth/OIDC client.
-- client_secret_hash is an inert compatibility placeholder because the legacy
-- oauth_clients schema requires a value. Public clients MUST authenticate with
-- PKCE (S256), never with this value.
INSERT OR IGNORE INTO oauth_clients (
  client_id,
  client_secret_hash,
  name,
  allowed_scopes,
  is_active,
  client_type
) VALUES (
  'shop-rdm',
  'PUBLIC_CLIENT_NO_SECRET',
  'Shop Reverb Daily',
  'openid profile email',
  1,
  'public'
);

INSERT OR IGNORE INTO oauth_client_redirect_uris (
  id,
  client_id,
  redirect_uri
) VALUES (
  'shop-rdm-auth-callback',
  'shop-rdm',
  'https://shop.reverbdailymedia.co.za/auth/callback'
);
