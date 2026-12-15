# Reverb Daily Media Identity (IDRDM)

Central identity and single sign-on service for Reverb Daily Media platforms.

## Planned architecture

- Cloudflare Worker API hosted at `identity.reverbdailymedia.co.za`.
- Cloudflare D1 database: `reverb-identity-db`.
- OAuth 2.0 / OpenID Connect Authorization Code flow with PKCE (S256) for platform sign-in.
- Each platform keeps its own application data and local session; this service owns identity, credentials, consent, and application access.

## Current status

The D1 schema has been created manually and verified. The Worker scaffold is being established. Authentication endpoints are not yet implemented; do not connect production applications until the OAuth/OIDC flow, token validation, account recovery, rate limiting, and security tests are complete.

## Local development

1. Install Node.js (18 or newer) and npm.
2. Run `npm install`.
3. Configure the D1 binding in `wrangler.toml` using the real database ID from Cloudflare.
4. Run `npm run dev`.

## Deployment

After configuring the D1 binding and custom domain, run `npm run deploy`.

Never commit passwords, API tokens, client secrets, or production credentials.