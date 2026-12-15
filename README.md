# Reverb Daily Media Identity (IDRDM)

Central identity and single sign-on service for Reverb Daily Media platforms.

## Architecture

- Cloudflare Worker: `idrdm`
- Production issuer: `https://identity.reverbdailymedia.co.za`
- Cloudflare D1: `reverb-identity-db`
- OAuth 2.0 Authorization Code flow with PKCE (S256).
- OpenID Connect for verified identity claims.
- ES256-signed ID tokens; private signing keys remain in Worker secrets.
- Each relying platform has its own registered OAuth client and exact redirect URI allowlist.

## Current implementation status

The Worker foundation and database connectivity check are in place. Authentication is intentionally disabled until registration, verification, session management, OAuth/OIDC endpoints, key rotation, abuse controls, and security tests are implemented.

The existing D1 tables were created manually before migration tracking was introduced. The first migration adds a migration ledger without altering existing account data.

## Deploy

1. Install Node.js 18+ and npm.
2. Run `npm install`.
3. Confirm the D1 binding in `wrangler.toml`.
4. Apply the baseline migration: `npx wrangler d1 execute reverb-identity-db --remote --file=migrations/0001_schema_migrations.sql`.
5. Deploy with `npm run deploy`.

## Security

- Never commit passwords, API tokens, signing keys, or production credentials.
- Do not expose database credentials or signing keys to client-side applications.
- Do not connect production relying parties until the complete OAuth/OIDC flow is tested.
- Use exact HTTPS redirect URI matching and PKCE S256.
