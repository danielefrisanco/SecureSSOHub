# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **Production deployment on one Docker host:** `docker-compose.prod.yml` with Caddy (automatic
  TLS certificates), started with `bin/production` and configured in one file. The README has
  the runbook: first deploy, updates, backup and restore, using your own proxy or database.
- **The audit log can no longer be changed by the hub itself:** in production it connects with a
  database role that may only add to the log and read it. `bin/rails hub:db:check` verifies it.
- `GET /ready` tells whether the hub can serve traffic: database, cache and signing key.
- Production logs are JSON, one line per request with the request id, client and user, and never
  a token, code, password or email address. `LOG_FORMAT=text` brings the old format back.
- `TRUSTED_PROXIES`: the proxies whose word the hub takes for a visitor's address.

### Changed

- **Development now needs a `.env` file:** `cp .env.example .env`. The database password is no
  longer in `docker-compose.yml` and `config/database.yml`, and PostgreSQL listens on
  `127.0.0.1` only.
- The image starts Puma directly instead of through `rails server`. `MIGRATE_ON_START=false` stops
  it from migrating the database first.
- `header_guard` 0.4.0 now sends the Content Security Policy too, so all security
  headers come from one place. The policy on the hub's pages is unchanged; JSON
  answers no longer carry one.
- Tested end to end with `omniauth-ssoprovider` 0.2.1. **Client apps should update to
  it:** it needs only the client id, the client secret if there is one, and the hub's
  address. It checks the id_token, and no longer allows `omniauth` and `oauth2` versions
  with known holes.

### Security

- **If your service verifies the hub's tokens with `rack-jwt-verifier`, update it to
  0.4.0 and set `require_typ: "at+jwt"`.** Without it, a service whose audience is the
  client id accepts an id_token as an access token. The hub's own API refused those
  already, and now checks the type as well.
- API requests refused with 401 now carry the security headers.
- The PKCE `code_verifier` is no longer written to the log.

### Fixed

- The test suite passes on CI again.

## [0.1.0] - 2026-12-24
First version: a working OAuth 2.1 / OpenID Connect hub. It is not ready for
production yet; what is missing is listed in `TODO.md`.

### Added

- **Sign-in with the hub:** authorization code flow with mandatory PKCE, a consent
  page that remembers the answer, and administrator-only scopes.
- **Tokens:** RS256 access tokens valid for 10 minutes, id_tokens, refresh tokens
  that change on every use, and a machine grant (`client_credentials`) whose tokens
  carry no user data.
- **Ending access:** token revocation and introspection; changing a password or
  disabling an account signs the user out everywhere.
- **Clients:** a registry with an approval step, and dynamic client registration
  (RFC 7591) with the policies `approval` (default), `open` and `closed`.
- **Discovery:** OpenID and OAuth metadata documents, and a JWKS with signing key
  rotation.
- **Userinfo:** `/api/v1/userinfo`, protected by `rack-jwt-verifier`.
- **Accounts:** passwords of 12 or more characters with a breached-password check,
  email confirmation, lockout, session timeout, and mail over SMTP.
- **Operations:** an append-only audit log, rate limits on the OAuth endpoints and
  account forms, and Redis as the shared cache.

### Security

- Updated all third-party gems and Ruby to 3.4.13: 99 known advisories are now 0.
  Three of the holes could be reached in the hub and now have tests: a forged client
  address, a redirect to an unregistered address after denying consent, and tokens
  with an invalid `nbf`.
- Strict security headers with a nonce-based Content Security Policy.

### Known issues

- An administrator can create an approved client on `/oauth/applications` without an
  entry in the audit log (`TODO.md` T64).
- In development and test, the first sign-in after a start can fail with 422; trying
  again works (T63, heartcombo/devise#5844).
- The token endpoint answers `unauthorized_client` with 401 instead of 400 (T58).

### Deploying

- Run `bin/rails db:migrate` and rebuild the Docker image.
- Set the variables marked as required in the README, among them `HUB_ISSUER`,
  `OIDC_SIGNING_KEY`, `REDIS_URL`, `SMTP_ADDRESS` and `MAILER_FROM`.
