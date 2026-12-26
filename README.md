# Secure SSO Hub

A Ruby on Rails application that acts as a central Single Sign-On (SSO) provider: it owns the
user accounts (Devise), authenticates people, and issues signed JWTs that client applications and
services trust. The target architecture — an OAuth 2.1 / OpenID Connect authorization server with an
MCP endpoint for agents — is described in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md); the
current-state audit is in [`docs/AUDIT.md`](docs/AUDIT.md) and the backlog in [`TODO.md`](TODO.md).

## Building blocks

| Concern | Implementation |
|---|---|
| Framework | Rails 8.1, Ruby 3.4.13, PostgreSQL 17 |
| User accounts | [Devise](https://github.com/heartcombo/devise) |
| Identity | each user has a stable `sso_id` (UUID) used as the token subject, decoupled from the email |
| Authorization server | [Doorkeeper](https://github.com/doorkeeper-gem/doorkeeper) + doorkeeper-openid_connect behind `app/services/oauth`; RS256 access tokens via doorkeeper-jwt (`OAuth::TokenPayload`) |
| Token verification on the hub's own API | [`rack-jwt-verifier`](https://rubygems.org/gems/rack-jwt-verifier) |
| Security headers / CSP | [`header_guard`](https://rubygems.org/gems/header_guard) |
| Reference client (tests, docs) | [`omniauth-ssoprovider`](https://rubygems.org/gems/omniauth-ssoprovider) |

## The SSO flow

1. A client application redirects the user to the hub's authorization endpoint.
2. The hub authenticates the user with Devise (and asks for consent).
3. The client exchanges the authorization code for a signed JWT at the token endpoint.
4. The client verifies the token (via the hub's JWKS) and establishes its own session.

The endpoints are being built phase by phase; see `TODO.md` for what exists today.

## Development

```bash
cp .env.example .env                         # the local database password; read by docker compose and Rails
docker compose up -d db redis                # PostgreSQL 17 on 127.0.0.1:5432, Redis on 127.0.0.1:6379
bundle install
bin/rails db:prepare
bundle exec rspec
```

Or run everything in containers with `docker compose up --build`.

`deploy/smoke-test.sh` starts the production stack (below) with throwaway settings on spare ports, checks it
and removes it again. CI runs it too.

## Configuration

All configuration comes from environment variables; there are no fallback values for secrets. A value the hub
does not understand stops the boot with a message that names the variable. In production they are set in one
file, see [Production deployment](#production-deployment).

| Variable | Purpose |
|---|---|
| `SECRET_KEY_BASE` | signs and encrypts sessions and mail links; required in production |
| `SECURE_SSO_HUB_DATABASE_PASSWORD` | password of the database role the hub connects as in production |
| `SECURE_SSO_HUB_DATABASE_USER` / `SECURE_SSO_HUB_DATABASE` | that role (default `secure_sso_hub`) and the database (default `secure_sso_hub_production`) |
| `POSTGRES_HOST` / `POSTGRES_PORT` | the database server (default `db`, 5432; the port applies in production only) |
| `POSTGRES_PASSWORD` | development and test: password of the local `postgres` user. Production: password of the tables' owner, which only the migration uses |
| `DATABASE_URL` | the whole connection in one value, for running the image without the compose file; wins over the variables above |
| `REDIS_URL` | Redis for the shared `Rails.cache` (rate limits, readiness), e.g. `redis://redis:6379/0`; required in production — the hub refuses to boot without it. Development defaults to `redis://localhost:6379/0` (the compose `redis` service); tests use an in-memory store |
| `HUB_ISSUER` | canonical https URL of this hub, e.g. `https://sso.example.com` — the OAuth/OIDC `iss` and the base of every discovery URL; required outside development/test |
| `OIDC_SIGNING_KEY` | active RSA private key (≥ 2048 bits) that signs access and id tokens — PEM, or the PEM base64-encoded on one line; required outside development/test (an ephemeral key is generated there) |
| `OIDC_SIGNING_KEY_PREVIOUS` | the previous signing key during a rotation (same format); stays published in the JWKS so tokens it signed still verify |
| `OAUTH_REFRESH_TOKEN_TTL` | absolute lifetime of a refresh token in seconds, counted from the authorization code it descends from (default 2592000 = 30 days); access tokens live 10 minutes, codes 1 minute |
| `OAUTH_REGISTRATION_POLICY` | dynamic client registration (`POST /oauth/register`, RFC 7591): `approval` (default) — new clients wait for an administrator; `open` — public (PKCE) clients are usable at once; `closed` — no endpoint, not advertised in discovery. Any other value stops the boot |
| `OAUTH_REGISTRATION_IP_LIMIT` | registration attempts per source address and hour (default 20); beyond it `429` — see [Rate limits](#rate-limits) |
| `OAUTH_TOKEN_RATE_LIMIT` | `POST /oauth/token` requests per client and address, per minute (default 300) |
| `OAUTH_REVOKE_RATE_LIMIT` | `POST /oauth/revoke` requests per client and address, per minute (default 60) |
| `OAUTH_INTROSPECT_RATE_LIMIT` | `POST /oauth/introspect` requests per client and address, per minute (default 1200) |
| `SIGN_IN_RATE_LIMIT` | sign-in attempts per address, per minute (default 20) |
| `SIGN_IN_EMAIL_RATE_LIMIT` | sign-in attempts per submitted email, per minute (default 10) |
| `ACCOUNT_MAIL_RATE_LIMIT` | password-reset, unlock and confirmation requests per address, per hour (default 20) |
| `ACCOUNT_MAIL_EMAIL_RATE_LIMIT` | password-reset, unlock and confirmation requests per submitted email, per hour (default 5) |
| `SMTP_ADDRESS` | host of the SMTP server that sends the hub's mail (confirmation, password reset, unlock); required in production — the hub refuses to boot without it. See [Accounts and mail](#accounts-and-mail) |
| `SMTP_PORT` | SMTP port (default 587, STARTTLS); `465` means TLS from the first byte |
| `SMTP_USERNAME` / `SMTP_PASSWORD` | SMTP login, if the server wants one; with a username set, the connection must be encrypted (STARTTLS required) or nothing is sent |
| `MAILER_FROM` | sender of the hub's mail, e.g. `Secure SSO Hub <no-reply@sso.example.com>`; required in production |
| `PASSWORD_BREACH_CHECK` | what happens when the breached-password service cannot be reached: `warn` (default) — accept the password and log a warning; `block` — refuse it until the service answers; `off` — never check (hosts without internet access). Any other value stops the boot |
| `TRUSTED_PROXIES` | addresses or CIDR ranges of your reverse proxies, separated by commas: whose word the hub takes for a visitor's address. Default: every loopback and private range; the production compose file sets it to Caddy's network |
| `READINESS_CACHE` | what [`/ready`](#health-checks) says when Redis is down: `optional` (default) — still ready, "degraded"; `required` — not ready (503) |
| `LOG_FORMAT` | `json` — one object per line (default in production); `text` — Rails' own lines (default elsewhere). See [Logs](#logs) |
| `RAILS_LOG_LEVEL` | `info` (default in production), `warn`, `error`, or `debug`, which adds every SQL statement |
| `WEB_CONCURRENCY` / `RAILS_MAX_THREADS` | Puma worker processes (default 1) and threads per worker (default 3) |
| `MIGRATE_ON_START` | whether a container running the server migrates the database first (default `true`); the production compose file sets `false` and has a step of its own |
| `RAILS_MASTER_KEY` | Rails credentials (nothing in the hub needs them today) |

### Accounts and mail

**Creating an account.** There is no public sign-up: an administrator creates accounts from a console.
The hub then mails the person a confirmation link, and they cannot sign in until they follow it — that
is what lets every token and userinfo response say `email_verified: true`. A link works for 3 days;
after that, "Didn't receive confirmation instructions?" on the sign-in page sends a new one. Changing
an account's email works the same way: the new address gets a link, and the old one stays in use until
it is confirmed.

```ruby
User.create!(email: "ada@example.com", name: "Ada Lovelace", password: "<12 or more characters>")
# The very first administrator, before mail is set up — no confirmation needed:
User.new(email: "admin@example.com", name: "Admin", password: "<…>", is_admin: true).tap(&:skip_confirmation!).save!
```

**Passwords.** At least 12 characters; length protects better than rules about digits and symbols.
A new password is also refused if it has appeared in a known data breach — attackers try those first.
The hub asks [Have I Been Pwned's Pwned Passwords](https://haveibeenpwned.com/Passwords) (free, no
account) without ever sending the password: it sends only the first 5 characters of the password's
SHA-1 hash, gets back every leaked hash that starts with them (padded with decoys, so even the size of
the answer says nothing), and compares locally.

```mermaid
sequenceDiagram
    participant U as User
    participant H as Hub
    participant P as Pwned Passwords API
    U->>H: new password
    H->>H: SHA-1 → 5BAA6 + 1E4C9B93F3F0682250B6CF8331B7EE68FD8
    H->>P: GET /range/5BAA6 (only the first 5 characters)
    P-->>H: ~800 hash endings + decoys
    H->>H: is 1E4C9…FD8 among them?
    H-->>U: accepted, or "appeared in a data breach"
```

If the service cannot be reached (3-second timeouts), `PASSWORD_BREACH_CHECK` decides: `warn` keeps
password changes working during an outage and logs it; `block` refuses passwords until the check works
again; `off` is for hosts that never reach the internet. We recommend `warn`.

**Mail.** Any SMTP server works — your provider's, or a local relay — set with the `SMTP_*` variables
and `MAILER_FROM`. Production refuses to boot without a server and a sender, because without mail no
account could be confirmed or recovered; a mail that cannot be delivered fails the request rather than
vanishing. Links in mail point at `HUB_ISSUER`. In development, mail is written to `tmp/mails/<address>`
instead of being sent: open the file and follow the link.

### Dynamic client registration

Clients — MCP agents above all — find `registration_endpoint` in the discovery documents and register
themselves with RFC 7591 metadata (`client_name`, `redirect_uris`, `token_endpoint_auth_method`: `none` for
a public PKCE client, `client_secret_basic`/`client_secret_post` for a confidential one, `scope`, …). A
confidential client receives its `client_secret` once, in the response. Registration never grants
`admin:*` or machine scopes, nor the machine grant; the same `client_name` with the same `redirect_uris`
is refused for 24 hours.

With the default `approval` policy the client is `pending`: it cannot sign anyone in or obtain tokens
until an administrator approves it. Until the admin UI exists (Phase 3), from a console:

```ruby
OAuth::Clients.list(state: :pending)   # review: name, redirect URIs, scopes, contacts, registration_ip
OAuth::Clients.approve("<client_id>", by: User.find_by!(email: "<admin email>"))
OAuth::Clients.revoke("<client_id>", by: User.find_by!(email: "<admin email>"))   # refuse (final)
```

### Rate limits

The token, revocation, introspection and registration endpoints and the sign-in, password-reset,
unlock and confirmation forms are rate limited with Rails' `rate_limit`, counted in the shared cache (Redis, `REDIS_URL`).
Each limit is a positive integer of requests per key and window, set by the variables above; anything
else stops the boot, so a typo cannot lift a limit.

- **OAuth endpoints** count a request that names an approved client per client *and* address, everything
  else (no `client_id`, an unknown or unapproved one) per address. Beyond the limit they answer `429`
  with `{"error": "temporarily_unavailable"}`, `Retry-After` (the window, in seconds) and `no-store`.
- **Account forms** count per address and per submitted email (hashed before it reaches the cache).
  Beyond the limit the form is shown again with `429`, `Retry-After` and a message that says nothing about
  whether the account exists. Failed-attempts lockout still applies on top.

Every attempt counts, accepted or refused. If Redis cannot be reached, nothing is counted and requests
go through: an outage of the cache does not stop sign-in or token issuance. Behind a reverse proxy, the
hub must know the proxy (`TRUSTED_PROXIES`) to count the visitor's address and not the proxy's.

### Key rotation

Every token carries the `kid` (RFC 7638 thumbprint) of the key that signed it; clients and resource
servers verify against `https://<hub>/.well-known/jwks.json`, which lists the active key and, during a
rotation, the previous one.

```bash
bin/rails hub:keys:generate     # prints a new key as OIDC_SIGNING_KEY=<base64 PEM> plus its kid
bin/rails hub:keys:show         # kids of the keys the running app has loaded
```

1. Generate a new key. Set `OIDC_SIGNING_KEY_PREVIOUS` to the *current* value and `OIDC_SIGNING_KEY`
   to the new one; deploy. New tokens are signed with the new key; the JWKS lists both.
2. Wait at least the longest token lifetime (refresh tokens included) plus the clients' JWKS cache
   TTL (5 minutes by default).
3. Remove `OIDC_SIGNING_KEY_PREVIOUS`; deploy. The old key disappears from the JWKS.

## Production deployment

One Docker host runs everything: `docker-compose.prod.yml` starts the hub, its database and cache, and
[Caddy](https://caddyserver.com), which gets a TLS certificate by itself and renews it. All settings are in one
file that you create, `deploy/production.env`.

```mermaid
flowchart LR
    V([Visitors and apps]) -- "https" --> C
    subgraph host [Your Docker host]
        subgraph edge [network: edge]
            C[caddy<br/>TLS certificate]
        end
        C -- "http" --> W[web<br/>the hub]
        subgraph data [network: data, no way in or out]
            D[(db<br/>PostgreSQL)]
            R[(redis<br/>rate limits)]
            M[migrate<br/>runs once per deploy]
        end
        W -- "own role: cannot change<br/>the audit log" --> D
        W --> R
        M -- "owner of the tables" --> D
    end
    W -. "mail, breached-password check" .-> I([Internet])
```

Only Caddy can be reached from outside. The hub talks to the database as a role that can read and write its
data but only *add* to the audit log, so even a hub that has been broken into cannot rewrite what happened.
Migrations need more rights, so they run in a container of their own that exits before the hub starts.

### First deploy

You need a Linux host with Docker and its compose plugin (tested with 2.3 and 5.8), ports 80 and 443 open, a
host name whose DNS points at it, and an SMTP server.

1. Create the settings file and fill in its first part. The comments in it say how to generate each key and
   password.

   ```bash
   cp deploy/production.env.example deploy/production.env && chmod 600 deploy/production.env
   ```

2. Start everything. `bin/production` is `docker compose` with the production files, so every compose command
   works with it. Settings come from that file alone: variables of the same name in your shell are ignored.

   ```bash
   bin/production up -d --build
   ```

3. Check it: the first command must say `"status":"ready"`, the second that the audit log is append-only.

   ```bash
   curl https://sso.example.com/ready
   bin/production exec web bin/rails hub:db:check
   ```

4. Create the first administrator: `bin/production exec web bin/rails console`, then the last line under
   [Creating an account](#accounts-and-mail).

If a step fails, `bin/production ps` shows which container is unhealthy and `bin/production logs web` says why;
a missing setting is named before anything starts.

### Everyday operation

| Task | How |
|---|---|
| Deploy a new version | `git pull`, then `bin/production up -d --build`. It migrates first; if that fails, the new hub does not start. Expect a few seconds of downtime |
| Change a setting | edit `deploy/production.env`, then `bin/production up -d` |
| Follow the logs | `bin/production logs -f web` |
| Rotate the signing key | [Key rotation](#key-rotation), with both values in `deploy/production.env` |
| Rotate the hub's database password | change `SECURE_SSO_HUB_DATABASE_PASSWORD`, then `bin/production up -d` |
| Rotate the owner's database password | `bin/production exec db psql -U postgres -c '\password'`, then change `POSTGRES_PASSWORD` to match |
| Stop, keeping all data | `bin/production down` (with `-v` it **deletes** the database) |

**Back up** the database every day and copy the file to another machine. It holds every email address and
password hash, so keep it outside this directory and readable by you alone. Keep a copy of `deploy/production.env`
as well, apart from the backups: without its keys a restored hub signs everyone out and its tokens stop
verifying.

```bash
mkdir -p ~/hub-backups && chmod 700 ~/hub-backups
bin/production exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > ~/hub-backups/hub-$(date +%F).dump
```

**Restore**, on the same host or a new one with the same `deploy/production.env`. This replaces whatever is in
the database; the last command migrates it if needed and gives the hub's role its rights back.

```bash
bin/production stop web caddy
bin/production up -d db
bin/production exec -T db sh -c \
  'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists --no-owner --no-privileges' \
  < ~/hub-backups/hub-2026-12-26.dump
bin/production up -d
```

### Variations

These settings belong to the compose file, not to the hub. The defaults suit a host that runs only the hub.

| Variable | Purpose |
|---|---|
| `HUB_HOST` | public host name; also makes `HUB_ISSUER` (`https://<HUB_HOST>`) |
| `HUB_TLS` | where the certificate comes from: an email address — Let's Encrypt; `internal` — Caddy's own CA, for tests and intranets; `/path/cert.pem /path/key.pem` — your own files, mounted into `caddy` with an override file |
| `HUB_IPV6` | set to `true` if the host name also has an IPv6 address (AAAA record). Otherwise Docker hides the addresses of IPv6 visitors and they all share one rate limit |
| `HUB_HTTP_PORT` / `HUB_HTTPS_PORT` | ports Caddy publishes (80, 443). Let's Encrypt needs the defaults |
| `HUB_EDGE_SUBNET` | address range of the network between Caddy and the hub (`10.213.47.0/24`); change it if your network uses that range |
| `HUB_IMAGE` | image to run, e.g. from your registry (`secure-sso-hub:latest`, built here) |
| `HUB_HTTP_BIND` | with your own proxy: where the hub listens for it (`127.0.0.1:3000`) |
| `POSTGRES_USER` / `PGSSLMODE` | with a database elsewhere: the tables' owner (`postgres`), and `require` or `verify-full` for TLS |
| `LOG_MAX_SIZE` / `LOG_MAX_FILES` | how much log Docker keeps per container (`10m`, 5 files) |

- **You already have a reverse proxy.** `bin/production -f deploy/compose.own-proxy.yml up -d web` leaves Caddy
  out and publishes the hub on `127.0.0.1:3000`. The proxy must set `X-Forwarded-For` to the visitor's address and
  remove the `Forwarded` and `Client-Ip` headers visitors send. Nobody else may reach that port: whoever does
  can claim any address.
- **Database or Redis elsewhere.** Set `POSTGRES_HOST` (and `POSTGRES_USER`, `POSTGRES_PORT`, `PGSSLMODE`) or
  `REDIS_URL`, and start as usual. The database must exist, and its owner (`POSTGRES_USER`) must be allowed to
  create roles; it need not be a superuser. The `db` and `redis` containers still start and stay unused. Back up
  the external database with its own tools: the commands above are for the `db` container.
- **Anything else.** Put it in a compose file of your own and add it: `bin/production -f my-override.yml up -d`.

### Health checks

| Path | Question | Answer |
|---|---|---|
| `/up` | Is the process alive? | `200` as soon as the hub has booted |
| `/ready` | Can it serve traffic? | `200` or `503`, and what works: `{"status":"ready","checks":{"database":"ok","cache":"ok","signing_key":"ok"}}` |

Without the database or the signing key, `/ready` answers `503` with `"status":"unavailable"`. Without Redis it
answers `200` with `"status":"degraded"`, because sign-in and tokens keep working and only the rate limits stop
counting: alert on it, but keep the hub in service. `READINESS_CACHE=required` makes that a `503` too. The reason
for a failure is in the log, not in the answer. Docker asks `/ready` every 10 seconds.

### Logs

In production the hub writes one JSON object per line to stdout, one line per request:

```json
{"time":"2026-12-26T11:39:57.818Z","level":"info","request_id":"9e921a30-b202-447d-b9cb-98837108d0c2","event":"request","method":"POST","path":"/oauth/token","status":200,"duration_ms":69.9,"ip":"198.51.100.7","client_id":"BYPF2rfhDb95rXIrqLi","sub":"0d7262a3-df09-474d-8b72-64d14a37e191"}
```

- `request_id` is on every line written during the request, and in the audit log, so the two can be matched.
- `client_id` is there when the request names an approved client or carries its token; `sub` when the user is
  known (signed in, or the token's). They say who the request was *for*, even if it was refused.
- The hub logs no token, code, password, email address or query string, at any level. As a second line of defence,
  what a library puts into a message is masked as `[FILTERED]` where it can be recognised: values named in
  `config/initializers/filter_parameter_logging.rb`, JWTs, Authorization headers and email addresses.
- `error` is the class of the exception that ended the request. If it ends in a 5xx, the exception has an entry of
  its own with message and backtrace. After a 4xx the class is all there is: the message would quote the request,
  for example a password with a stray `%` in it.
- A request that ends in a 5xx has level `error`. Healthy checks of `/up` and `/ready`, static files and
  oversized registrations (413) are not logged.

`LOG_FORMAT=text` switches to Rails' own format, which is easier on the eye and prints request parameters
(sensitive ones filtered, but a malformed request may be quoted as it is). Use it to look at a problem, not for
good.

## Task workflow

This repository uses the harness plugin: `tasks/` holds the task files, `.harness/rules/` the
rules, and `.harness/progress.md` the log. See `CLAUDE.md`.
