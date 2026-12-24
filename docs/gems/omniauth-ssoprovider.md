# omniauth-ssoprovider — handover prompt (0.1.2 → 0.2.0)

> **Done:** 0.2.0 was released on 2026-12-24. Kept as a record; do not start a session from it.

Paste this whole file into a Claude session opened in the
`omniauth-ssoprovider` repository (`../omniauth-ssoprovider`, last commit
`3c25193`, version 0.1.2).
Priority: **high** — the README example does not boot.

**State on 2026-12-24 (hub TASK-038/039).** Nothing below has been built yet;
0.1.2 is still the newest release. Re-checked against the hub with omniauth
2.4.3, omniauth-oauth2 1.10.2 and oauth2 2.1.0:

- **solved upstream:** finding 11 (`redirect_uri` with the callback query) and
  finding 8 (a 401 from userinfo). The gem only has to require those versions
  (finding 12);
- **still there:** findings 1–7 and 10;
- **corrected:** finding 9;
- **new:** findings 12 and 13.

---

## Rules for this session

- **This gem is independent.** The hub depends on it, never the other way round.
  Where a spec uses another of my gems, it uses the **official release from
  rubygems.org**, never a `../` folder or a GitHub checkout.
- Work only in this repository; sessions in the other gems run at the same time.
  This gem's own suite is the test. Hub paths below only say where a fact comes from.
- Every change comes with a spec, a CHANGELOG entry and the version bump named
  above. Commit on a branch; merging, pushing, tagging and `gem push` are my steps.

## Who is asking and why

I maintain `omniauth-ssoprovider`, an `OmniAuth::Strategies::OAuth2` subclass
(`lib/omniauth/strategies/ssoprovider.rb`) that logs a Rails app in against a
custom SSO server: authorize → token → `GET user_info_url` → `uid`/`info`/`extra`.
I also build **SecureSSOHub** (`../SecureSSOHub`), the OAuth 2.1 / OpenID
Connect server this strategy is meant to talk to. The hub implements the whole
server side (authorization endpoint with mandatory PKCE, token endpoint issuing
RS256 JWTs and id_tokens, `/api/v1/userinfo`, JWKS, discovery), and its suite
runs **this exact gem** end to end against the in-process hub (TASK-023) as the
proof that the hub honours the contract its client gems expect.

Auditing the gem against the hub found one boot-breaking bug and a set of
gaps between what the strategy does and what an OAuth 2.1 / OIDC client
should do. This is TODO T44 on the hub side. Do not modify the hub from this
session.

## The server contract the strategy must honour (as the hub implements it)

Endpoints, relative to the hub issuer (`client_options.site`, e.g. `https://hub.test`):

- `GET /oauth/authorize` — parameters: `response_type=code`, `client_id`,
  `redirect_uri` (**exact** string match against the registered URI, no extra
  query, no trailing slash; only loopback `http://127.0.0.1`/`localhost` may
  vary the port), `scope` (space-delimited), `state`, `code_challenge` +
  `code_challenge_method=S256` (**mandatory for public clients, honoured for
  confidential ones; `plain` is always refused**), optional `nonce` (echoed
  into the id_token), optional `resource` (RFC 8707: the audience the access
  token is minted for; must be one the hub knows, else `invalid_target`).
  Errors after client and redirect_uri are verified come back to
  `redirect_uri` as `error`, `error_description`, `state`; errors before that
  are rendered by the hub (never redirected). Error codes the strategy will
  see on its callback: `access_denied` (user denied consent, or account
  disabled), `invalid_scope` (scope outside the client's registration or the
  catalogue, or a non-admin asking for `admin:*`), `invalid_request` (PKCE
  problems), `invalid_target`, `unsupported_response_type`. A client pending
  approval or revoked gets `unauthorized_client` **rendered on the hub's own
  page, never redirected** (an unapproved client's redirect URI is not
  trusted), so the strategy never sees it (verified by the hub's TASK-023).
- `POST /oauth/token` — `grant_type=authorization_code`, `code`,
  `redirect_uri` (**identical** to the one sent to `/oauth/authorize`: the bare
  callback URL, no `?code=…&state=…`; the hub still tolerates an extra query
  string here and will stop — hub TODO T56), `code_verifier`, client authentication: confidential clients
  via HTTP Basic (`client_secret_basic`, preferred) **or** body
  (`client_secret_post`); public clients send `client_id` only and **must not**
  send a secret (a public client presenting one is `invalid_client`). Response:
  `access_token` (RS256 JWT, 10 minutes), `token_type: "Bearer"`, `expires_in`,
  `scope`, `refresh_token` **only when `offline_access` was granted**, `id_token`
  **only when `openid` was granted**. `grant_type=refresh_token` rotates: the
  old refresh token is revoked immediately, a new pair is returned; presenting
  a rotated refresh token again revokes the whole family (`invalid_grant`).
  Codes are single-use and expire after 60 s; a replayed code is
  `invalid_grant` and revokes the tokens issued from it.
- `GET /api/v1/userinfo` with `Authorization: Bearer <access_token>` — the
  document this gem hard-codes. The access token must have been minted with
  `resource = {issuer}/api` (otherwise its `aud` is the client id and the hub
  API refuses it with 401). Body:

  ```json
  { "id": "<sso_id>", "sub": "<sso_id>", "name": "…", "email": "…",
    "email_verified": true, "roles": ["admin"] }
  ```

  `id`/`sub`/`roles` always; `name` only with the `profile` scope; `email` and
  `email_verified` only with the `email` scope; `roles` is `["admin"]` or `[]`.
- `GET /oauth/userinfo` — standard OIDC userinfo for the same token (`sub`,
  `name`, `email`, `email_verified` with the same scope gating).
- `GET /.well-known/jwks.json` — RSA public keys (`kid`, `use: "sig"`,
  `alg: "RS256"`; two keys during a rotation). `GET /.well-known/openid-configuration`
  and `/.well-known/oauth-authorization-server` list every endpoint.

Access-token claims (RFC 9068, header `typ: "at+jwt"`, `kid`): `iss`, `sub`
(sso_id), `aud` (the `resource` or the client id), `azp` (client id),
`scope` + `scopes`, `jti`, `iat`, `nbf`, `exp`, `name`/`email`/`email_verified`
(scope-gated; `email_verified` is true once the user confirmed the address),
`admin` (boolean). id_token claims: `iss`, `sub`, `aud` = client
id, `nonce`, `auth_time`, `at_hash`, `exp`, `iat`, `name`/`email`/`email_verified`
(scope-gated).

Scope catalogue: `openid`, `profile`, `email`, `offline_access`, `admin:clients`,
`admin:users`, `admin:tokens`, `admin:audit`, `introspect` (machine only).
A client may only request scopes it was registered with.

## Findings against 0.1.2

1. **Boot bug (blocks the README example).** `provider :ssoprovider, …` makes
   `OmniAuth::Builder` constantize `OmniAuth::Strategies::Ssoprovider`, but the
   class is `SSOProvider` and nothing registers the camelization.
   `config/initializers/omniauth.rb` from the README raises
   `LoadError: Could not find matching strategy for :ssoprovider`. The hub's
   integration spec must mount the strategy **by class** to work around it.
   The unused `OmniAuth.ssoprovider_strategy` helper in `lib/omniauth/ssoprovider.rb`
   does not help.
2. **No PKCE.** `omniauth-oauth2 ~> 1.8` supports `pkce: true` (S256 by default
   via `pkce_options`); the strategy does not enable it. The hub refuses public
   clients without S256 PKCE (`invalid_request`).
3. **No id_token handling.** The token response carries an `id_token` when
   `openid` is requested; the strategy ignores it, sends no `nonce`, and makes
   an extra HTTP round trip to `/api/v1/userinfo` for data the id_token already
   proves.
4. **No `resource` indicator.** Without it the access token's `aud` is the
   client id, so the strategy's `GET /api/v1/userinfo` gets 401 from a hub
   whose API audience is `{issuer}/api`. The strategy needs to send
   `resource={site}/api` by default (configurable) or read userinfo from
   `/oauth/userinfo`, which accepts the client-audience token.
5. **Default scope is unset.** `omniauth-oauth2` sends no `scope` unless
   configured; the hub then applies the client's default scopes, which may not
   include `profile`/`email`, so `info.name`/`info.email` come back `nil`.
6. **`uid` is `raw_info['id'].to_s`**: fine with the hub (`id` = `sub` = sso_id)
   but should fall back to `sub` (OIDC userinfo shape) so the strategy also
   works against `/oauth/userinfo`.
7. **`extra` exposes only `raw_info` and `access_token`**: no `refresh_token`,
   `expires_at`, `id_token` claims, `roles`, `email_verified`.
8. **Errors** — *solved upstream.* `raw_info` rescues `OAuth2::Error` only to
   re-raise it, but with omniauth-oauth2 1.10.2 a 401 from userinfo ends as an
   `invalid_credentials` failure on `/auth/failure`, not a 500 (checked against
   the hub). The rescue can go; keep a spec for it.
9. **Spec suite** (`spec/omniauth/strategies/ssoprovider_spec.rb`): it runs green
   (9 examples on today's dependencies; an earlier version of this file said it
   does not), but it stubs `full_host`, `callback_url` and the session, so it
   passes although `provider :ssoprovider` cannot boot. Nothing goes through
   `OmniAuth::Builder`. `.rubocop.yml` exists, but rubocop is not in the Gemfile.
10. **Packaging**: the README says `require: 'omniauth/strategies/ssoprovider'`;
    Bundler's default require for a gem named `omniauth-ssoprovider` is
    `omniauth-ssoprovider` (with the dash), which does not exist, so
    `gem "omniauth-ssoprovider"` without `require:` loads nothing.
    `required_ruby_version` spans `>= 2.7 < 4`, which shuts out Ruby 4;
    `omniauth-test ~> 0.0.11` is an odd dev dependency. Three built `.gem` files
    and `.rspec_status` are committed.
11. **`redirect_uri` at the token endpoint carries the callback query** —
    *solved by omniauth-oauth2 1.10.2*, which sends the bare callback URL
    (checked against the hub). As found by the hub's TASK-023, 1.9 passes OmniAuth's
    `callback_url` — `full_host + callback_path + query_string` — to the code
    exchange, so the token request says
    `redirect_uri=https://app/auth/ssoprovider/callback?code=…&state=…` while
    the authorization request said the bare URL. The hub accepts it today
    only because Doorkeeper drops the query when comparing; RFC 6749 §4.1.3
    requires identical values and the hub will enforce it (T56).
12. **Dependency floors let vulnerable versions in** (2026-12-24). The gemspec
    allows omniauth 2.1 and omniauth-oauth2 1.8, and through them oauth2 2.0.x:
    host-header injection in omniauth before 2.2.0 (CVE-2026-63183), slow auth
    hashes before 2.4.3 (GHSA-hrv3-7rwv-g99h), and, **critical**, OAuth logins
    leaking across redirects in oauth2 before 2.1.0 (GHSA-h4fh-g8xf-8255). The
    committed `Gemfile.lock` has omniauth 2.1.4 and oauth2 2.0.17.
13. **Callback host** (2026-12-24). OmniAuth 2.4 warns when it builds the callback
    URL from the request's `Host` header, which a client can forge, and asks for
    `OmniAuth.config.full_host` or `OmniAuth.config.allowed_hosts`. The README
    mentions neither.

## Requested changes

1. Register the name: `OmniAuth.config.add_camelization "ssoprovider",
   "SSOProvider"` in `lib/omniauth/strategies/ssoprovider.rb`, next to the class, so
   it also works for apps that keep today's
   `require: "omniauth/strategies/ssoprovider"` (the hub does). Add
   `lib/omniauth-ssoprovider.rb` that requires it, so both
   `gem "omniauth-ssoprovider"` and `provider :ssoprovider` work with no
   `require:` option. Drop `OmniAuth.ssoprovider_strategy`. Fix the README.
2. `option :pkce, true` (S256). Document that the hub, and OAuth 2.1 in
   general, require it; allow `pkce: false` only explicitly.
3. `option :scope, "openid profile email"` as the default; document
   `offline_access` (refresh token) and the `admin:*` scopes (admins only).
4. `option :resource, nil` → when set (default: `"#{site}/api"` **only if**
   `user_info_url` is the hub API path; otherwise nil), add `resource` to
   `authorize_params`. Document the RFC 8707 relationship between `resource`
   and the token's `aud`.
5. OIDC support:
   - generate a `nonce` per authorization (store in session like `state`),
     send it, and when the token response carries an `id_token`, verify it:
     signature against `{site}/.well-known/jwks.json` (fetch with `kid`
     selection, cache with a short TTL, refetch on unknown `kid`), `iss` =
     `site` (or an explicit `issuer` option), `aud` includes the client id,
     `nonce` matches, `exp`/`iat` with leeway; a failing id_token is an
     OmniAuth failure (`fail!(:invalid_id_token)`), never silently ignored;
   - expose the verified claims as `extra['id_token']` (claims Hash) and use
     `sub` as `uid` when present;
   - option `userinfo: true|false` (default true): with a verified id_token
     and `userinfo: false`, skip the HTTP call and build `info` from the
     id_token claims.
   Use `jwt` (`>= 2.8, < 4`) as a runtime dependency; do not add
   `rack-jwt-verifier` (it is a resource-server tool).
6. `info`: `name`, `email`, and add `email_verified` (top-level in OmniAuth's
   info schema is not standard, so put it in `extra`), plus `nickname` left
   nil. `extra`: `raw_info`, `access_token`, `refresh_token`, `expires_at`
   (Integer epoch), `id_token` (claims), `roles` (Array, `[]` default),
   `email_verified`, and `scope` (Array of the **granted** scopes, from the
   token response's `scope` parameter, which the hub always sends). Consumers
   such as `omniauth_syncer` need `scope` to tell "scope not granted" (so
   `info.email` is nil) from "value cleared on the hub"; without it they must
   fall back to key presence in `raw_info`.
   **Roles gap (open, T44):** the hub sends `roles` only in
   `/api/v1/userinfo`. The id_token and `/oauth/userinfo` carry no roles (the
   access token has an `admin` boolean), so with `userinfo: false` or
   `user_info_url: "/oauth/userinfo"` a hub admin would appear as `roles: []`.
   `omniauth_syncer` 0.2.0's `Mappings::ADMIN` then revokes admin for real
   admins. Do not let `[]` stand for "unknown". Options: leave the
   `extra.roles` key out when the source sent no roles (`ADMIN` leaves the
   attribute untouched when the key is absent — the syncer's preference), fall
   back to the access token's `admin` claim, or wait for the hub to add a
   roles claim to the id_token / OIDC userinfo. Report the choice in the note
   back.
7. `uid`: `raw_info['sub'] || raw_info['id']`, stringified.
8. Failure handling: drop the re-raising rescue in `raw_info` (finding 8) and pin
   the behaviour with a spec; map the authorize-callback `error`
   parameter through `omniauth-oauth2`'s existing `CallbackError` (it already
   does `fail!(error, …)`; verify `access_denied` and `invalid_scope` reach
   `omniauth.error.type` — `unauthorized_client` never reaches the callback).
   Document what each hub error means for the app.
9. Token endpoint authentication: keep `oauth2`'s default `auth_scheme:
   :basic_auth` (the hub prefers `client_secret_basic`); for public clients
   document `client_secret: nil` and make sure no empty Basic header is sent
   (verify how `oauth2` behaves with a nil secret; if it sends `Basic
   base64("id:")` the hub refuses it as `invalid_client`, so switch to
   `auth_scheme: :request_body` with only `client_id` when the secret is nil).
10. Spec suite, from scratch, green:
    - unit: defaults (`pkce`, `scope`, URLs), `authorize_params` contains
      `code_challenge`/`S256`/`nonce`/`resource`, `uid`/`info`/`extra` mapping
      from a hub-shaped userinfo document (with and without `profile`/`email`);
    - request phase and callback phase through `Rack::Test` +
      `OmniAuth::Builder` in a minimal Rack app with `Rack::Session::Cookie`,
      WebMock stubbing `/oauth/token`, `/api/v1/userinfo`, `/.well-known/jwks.json`
      with a real RSA key pair generated in the spec: happy path (auth hash as
      documented), tampered `state` → `csrf_detected`, `error=access_denied`
      → failure, bad id_token signature/nonce/aud → `invalid_id_token`,
      userinfo 401 → `invalid_credentials`;
    - a fixture builder that mints hub-shaped access tokens and id_tokens
      (claims listed above) so the specs stay aligned with the hub contract.
11. Packaging: `required_ruby_version >= 3.1` without an upper bound; drop
    `omniauth-test`; rubocop in the Gemfile and in CI; Ruby 3.4 and 4.0 in the CI
    matrix; remove the committed `.gem` files and `.rspec_status`; version 0.2.0.
    CHANGELOG: `[0.2.0]` with the changed defaults (`pkce`, `scope`) and raised
    floors under "Breaking", and upgrade notes from 0.1.2: what a host app can
    now delete (`require:`, mounting by class, `pkce: true`, `scope`,
    `authorize_params`). Remove the placeholder `[Unreleased]` bullets. README rewritten around the hub flow:
    Rails setup (`provider :ssoprovider, id, secret, client_options: { site: }`),
    public vs confidential client, scopes, `resource`, what is in the auth
    hash, how to use `extra['access_token']` against a service protected by
    `rack-jwt-verifier`, refresh tokens (the strategy does not refresh; show
    the `oauth2` snippet), and the error table.
12. Exact `redirect_uri` in the code exchange (finding 11): no override needed
    with omniauth-oauth2 >= 1.10.2; a spec asserts that the token request's
    `redirect_uri` equals the authorization request's.
13. Dependency floors (finding 12): `omniauth ~> 2.4, >= 2.4.3`,
    `omniauth-oauth2 ~> 1.10, >= 1.10.2`, `oauth2 >= 2.1.0, < 3`; refresh or
    drop the committed `Gemfile.lock`; run `bundler-audit` in CI. The next
    omniauth-oauth2 changes `CallbackError` (its changelog, "Unreleased"): read
    the error through `error` and `error_description`.
14. README: show `OmniAuth.config.allowed_hosts` (or `full_host`) in the Rails
    setup and say why (finding 13).

## How the hub uses the gem (background, not part of this session)

The hub's TASK-023 spec (`spec/integration/omniauth_ssoprovider_flow_spec.rb`,
plumbing in `spec/support/omniauth_client_flow.rb`) mounts 0.1.2 in a minimal
Rack client app, routes the strategy's HTTP calls to the in-process hub with
WebMock `to_rack`, drives sign-in and consent with an integration session, and
feeds the code+state redirect back to the client callback. It asserts `uid ==
user.sso_id`, `info.name/email`, `extra.access_token` decodes with the hub
JWKS, the 0.1.2 auth-hash shape (`provider`, `uid`, `info`, `credentials`,
`extra.raw_info`/`access_token`), and the negative flows (tampered state →
`csrf_detected`, denied consent → `access_denied`, pending client stopped at
the hub). With 0.1.2 the host app has to supply what findings 1, 2, 4 and 5
describe: mount by class, `pkce: true`, `scope: "openid profile email"`,
`authorize_params: { resource: "https://hub.test/api" }`. After the release the
hub bumps the gem, switches to `provider :ssoprovider` and drops those options
where the new defaults cover them. The hub has a `pending` example that mounts
`provider :ssoprovider`; it turns into a failure once the lookup works, which is
the signal to do that.

## Definition of done

- Findings 1–13 addressed, spec suite green, rubocop clean, README and
  CHANGELOG updated, 0.2.0 committed on a branch and `gem build` clean.
  The repo has no tags yet; I tag `v0.2.0` when I release.
- End with a short summary for me: the final option names and defaults
  (`pkce`, `scope`, `resource`, `userinfo`, `issuer`), how a nil client secret
  is sent to the token endpoint, and anything the hub does that made the
  client side awkward (feeds the hub's TODO.md).
