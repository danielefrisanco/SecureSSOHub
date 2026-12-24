# jwt_auth_client — handover prompt (0.2.1 → 0.2.2, then parked)

> **Done:** 0.2.2 was released on 2026-12-24. Kept as a record; do not start a session from it.

Paste this whole file into a Claude session opened in the `jwt_auth_client`
repository (`../jwt_auth_client`, last commit `85b34f0`, version 0.2.1, branch
`jwt-3-support` with uncommitted changes).
Priority: medium for 0.2.2 (it unblocks a security fix in other apps), low after.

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

I maintain `jwt_auth_client`: `TokenIssuer` (HS256/384/512 JWTs), the `Issuable`
mixin, `HttpClient` (Faraday, one token per request) and boot-time configuration
validation. I also build **SecureSSOHub** (`../SecureSSOHub`), an OAuth 2.1 /
OpenID Connect server. The hub does **not** use this gem (removed in its
TASK-019: a hub signs with a private key and publishes a JWKS).

The gem is **parked** (decided 2026-09-27, hub `TODO.md` T12): 0.2.x is the final
HMAC-only line, no new features. Parked still means it must not hold others back,
and up to 0.2.1 it does: `jwt ~> 2.8` keeps every application that uses it on
ruby-jwt 2.x, which has no fix for
[GHSA-gp6v-qjfx-hrxc](https://github.com/advisories/GHSA-gp6v-qjfx-hrxc) (low; a
token with a non-numeric `nbf` skips the not-before check; fixed in 3.3.1). The
gem only signs tokens, so it is not vulnerable itself. It also cannot be
installed next to jwt 3, which the hub now runs.

## What is already done (hub session, 2026-12-24)

On branch `jwt-3-support`, **not committed**:

- gemspec: `jwt >= 2.8, < 4`; `version.rb`: 0.2.2; no change to the public API or
  to the tokens;
- CHANGELOG: `[0.2.2] - Unreleased`;
- `gemfiles/jwt_2.gemfile` and a CI matrix that runs both jwt majors, plus Ruby 4.0;
- specs: the gemspec allows jwt 2.8 to 3.x and no untested major; a secret that
  jwt >= 3.3.2 refuses (a public key in PEM) comes out as `TokenError`.

Run in scratch copies on Ruby 3.1.4 and 3.4.10, each with jwt 2.10.3 and 3.5.0:
55 examples, 0 failures (one is skipped on jwt 2). Ruby 4.0 was not run locally.

## What is left

1. Review the diff and commit it on this branch.
2. **0.2.1 is tagged on GitHub but was never published**: rubygems.org still
   serves 0.2.0, whose page does not say the gem is parked. 0.2.2 contains the 0.2.1
   documentation; say in the CHANGELOG that 0.2.1 was not released to rubygems.org.
3. My steps afterwards: set the release date, merge, push, check that CI is green on
   all legs, tag `v0.2.2`, `gem push`.

## Later: the future of the gem (a decision, not now)

The hub's machine grant is live (TASK-024: `POST /oauth/token` with
`grant_type=client_credentials`, Basic auth, optional `resource`, machine scopes
only, 10-minute token, no refresh token; `spec/requests/oauth/machine_grant_spec.rb`
in the hub shows the exact request and response). So the revisit that T12 waited
for is possible:

- **Recommended if service-to-service calls are needed:** a 0.3.0 that drops
  `TokenIssuer`/`Issuable` and keeps `HttpClient` as a Faraday client that fetches
  a token from the hub, caches it until shortly before `exp`, and lets only one
  fetch run at a time per process. No key material is left in the gem.
- **Otherwise:** leave it parked, or retire it in favour of the `oauth2` gem.
- Asymmetric signing in the gem only if a deployment must issue tokens without
  the hub.

## Tests

`bundle exec rspec`, and `BUNDLE_GEMFILE=gemfiles/jwt_2.gemfile bundle exec rspec`
for jwt 2. For a 0.3.0: a WebMock'd token endpoint (success, caching, refetch after
expiry, 401 → a clear error, one fetch for concurrent callers).

## Definition of done

- 0.2.2 committed on the branch, suite green on jwt 2 and 3, rubocop and `gem build`
  clean, ready for me to release.
- End with a short summary for me, including whether a 0.3.0 token fetcher makes
  sense.
