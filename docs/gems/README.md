# Gem handover prompts

One file per self-developed gem. Each file is written to be pasted, as is, into a
Claude session opened **in that gem's repository**. It carries everything that
session needs from the hub side: what the hub emits, what the hub had to work
around, the exact change requested and the tests that prove it.

| Gem | Local repo | Released | Next | Priority | File |
|---|---|---|---|---|---|
| rack-jwt-verifier | `../rack_jwt_verifier` | 0.4.0 (2026-12-24), used by the hub | none | done (T48, T52) | [rack-jwt-verifier.md](rack-jwt-verifier.md) |
| omniauth-ssoprovider | `../omniauth-ssoprovider` | 0.2.1 (2026-12-24), used by the hub's specs | none | done (T44) | [omniauth-ssoprovider.md](omniauth-ssoprovider.md) |
| jwt_auth_client | `../jwt_auth_client` | 0.2.2 (2026-12-24) | none, parked (T12) | done | [jwt_auth_client.md](jwt_auth_client.md) |
| omniauth_syncer | `../omniauth_syncer` | 0.2.2 (2026-12-24) | none | done | [omniauth_syncer.md](omniauth_syncer.md) |
| header_guard | `../headerguard` | 0.4.0 (2026-12-24), used by the hub | none | done (T46) | [header_guard.md](header_guard.md) |

The gems are independent of each other and of the hub; only the hub depends on them.
So they can be worked on in parallel, one session per repository, and released in any
order. All five handovers in the table were done on 2026-12-24; for the next one, write a new
file and start it in the gem's repository with
`claude "$(cat ~/applications/SecureSSOHub/docs/gems/<file>.md)"`.

Sources of truth on the hub side (state of `develop` after TASK-042, 2026-12-24):

- Token contract: `docs/ARCHITECTURE.md` §3 (access token claims, id_token, refresh).
- Gem gap register: `TODO.md` rows tagged `[gem: …]` (T12, T40, T44, T45, T46, T48, T52).
- Original per-gem audit: `docs/AUDIT.md` §3 and §9.
- Live proof against real hub tokens: `spec/integration/rack_jwt_verifier_flow_spec.rb`,
  `spec/requests/api/v1/userinfo_spec.rb`, `spec/requests/oauth/token_spec.rb`,
  `spec/integration/omniauth_ssoprovider_flow_spec.rb`. A gem bug that reaches the hub
  gets a `pending` example there; it fails as soon as a release fixes the bug.

The hub uses the official releases from rubygems.org, never a `../` path.

After a release: bump the version in the hub's `Gemfile`, remove the hub-side
workaround named in the gem's file, and close the matching `TODO.md` row.
