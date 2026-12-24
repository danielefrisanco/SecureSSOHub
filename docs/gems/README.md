# Gem handover prompts

One file per self-developed gem. Each file is written to be pasted, as is, into a
Claude session opened **in that gem's repository**. It carries everything that
session needs from the hub side: what the hub emits, what the hub had to work
around, the exact change requested and the tests that prove it.

| Gem | Local repo | Released | Next | Priority | File |
|---|---|---|---|---|---|
| rack-jwt-verifier | `../rack_jwt_verifier` | 0.3.0 | 0.4.0 | **high** (T52 is a security fix) | [rack-jwt-verifier.md](rack-jwt-verifier.md) |
| omniauth-ssoprovider | `../omniauth-ssoprovider` | 0.1.2 | 0.2.0 | **high** (README example does not boot) | [omniauth-ssoprovider.md](omniauth-ssoprovider.md) |
| jwt_auth_client | `../jwt_auth_client` | 0.2.0 (0.2.1 tagged, not published) | 0.2.2, prepared on branch `jwt-3-support` | medium (blocks jwt 3), then parked (T12) | [jwt_auth_client.md](jwt_auth_client.md) |
| omniauth_syncer | `../omniauth_syncer` | 0.2.0 | 0.2.1 (docs, fixtures) | low | [omniauth_syncer.md](omniauth_syncer.md) |
| header_guard | `../headerguard` | 0.3.1 | 0.4.0 | low | [header_guard.md](header_guard.md) |

The gems are independent of each other and of the hub; only the hub depends on them.
So the sessions can run in parallel, one terminal each, and release in any order.

```bash
cd ~/applications/jwt_auth_client && claude "$(cat ~/applications/SecureSSOHub/docs/gems/jwt_auth_client.md)"
cd ~/applications/rack_jwt_verifier && claude "$(cat ~/applications/SecureSSOHub/docs/gems/rack-jwt-verifier.md)"
cd ~/applications/omniauth-ssoprovider && claude "$(cat ~/applications/SecureSSOHub/docs/gems/omniauth-ssoprovider.md)"
cd ~/applications/omniauth_syncer && claude "$(cat ~/applications/SecureSSOHub/docs/gems/omniauth_syncer.md)"
cd ~/applications/headerguard && claude "$(cat ~/applications/SecureSSOHub/docs/gems/header_guard.md)"
```

Sources of truth on the hub side (state of `develop` after TASK-038, 2026-12-24):

- Token contract: `docs/ARCHITECTURE.md` §3 (access token claims, id_token, refresh).
- Gem gap register: `TODO.md` rows tagged `[gem: …]` (T12, T40, T44, T45, T46, T48, T52).
- Original per-gem audit: `docs/AUDIT.md` §3 and §9.
- Live proof against real hub tokens: `spec/integration/rack_jwt_verifier_flow_spec.rb`,
  `spec/requests/api/v1/userinfo_spec.rb`, `spec/requests/oauth/token_spec.rb`,
  `spec/integration/omniauth_ssoprovider_flow_spec.rb`. The `pending` examples there
  are open gem bugs; they fail as soon as a release fixes them.

The hub uses the official releases from rubygems.org, never a `../` path.

After a release: bump the version in the hub's `Gemfile`, remove the hub-side
workaround named in the gem's file, and close the matching `TODO.md` row.
