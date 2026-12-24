# omniauth_syncer — handover prompt (0.2.0 → 0.2.1)

> **Done:** 0.2.1 was released on 2026-12-24. Kept as a record; do not start a session from it.

Paste this whole file into a Claude session opened in the `omniauth_syncer`
repository (`../omniauth_syncer`, last commit `1c7e33b`, version 0.2.0).
Priority: low. This is what remains of TODO T45 on the hub side.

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

I maintain `omniauth_syncer`: it finds or creates the local user by
`(provider, uid)` from an OmniAuth auth hash, copies mapped attributes and has
explicit policies for email conflicts. I also build **SecureSSOHub**
(`../SecureSSOHub`), the SSO server, and `omniauth-ssoprovider`, the client
strategy. The hub does not use this gem (it *owns* users); the gem is for the
**client application** side.

## State on 2026-12-24

0.2.0 is published and covers what the first handover asked for (loading,
identity by provider, conflict policies, callable mappings, `clear_blank`,
validation, spec suite, CI). Its suite passes on today's dependencies: 66
examples, 0 failures with Active Record 8.1.4.1, omniauth 2.4.3 and json 3;
rubocop is clean. No change to `lib/` is requested.

Two things need an update:

1. **`email_verified` is now real** (hub TASK-030). Users confirm their address
   and accounts from before were marked confirmed, so the hub sends `true` with
   the `email` scope. The README still says "The hub reports `email_verified:
   false` for everyone until it gets email confirmation (hub TODO T26). Until
   then, `:link` always raises against the hub." That is wrong now, and it
   matters: **`on_conflict: :link` has become active** and really attaches a hub
   account to an existing local row with the same address.
2. **The auth hash fixtures lack `credentials`.** The hash the strategy really
   renders has `credentials` with `token`, `expires_at` and `expires: true`,
   which omniauth-oauth2 always adds (hub TASK-023).

## Requested changes

1. README, "Same email, different uid": replace the outdated paragraph. Say what
   the hub sends now, and when `:link` is safe: only if the local app verified its
   own addresses too. Otherwise someone could have registered a victim's address
   locally beforehand and would share the row after the link. `:raise` stays the
   default.
2. README auth hash example and both fixtures: `email_verified: true`; add
   `credentials` to `auth_hash_0_1_2.json` and `auth_hash_0_2_0.json`. Keep one
   spec with `email_verified: false` (another provider, or an unconfirmed address).
3. README, `Mappings::ADMIN`: keep the warning that the hub sends roles only from
   `/api/v1/userinfo`, so an auth hash without roles means "unknown", not "none".
4. CI: add Ruby 4.0. The committed `Gemfile.lock` has Active Record 7.2.4 and
   omniauth 2.1.4 (CVE-2026-63183, fixed in 2.2.0): refresh it.

## Tests to add

- The `:link` cases exist already (verified, not verified, another uid on the
  row). Add one that goes through a whole fixture: `auth_hash_0_1_2.json` with
  `email_verified: true` and a local row with the same address.
- Both fixtures, with `credentials`, sync with the default mappings.

## Version and changelog

0.2.1 (documentation, fixtures, CI). CHANGELOG `## 0.2.1`, with the `:link` note
first, because it changes what users should decide. I tag and publish it.

## Definition of done

- README and fixtures match what the hub sends, suite and rubocop green, 0.2.1
  committed on a branch and `gem build` clean.
- End with a short summary for me.
