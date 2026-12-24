require "openssl"
require "rack_jwt_verifier"

# Bearer-token guard for the hub's own API (`/api/**`): rack-jwt-verifier, the
# same gem every downstream service uses, verifying the hub's own access
# tokens. Everything else — Devise pages, /oauth/*, /.well-known/* — is skipped.
#
# Key material stays in-process: a hub must never fetch its JWKS from itself.
# `jwks` is a callable the gem asks on every verification, so the guard always
# has the keys OAuth::SigningKey has (a rotation is a deploy, see the README);
# the active and the previous key are told apart by `kid`.
#
# Claims: `iss` must be this hub and `aud` the hub API resource
# (OAuth::Resources.hub_api) — a token minted for a client's own audience or
# for the MCP endpoint is refused as invalid_token. RS256 only; 30 seconds of
# clock skew; a request without a token is refused here (require_token) with
# the RFC 6750 challenge; errors are JSON like every other API response.
# replay_cache stays off, by decision (TASK-027) rather than for want of
# Redis: the gem's ReplayGuard remembers each jti and refuses any second use,
# but an access token is a bearer token the client presents on every call for
# its 10-minute life (RFC 6750) — the guard would break every client after its
# first request. It fits one-time tokens such as DPoP proofs (TODO.md T61).
# Revocation is checked per request against the database instead
# (Api::BaseController).
#
# `require_typ`: the hub signs id_tokens with the same key and issuer as access
# tokens, and only the `typ` header tells them apart for sure (RFC 9068 §4).
#
# Initializers cannot use autoloaded code, so OAuth::SigningKey is only touched
# inside the callable: once when the middleware is built, then per request.
# Under SECRET_KEY_BASE_DUMMY (asset precompile) there is no key (config.x, set
# by doorkeeper.rb, which runs first): a throwaway one keeps the guard mounted,
# so `/api/**` is never served unguarded, and nothing can verify against it.
hub_keys = if Rails.application.config.x.oauth.signing_key_pems.any?
             -> { OAuth::SigningKey.for(realm: :default).jwks }
           else
             [OpenSSL::PKey::RSA.new(2048).public_key]
           end
issuer = Rails.application.config.x.oauth.issuer

# The predicate sees the path exactly as the router will: Journey squeezes
# repeated slashes and drops a trailing one before matching routes, so
# "//api/v1/userinfo" is served by the API and must be guarded too.
outside_api = lambda do |env|
  path = ActionDispatch::Journey::Router::Utils.normalize_path("#{env['SCRIPT_NAME']}#{env['PATH_INFO']}")
  !path.match?(%r{\A/api(/|\z)})
end

# Mounted outside Warden: the API is bearer-only and its 401s must never be
# rewritten as a sign-in redirect. Devise only switches Warden's 401
# interception off when the routes are finalised, which happens lazily in
# development and test — a first request refused here before the router
# ever ran would otherwise crash inside Warden ("No Failure App provided").
Rails.application.config.middleware.insert_before(
  Warden::Manager,
  RackJwtVerifier::Middleware,
  skip: [outside_api],
  jwks: hub_keys,
  algorithms: %w[RS256],
  require_typ: "at+jwt",
  decode_options: {
    iss: issuer,
    aud: "#{issuer}/api", # OAuth::Resources.hub_api, which cannot be autoloaded here
    leeway: 30
  },
  require_token: true,
  json_errors: true
)
