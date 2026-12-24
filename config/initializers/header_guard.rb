require_relative "../../lib/middleware/content_policy"

# Security headers via the header_guard gem: HSTS, X-Content-Type-Options,
# X-Frame-Options DENY, Referrer-Policy, Cross-Origin-Opener-Policy
# (same-origin-allow-popups: the hub is used through redirects, not as a
# popup), Cross-Origin-Resource-Policy, X-Permitted-Cross-Domain-Policies and
# Permissions-Policy — all gem defaults — and the Content-Security-Policy of
# ContentPolicy, on HTML pages only.
#
# The nonce comes from Rails: `javascript_importmap_tags` emits inline scripts,
# Rails stamps the nonce on them and publishes it through `csp_meta_tag`, where
# Turbo reads it. header_guard puts that same nonce into the header.
#
# HSTS is left on in every environment: browsers ignore it over plain HTTP, so
# it is harmless in development and lets the test suite assert the production
# header set.
Rails.application.configure do
  # A fresh nonce per request rather than one per session: a leaked page source
  # then only ever exposes a nonce that is already spent.
  config.content_security_policy_nonce_generator = ->(_request) { SecureRandom.base64(16) }
  config.content_security_policy_nonce_directives = %w[script-src]

  config.content_security_policy do |_policy|
    # Empty on purpose: csp_meta_tag renders nothing unless a policy is configured.
    # A `content_security_policy` block in a controller has no effect; set
    # request.env["header_guard.content_security_policy"] (OAuth::ConsentScreen does).
  end

  # In the place of the middleware that writes Rails' own CSP header: outside the
  # /api token guard and Warden, so the answers they give themselves carry the
  # headers too, and outside Rack::ConditionalGet, so a 304 gets no new nonce.
  config.middleware.swap(
    ActionDispatch::ContentSecurityPolicy::Middleware, HeaderGuard::Middleware,
    content_security_policy: ContentPolicy.build,
    csp_nonce: ->(env) { ActionDispatch::Request.new(env).content_security_policy_nonce }
  )
end
