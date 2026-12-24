# The hub's Content-Security-Policy, in one place: config/initializers/header_guard.rb
# sends it with every HTML page, and a page that needs more (the consent page)
# builds its own variant from it. header_guard replaces {nonce} with the nonce
# Rails puts on the script tags of that same response.
module ContentPolicy
  DIRECTIVES = {
    "default-src" => "'self'",
    "base-uri" => "'self'",
    "font-src" => "'self'",
    "form-action" => "'self'",
    "frame-ancestors" => "'none'",
    "img-src" => "'self' data:",
    "object-src" => "'none'",
    "connect-src" => "'self'",
    "script-src" => "'self' {nonce}",
    "style-src" => "'self'"
  }.freeze

  # @param overrides [Hash{String => String}] directives to replace, by name. The values
  #   are not checked: never pass in anything a request can choose freely.
  # @return [String] the policy
  def self.build(https_only: Rails.env.production?, **overrides)
    policy = DIRECTIVES.merge(overrides).map { |directive, sources| "#{directive} #{sources}" }
    policy << "upgrade-insecure-requests" if https_only
    policy.join("; ")
  end
end
