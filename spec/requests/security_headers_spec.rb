require 'rails_helper'

RSpec.describe "Security headers", type: :request do
  it "sends the header_guard set on every response" do
    get root_path
    expect(response.headers["strict-transport-security"]).to include("max-age=")
    expect(response.headers["x-frame-options"]).to eq("DENY")
    expect(response.headers["x-content-type-options"]).to eq("nosniff")
    expect(response.headers["referrer-policy"]).to eq("strict-origin-when-cross-origin")
    expect(response.headers["permissions-policy"]).to include("camera=()")
    expect(response.headers["cross-origin-opener-policy"]).to eq("same-origin-allow-popups")
  end

  it "sends a strict CSP whose nonce matches every inline script" do
    get root_path
    csp = response.headers["content-security-policy"]
    expect(csp).to include("default-src 'self'", "object-src 'none'", "frame-ancestors 'none'", "form-action 'self'")

    nonce = csp[/script-src[^;]*'nonce-([^']+)'/, 1]
    expect(nonce).to be_present, "script-src carries no nonce: #{csp}"

    inline_scripts = response.body.scan(/<script\b[^>]*>/).reject { |tag| tag.include?("src=") }
    expect(inline_scripts).not_to be_empty
    expect(inline_scripts).to all(include(%(nonce="#{nonce}")))
    expect(response.body).to include(%(<meta name="csp-nonce" content="#{nonce}"))
  end

  it "applies the same headers to Devise pages" do
    get new_user_session_path
    expect(response.headers["content-security-policy"]).to include("script-src 'self' 'nonce-")
    expect(response.headers["x-frame-options"]).to eq("DENY")
  end

  # header_guard sits outside the /api guard, which answers these itself.
  it "sends the headers with a refused API call, and no CSP with JSON" do
    get "/api/v1/userinfo"
    expect(response).to have_http_status(:unauthorized)
    expect(response.headers).to include("x-content-type-options" => "nosniff", "x-frame-options" => "DENY")
    expect(response.headers["strict-transport-security"]).to include("max-age=")
    expect(response.headers).not_to have_key("content-security-policy")
  end

  it "leaves the CSP to header_guard alone" do
    stack = Rails.application.middleware.map(&:name)
    expect(stack).to include("HeaderGuard::Middleware")
    expect(stack).not_to include("ActionDispatch::ContentSecurityPolicy::Middleware")
    expect(stack.index("HeaderGuard::Middleware")).to be < stack.index("RackJwtVerifier::Middleware")
  end

  describe ContentPolicy do
    it "is the hub's strict policy, upgrading http links only where the hub runs on https" do
      strict = "default-src 'self'; base-uri 'self'; font-src 'self'; form-action 'self'; " \
               "frame-ancestors 'none'; img-src 'self' data:; object-src 'none'; connect-src 'self'; " \
               "script-src 'self' {nonce}; style-src 'self'"

      expect(described_class.build).to eq(strict)
      expect(described_class.build(https_only: true)).to eq("#{strict}; upgrade-insecure-requests")
    end

    it "replaces a directive without touching the others" do
      policy = described_class.build("img-src" => "'self' https:")
      expect(policy).to include("; img-src 'self' https:; ", "script-src 'self' {nonce}")
      expect(policy.scan("img-src").size).to eq(1)
    end
  end
end
