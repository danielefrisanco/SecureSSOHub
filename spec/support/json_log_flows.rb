# Run by spec/integration/json_log_spec.rb with `rails runner`: drives the flows
# that handle credentials through the whole middleware stack. The log goes to
# stdout; the last line is a JSON object with what the spec needs to know, every
# credential used included.
require "base64"
require "digest"

Rails.logger.level = :debug

browser = ActionDispatch::Integration::Session.new(Rails.application)
query = ->(url) { Rack::Utils.parse_query(URI(url).query) }
facts = {}

ActiveRecord::Base.transaction do
  password = "correct horse battery staple"
  email = "ada@json-log.example"
  user = User.create!(name: "Ada", email: email, password: password, confirmed_at: Time.current)
  redirect_uri = "https://client.example/callback"
  client = OAuth::Clients.create(
    name: "Notes", redirect_uris: [redirect_uri], client_type: "public",
    scopes: %w[openid email offline_access], by: User.new(is_admin: true)
  ).client

  # Sign-in, wrong and right, and the mail with a reset link.
  browser.post "/users/password", params: { user: { email: email } }
  reset_token = ActionMailer::Base.deliveries.last.body.to_s[/reset_password_token=([\w-]+)/, 1]
  browser.get "/users/password/edit", params: { reset_password_token: reset_token }
  browser.post "/users/sign_in", params: { user: { email: email, password: "wrong-password-1" } }
  browser.post "/users/sign_in", params: { user: { email: email, password: password } }

  # Authorization code with PKCE, its replay, and the API.
  verifier = SecureRandom.hex(32)
  challenge = Base64.urlsafe_encode64(Digest::SHA256.digest(verifier), padding: false)
  browser.post "/oauth/authorize", params: {
    client_id: client.uid, redirect_uri: redirect_uri, response_type: "code", scope: "openid email offline_access",
    code_challenge: challenge, code_challenge_method: "S256", resource: OAuth::Resources.hub_api
  }
  code = query.call(browser.response.location).fetch("code")
  exchange = { grant_type: "authorization_code", client_id: client.uid, code: code, redirect_uri: redirect_uri,
               code_verifier: verifier }
  browser.post "/oauth/token", params: exchange
  tokens = browser.response.parsed_body
  browser.get "/api/v1/userinfo", headers: { "Authorization" => "Bearer #{tokens['access_token']}" }
  browser.post "/oauth/token", params: exchange

  # A confidential client's one-time secret, an unknown client, a missing page.
  browser.post "/oauth/register", headers: { "CONTENT_TYPE" => "application/json" }, params: {
    client_name: "Agent", redirect_uris: ["https://agent.example/cb"], token_endpoint_auth_method: "client_secret_basic"
  }.to_json
  registration = browser.response.parsed_body
  browser.post "/oauth/revoke", params: { token: tokens["refresh_token"], client_id: "made-up-client" }
  browser.get "/nowhere"

  facts = {
    client_id: client.uid, sso_id: user.sso_id, registered_id: registration["client_id"],
    credentials: {
      "password" => password, "wrong password" => "wrong-password-1", "email" => email, "code" => code,
      "code verifier" => verifier, "reset token" => reset_token, "client secret" => registration["client_secret"],
      **tokens.slice("access_token", "refresh_token", "id_token")
    }
  }
  raise ActiveRecord::Rollback
end

puts facts.to_json # rubocop:disable RSpec/Output -- a script: this is its result
