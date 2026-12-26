# Run by spec/integration/json_log_spec.rb with `rails runner`: drives the flows
# that handle credentials through the whole middleware stack. The log goes to
# stdout; the last line is a JSON object with what the spec needs to know, every
# credential used included.
require "base64"
require "digest"

Rails.logger.level = :debug

# Errors as in production: an error page, not the exception or its details.
Rails.application.env_config.merge!("action_dispatch.show_exceptions" => :all,
                                    "action_dispatch.show_detailed_exceptions" => false)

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

  # Requests nobody can parse: the errors about them quote what was sent.
  malformed = "malformed-password-1"
  {
    "application/json" => [%({"user":{"password":"#{malformed}"), %({"password": #{malformed}})],
    "application/x-www-form-urlencoded" => %w[%zz %E9].map { |bytes| "user[password]=#{malformed}#{bytes}" }
  }.each do |type, bodies|
    bodies.each { |body| browser.post "/users/sign_in", params: body, headers: { "CONTENT_TYPE" => type } }
  end

  # A bug, with a message that holds what a message should not.
  OAuth::DynamicRegistration.define_singleton_method(:call) do |*, **|
    raise %(cannot store {"password":"#{password}"} for #{email})
  end
  browser.post "/oauth/register", params: "{}", headers: { "CONTENT_TYPE" => "application/json" }

  facts = {
    client_id: client.uid, sso_id: user.sso_id, registered_id: registration["client_id"],
    credentials: {
      "password" => password, "wrong password" => "wrong-password-1", "malformed password" => malformed,
      "email" => email, "code" => code,
      "code verifier" => verifier, "reset token" => reset_token, "client secret" => registration["client_secret"],
      **tokens.slice("access_token", "refresh_token", "id_token")
    }
  }
  raise ActiveRecord::Rollback
end

puts facts.to_json # rubocop:disable RSpec/Output -- a script: this is its result
