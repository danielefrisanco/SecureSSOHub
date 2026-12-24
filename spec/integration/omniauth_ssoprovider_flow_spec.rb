require "rails_helper"
require "support/omniauth_client_flow"

# The proof that the hub honours the contract of its own client gem (TASK-023):
# omniauth-ssoprovider as released, mounted in a minimal client app with its
# defaults, completes an authorization-code + PKCE login against the in-process
# hub — sign-in, consent, token exchange, id_token, /api/v1/userinfo — and hands
# the client the hub's user and an access token that verifies against the hub's
# JWKS.
RSpec.describe "omniauth-ssoprovider login against the hub", type: :request do
  include OmniauthClientFlow

  let(:user) { create(:user, name: "Ada Lovelace") }
  let(:client) do
    create(:oauth_client, name: "Notes", redirect_uri: OmniauthClientFlow::CALLBACK_URL, scopes: "openid profile email")
  end
  let(:browser) { client_browser(omniauth_client_app(client)) }
  let(:hub_api) { OAuth::Resources.hub_api }

  before { route_hub_over_http }

  def query(url)
    Rack::Utils.parse_query(URI.parse(url).query)
  end

  def failure_message(client_response)
    expect(client_response.status).to eq(302)
    location = URI.parse(client_response.location)
    expect(location.path).to eq("/auth/failure")
    query(client_response.location).fetch("message")
  end

  # @return [Hash] the auth hash the client app gets
  def login(client_browser)
    client_response = finish_login(client_browser, authorize_at_hub(start_login(client_browser), user: user))
    expect(client_response.status).to eq(200), client_response.location
    JSON.parse(client_response.body)
  end

  def verify_with_jwks(jwt)
    get "#{OmniauthClientFlow::HUB_ORIGIN}/.well-known/jwks.json"
    JWT.decode(jwt, nil, true, algorithms: ["RS256"], jwks: JWT::JWK::Set.new(response.parsed_body)).first
  end

  it "sends the browser to the hub's authorization endpoint with PKCE, state and the requested scope" do
    authorize_url = start_login(browser)

    expect(authorize_url).to start_with("https://hub.test/oauth/authorize?")
    expect(query(authorize_url)).to include(
      "response_type" => "code", "client_id" => client.uid, "redirect_uri" => OmniauthClientFlow::CALLBACK_URL,
      "scope" => "openid profile email", "code_challenge_method" => "S256", "resource" => hub_api
    )
    expect(query(authorize_url)).to include("state" => be_present, "nonce" => be_present)
    expect(query(authorize_url)["code_challenge"]).to match(/\A[A-Za-z0-9_-]{43}\z/)
  end

  it "completes the login and hands the client the hub's user and a verifiable access token" do
    authorize_url = start_login(browser)
    callback_url = authorize_at_hub(authorize_url, user: user)

    expect(callback_url).to start_with(OmniauthClientFlow::CALLBACK_URL)
    expect(query(callback_url).keys).to contain_exactly("code", "state")
    expect(query(callback_url)["state"]).to eq(query(authorize_url)["state"])

    client_response = finish_login(browser, callback_url)
    expect(client_response.status).to eq(200)
    auth = JSON.parse(client_response.body)

    expect(auth).to include("provider" => "ssoprovider", "uid" => user.sso_id,
                            "info" => { "name" => "Ada Lovelace", "email" => user.email })
    expect(auth.dig("extra", "raw_info")).to eq(
      "id" => user.sso_id, "sub" => user.sso_id, "name" => "Ada Lovelace", "email" => user.email,
      "email_verified" => true, "roles" => []
    )
    expect(verify_with_jwks(auth.dig("extra", "access_token"))).to include(
      "iss" => "https://hub.test", "sub" => user.sso_id, "aud" => hub_api, "azp" => client.uid,
      "scope" => "openid profile email"
    )

    expect(a_request(:post, "https://hub.test/oauth/token").with(headers: { "Authorization" => /\ABasic / }))
      .to have_been_made.once
    expect(a_request(:get, "https://hub.test/api/v1/userinfo")).to have_been_made.once
  end

  # Key by key what omniauth-ssoprovider 0.2 hands the client app: the contract
  # omniauth_syncer and other consumers rely on.
  it "renders the documented auth hash" do
    auth = login(browser)

    expect(auth.keys).to contain_exactly("provider", "uid", "info", "credentials", "extra")
    expect(auth["credentials"].keys).to contain_exactly("token", "expires", "expires_at")
    expect(auth["credentials"]).to include("token" => auth.dig("extra", "access_token"), "expires" => true)
    expect(auth["extra"].keys).to contain_exactly("raw_info", "access_token", "expires_at", "scope", "id_token",
                                                  "roles", "email_verified")
    expect(auth["extra"]).to include("scope" => %w[openid profile email], "roles" => [], "email_verified" => true)
    expect(auth.dig("extra", "id_token")).to include("iss" => "https://hub.test", "sub" => user.sso_id,
                                                     "aud" => client.uid, "email" => user.email)
  end

  it "tells the client app that the user is an administrator" do
    user.update!(is_admin: true)
    expect(login(browser).dig("extra", "roles")).to eq(["admin"])
  end

  # The id_token says nothing about roles: the key is missing, which means
  # unknown, so an app that syncs roles must not take it for "none".
  it "takes the user from the id_token with userinfo: false, without roles" do
    user.update!(is_admin: true)
    auth = login(client_browser(omniauth_client_app(client, userinfo: false)))

    expect(auth).to include("uid" => user.sso_id, "info" => { "name" => "Ada Lovelace", "email" => user.email })
    expect(auth["extra"]).to include("email_verified" => true)
    expect(auth["extra"]).not_to have_key("roles")
    expect(a_request(:get, %r{/userinfo\z})).not_to have_been_made
  end

  it "logs in through a public client, which has only its client_id" do
    public_client = create(:oauth_client, :public, redirect_uri: OmniauthClientFlow::CALLBACK_URL,
                                                   scopes: "openid profile email")

    expect(login(client_browser(omniauth_client_app(public_client)))).to include("uid" => user.sso_id)
    token_request = a_request(:post, "https://hub.test/oauth/token").with do |request|
      !request.headers.key?("Authorization") && request.body.include?("client_id=#{public_client.uid}")
    end
    expect(token_request).to have_been_made.once
  end

  # RFC 6749 §4.1.3 (TODO.md T56): omniauth-oauth2 before 1.10 added the
  # callback's own query (?code=…&state=…) here.
  it "sends the token endpoint exactly the redirect_uri of the authorization request" do
    finish_login(browser, authorize_at_hub(start_login(browser), user: user))

    expect(a_request(:post, "https://hub.test/oauth/token")
      .with(body: hash_including("redirect_uri" => OmniauthClientFlow::CALLBACK_URL))).to have_been_made.once
  end

  describe "failures" do
    it "refuses a callback whose state was tampered with (csrf_detected), without calling the hub" do
      callback_url = authorize_at_hub(start_login(browser), user: user)
      tampered = callback_url.sub(/state=[^&]+/, "state=forged")

      expect(failure_message(finish_login(browser, tampered))).to eq("csrf_detected")
      expect(a_request(:post, "https://hub.test/oauth/token")).not_to have_been_made
    end

    it "reports a denied consent as access_denied" do
      callback_url = authorize_at_hub(start_login(browser), user: user, consent: :deny)

      expect(query(callback_url)).to include("error" => "access_denied")
      expect(failure_message(finish_login(browser, callback_url))).to eq("access_denied")
    end

    # unauthorized_client is never redirected (Doorkeeper: a client that is
    # not approved does not get its redirect_uri trusted), so the client app
    # never sees it — the user stays on the hub's error page.
    it "stops a pending client at the hub with unauthorized_client" do
      pending_client = create(:oauth_client, :pending, redirect_uri: OmniauthClientFlow::CALLBACK_URL,
                                                       scopes: "openid profile email")
      pending_browser = client_browser(omniauth_client_app(pending_client))

      expect(authorize_at_hub(start_login(pending_browser), user: user)).to be_nil
      expect(response).to have_http_status(:unauthorized)
      expect(response.body).to include("client is not authorized")
      expect(a_request(:post, "https://hub.test/oauth/token")).not_to have_been_made
    end
  end
end
