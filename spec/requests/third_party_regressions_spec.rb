require "rails_helper"
require "open3"
require "support/hub_access_token"

# Vulnerabilities and bugs of third-party gems that reached the hub (TASK-038),
# each seen from the hub's own endpoints: a downgrade or a regression upstream
# fails here. A `pending` example is a bug still open upstream; it starts to
# fail as soon as a new release fixes it, which is the cue to drop the
# workaround and close the TODO.md row it names. The ruby-jwt `nbf` case is in
# spec/integration/rack_jwt_verifier_flow_spec.rb.
RSpec.describe "Third-party gem regressions", type: :request do
  include HubAccessToken

  # GHSA-2gff-2mmg-m73p, Rails 8.1.0-8.1.4: `Forwarded`, which a proxy passes
  # through from the client, won over the proxy's own `X-Forwarded-For`. Rate
  # limits, the audit log and `registration_ip` all rely on this address.
  describe "the client address behind a proxy" do
    let(:body) { { client_name: "Notes", redirect_uris: ["https://notes.example/callback"] }.to_json }

    def register(headers)
      post "/oauth/register", params: body, headers: { "CONTENT_TYPE" => "application/json" }.merge(headers)
    end

    it "is the one the proxy reports" do
      register("X-Forwarded-For" => "198.51.100.7")
      expect(OAuth::Clients.find(response.parsed_body["client_id"]).registration_ip).to eq("198.51.100.7")
    end

    it "cannot be chosen by the client through a Forwarded header" do
      expect { register("X-Forwarded-For" => "198.51.100.7", "Forwarded" => "for=203.0.113.9") }
        .to raise_error(ActionDispatch::RemoteIp::IpSpoofAttackError)
    end
  end

  # GHSA-86wh-7qgj-4px7, Doorkeeper before 5.9.9: denying skipped every check
  # of the authorization request.
  describe "denying consent" do
    let(:client) { create(:oauth_client, :public) }

    it "never redirects to an address the client did not register" do
      sign_in create(:user)
      delete "/oauth/authorize", params: {
        client_id: client.uid, redirect_uri: "https://attacker.test/callback", response_type: "code",
        scope: "openid", state: "s", code_challenge: HubAccessToken::CODE_CHALLENGE, code_challenge_method: "S256"
      }

      expect(response).not_to be_redirect
      expect(response.body).not_to include("attacker.test")
    end
  end

  # GHSA-9h43-g84r-c93m, doorkeeper-openid_connect before 2.0: its own dynamic
  # registration could grant any scope. The hub has its own endpoint
  # (POST /oauth/register, TASK-025); the gem's must stay switched off.
  it "keeps doorkeeper-openid_connect's own client registration switched off" do
    post "/oauth/registration", params: { client_name: "x", redirect_uris: ["https://x.example/cb"] }
    expect(response).to have_http_status(:not_found)
  end

  # heartcombo/devise#5844: Rails loads the routes on the first request in
  # development and test, after Warden has copied its configuration, so the
  # first sign-in of a fresh process finds no user scope and answers 422.
  it "signs in on the first request of a fresh process" do
    script = <<~RUBY
      ActiveRecord::Base.transaction do
        login = { email: "cold-start@example.test", password: "correct horse battery staple" }
        User.create!(name: "Cold", confirmed_at: Time.current, **login)
        browser = ActionDispatch::Integration::Session.new(Rails.application)
        browser.post "/users/sign_in", params: { user: login }
        print "status=", browser.response.status
        raise ActiveRecord::Rollback
      end
    RUBY
    # Without CI: config/environments/test.rb eager loads there, which loads the
    # routes at boot and hides the bug.
    output, = Open3.capture2e({ "RAILS_ENV" => "test", "PASSWORD_BREACH_CHECK" => "off", "CI" => nil },
                              "bin/rails", "runner", script, chdir: Rails.root.to_s)
    expect(output).to match(/status=\d+/) # a crash of the subprocess is a failure, not the pending bug

    pending "heartcombo/devise#5844 (TODO.md T63)"
    expect(output).to include("status=303")
  end
end
