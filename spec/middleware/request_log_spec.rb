require "rails_helper"
require_relative "../../lib/middleware/request_log"

# The entry per request (TASK-033). What the whole app logs, and that nothing
# sensitive is in it, is spec/integration/json_log_spec.rb.
RSpec.describe RequestLog do
  let(:entries) { [] }
  let(:logger) { instance_double(ActiveSupport::Logger) }
  let(:claims_key) { RackJwtVerifier::Middleware::RACK_ENV_PAYLOAD_KEY }

  before do
    Current.reset
    allow(logger).to receive(:add) { |level, line| entries << [level, line] }
  end

  after { Current.reset }

  def request(path = "/oauth/token?code=4711", app: ->(_env) { [200, {}, ["ok"]] }, **)
    described_class.new(app, logger: -> { logger }).call(Rack::MockRequest.env_for(path, method: "POST", **))
  end

  it "says what was asked, how it ended and how long it took, without the query string" do
    Current.ip = "198.51.100.7"
    expect(request.first).to eq(200)

    level, line = entries.sole
    expect(level).to eq(Logger::INFO)
    expect(line).to include(event: "request", method: "POST", path: "/oauth/token", status: 200, ip: "198.51.100.7")
    expect(line[:duration_ms]).to be >= 0
    expect(line.keys).not_to include(:client_id, :sub, :error)
  end

  it "logs a 5xx, and an exception that gets this far, as an error" do
    request(app: ->(_env) { [503, {}, []] })
    expect { request(app: ->(_env) { raise "boom" }) }.to raise_error("boom")

    expect(entries.map(&:first)).to eq([Logger::ERROR, Logger::ERROR])
    expect(entries.map { |_level, line| line[:status] }).to eq([503, 500])
  end

  it "names the class of the exception that ended the request, not its message" do
    request(app: lambda { |env|
      env["action_dispatch.exception"] = ActionController::BadRequest.new("invalid %-encoding (secret%zz)")
      [400, {}, []]
    })
    expect(entries.sole.last).to include(status: 400, error: "ActionController::BadRequest")
    expect(entries.to_s).not_to include("secret")
  end

  it "keeps the path that was asked for when Warden's failure app rewrites it" do
    request("/oauth/authorize", app: lambda { |env|
      env["PATH_INFO"] = "/unauthenticated"
      [302, {}, []]
    })
    expect(entries.sole.last[:path]).to eq("/oauth/authorize")
  end

  it "names the client and subject of a verified token" do
    request(app: lambda { |env|
      env[claims_key] = { "azp" => "app", "sub" => "9f1c" }
      [200, {}, []]
    })
    expect(entries.sole.last).to include(client_id: "app", sub: "9f1c")
  end

  it "names the signed-in user, or the subject of a token issued in the request" do
    user = build(:user, sso_id: "ada")
    request(app: ->(_env) { [200, {}, [Current.user = user]] })
    Current.reset
    request(app: lambda { |_env|
      Current.client_uid = "app"
      Current.subject = "grace"
      [200, {}, []]
    })

    expect(entries.map { |_level, line| line.slice(:client_id, :sub) })
      .to eq([{ sub: "ada" }, { client_id: "app", sub: "grace" }])
  end
end
