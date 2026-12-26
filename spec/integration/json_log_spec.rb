require "rails_helper"
require "support/json_log_run"

# What the hub logs with LOG_FORMAT=json (TASK-033), at the chattiest level and
# across every flow that handles a credential (spec/support/json_log_flows.rb).
RSpec.describe "The JSON log" do
  let(:log) { JsonLogRun.result }
  let(:facts) { log.facts }

  it "is one JSON object per line, each with a time, a level and the request it belongs to" do
    expect(log.entries.size).to be > 20
    expect(log.entries).to all(include("time", "level"))
    expect(log.entries.select { |entry| entry["event"] }.pluck("request_id")).to all(match(/\A\h{8}-/))
  end

  it "has one entry per request and none of Rails' own lines about it" do
    expect(log.requests("POST", "/oauth/token").pluck("status")).to eq([200, 400])
    expect(log.text).not_to match(/Started (GET|POST)|Processing by|Completed \d|Parameters: |Redirected to/)
  end

  it "names the client and the user where they are known" do
    app, ada = facts.values_at("client_id", "sso_id")

    expect(log.requests("POST", "/oauth/token").first).to include("client_id" => app, "sub" => ada)
    expect(log.requests("POST", "/oauth/authorize").sole).to include("client_id" => app, "sub" => ada)
    expect(log.requests("GET", "/api/v1/userinfo").sole)
      .to include("client_id" => app, "sub" => ada, "status" => 200)
    expect(log.requests("POST", "/oauth/register").first["client_id"]).to eq(facts["registered_id"])

    refused, accepted = log.requests("POST", "/users/sign_in").first(2)
    expect(refused).not_to have_key("sub")
    expect(accepted).to include("sub" => ada)
  end

  it "does not repeat a client_id nobody registered" do
    expect(log.requests("POST", "/oauth/revoke").sole).not_to have_key("client_id")
    # At debug level the SQL that looks it up is there, by design.
    expect(log.lines.grep_v(/"level":"debug"/).join).not_to include("made-up-client")
  end

  it "logs an exception that is the hub's fault as one entry, tied to its request" do
    exception = log.entries.select { |entry| entry["message"]&.include?("cannot store") }.sole
    expect(exception["message"]).to include("RuntimeError", "[FILTERED]", "client_registrations_controller.rb")

    expect(log.requests("POST", "/oauth/register").last)
      .to include("status" => 500, "level" => "error", "error" => "RuntimeError", **exception.slice("request_id"))
  end

  it "only names an exception that is the client's, because its message quotes the request" do
    expect(log.requests("GET", "/nowhere").sole).to include("status" => 404, "error" => "ActionController::RoutingError")
    expect(log.requests("POST", "/users/sign_in").last(4).pluck("status", "error")).to eq(
      ([[400, "ActionDispatch::Http::Parameters::ParseError"]] * 2) + ([[400, "ActionController::BadRequest"]] * 2)
    )
    expect(log.text).not_to match(/No route matches|invalid %-encoding|Invalid encoding for parameter/)
  end

  it "says that mail was sent" do
    expect(log.entries.find { |entry| entry["event"] == "mail_delivered" }).to include("mailer" => "Devise::Mailer")
  end

  it "holds no token, code, password or email address" do
    expect(facts["credentials"].values).to all(be_present)
    leaked = facts["credentials"].select { |_name, value| log.text.include?(value) }
    expect(leaked.keys).to be_empty
  end
end
