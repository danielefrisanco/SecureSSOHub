require "rails_helper"

# GET /ready (TASK-033): can this process serve traffic? Read by the compose
# health check, so the status code matters as much as the body.
RSpec.describe "Readiness", type: :request do
  let(:checks) { response.parsed_body.fetch("checks") }

  def database_down
    allow(ActiveRecord::Base).to receive(:with_connection)
      .and_raise(ActiveRecord::ConnectionNotEstablished, "connection to server at \"db\" failed")
  end

  # What RedisCacheStore does when Redis is unreachable: no error, no value.
  def cache_down
    allow(Rails.cache).to receive_messages(write: false, read: nil)
  end

  it "answers 200 when the database, the cache and the signing key work" do
    get "/ready"

    expect(response).to have_http_status(:ok)
    expect(response.parsed_body).to eq(
      "status" => "ready", "checks" => { "database" => "ok", "cache" => "ok", "signing_key" => "ok" }
    )
    expect(response.headers["cache-control"]).to eq("no-store")
    expect(response.headers["set-cookie"]).to be_nil
  end

  it "answers 503 without the database, saying which check failed but not why" do
    database_down
    allow(Rails.logger).to receive(:error)
    get "/ready"

    expect(response).to have_http_status(:service_unavailable)
    expect(response.parsed_body["status"]).to eq("unavailable")
    expect(checks).to eq("database" => "failed", "cache" => "ok", "signing_key" => "ok")
    expect(response.body).not_to include("connection to server")
    expect(Rails.logger).to have_received(:error)
      .with("Readiness: database failed: ActiveRecord::ConnectionNotEstablished: " \
            "connection to server at \"db\" failed")
  end

  it "answers 503 without a signing key" do
    allow(OAuth::SigningKey).to receive(:for).and_raise(OAuth::SigningKey::Error, "no signing key configured")
    get "/ready"

    expect(response).to have_http_status(:service_unavailable)
    expect(checks).to include("signing_key" => "failed")
  end

  # Rate limits fail open (TASK-028): losing Redis must not take sign-in down.
  it "stays in service without the cache, as degraded" do
    cache_down
    get "/ready"

    expect(response).to have_http_status(:ok)
    expect(response.parsed_body).to eq(
      "status" => "degraded", "checks" => { "database" => "ok", "cache" => "failed", "signing_key" => "ok" }
    )
  end

  it "answers 503 without the cache where READINESS_CACHE is required" do
    allow(Rails.configuration.x.readiness).to receive(:cache_required).and_return(true)
    cache_down
    get "/ready"

    expect(response).to have_http_status(:service_unavailable)
    expect(response.parsed_body["status"]).to eq("unavailable")
  end
end
