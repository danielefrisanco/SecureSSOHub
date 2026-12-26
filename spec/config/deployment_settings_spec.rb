require "rails_helper"
require "support/production_boot"

# The settings of TASK-033, validated while booting like the others: a typo
# stops the boot instead of quietly changing what is trusted or logged.
RSpec.describe "Deployment settings" do
  include ProductionBoot

  let(:script) do
    "proxies = Rails.application.config.action_dispatch.trusted_proxies&.map { |p| [p.to_s, p.prefix].join('/') }; " \
      'print "\n", { proxies: proxies, format: Rails.configuration.x.log_format, ' \
      "cache: Rails.configuration.x.readiness.cache_required, " \
      "stack: Rails.application.middleware.map(&:name), " \
      "db: ActiveRecord::Base.connection_db_config.configuration_hash }.to_json"
  end

  def settings(env = {})
    output, status = boot_production(script, { "DATABASE_URL" => nil }.merge(env))
    expect(status).to be_success, output
    JSON.parse(output.lines.last)
  end

  it "logs JSON in production, with one entry per request instead of Rails' lines" do
    production = settings

    expect(production).to include("format" => "json", "cache" => false, "proxies" => nil)
    expect(production["stack"]).to include("RequestLog")
    expect(production["stack"]).not_to include("Rails::Rack::Logger")
    # RequestContext fills in the address and the request id the entry needs.
    expect(production["stack"].index("RequestLog")).to be > production["stack"].index("RequestContext")
  end

  it "reads them from the environment" do
    custom = settings("LOG_FORMAT" => "text", "READINESS_CACHE" => "required",
                      "TRUSTED_PROXIES" => "10.213.47.0/24, 2001:db8::1")

    expect(custom).to include("format" => "text", "cache" => true,
                              "proxies" => ["10.213.47.0/24", "2001:db8::1/128"])
    expect(custom["stack"]).to include("Rails::Rack::Logger")
    expect(custom["stack"]).not_to include("RequestLog")
  end

  it "connects as the hub's own role, whatever characters the password has" do
    password = %q(a #b: "c" 'd' 123)
    database = settings("SECURE_SSO_HUB_DATABASE_PASSWORD" => password, "POSTGRES_HOST" => "pg.internal")["db"]

    expect(database).to include("username" => "secure_sso_hub", "password" => password, "host" => "pg.internal",
                                "port" => 5432, "database" => "secure_sso_hub_production")
  end

  it "stops the boot on a value it does not know" do
    {
      "LOG_FORMAT" => ["xml", 'LOG_FORMAT must be one of json, text, got "xml"'],
      "READINESS_CACHE" => ["yes", 'READINESS_CACHE must be one of optional, required, got "yes"'],
      "TRUSTED_PROXIES" => ["10.0.0.0/8 caddy", 'TRUSTED_PROXIES must list IP addresses or CIDR ranges, got "caddy"']
    }.each do |name, (value, message)|
      output, status = boot_production(script, name => value)
      expect(status).not_to be_success
      expect(output).to include(message)
    end
  end

  it "refuses to trust every address" do
    output, status = boot_production(script, "TRUSTED_PROXIES" => "0.0.0.0/0")
    expect(status).not_to be_success
    expect(output).to include('TRUSTED_PROXIES must not trust every address, got "0.0.0.0/0"')
  end
end
