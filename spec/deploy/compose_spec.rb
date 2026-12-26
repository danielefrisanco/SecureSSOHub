require "rails_helper"
require "open3"

# The deployment files (TASK-033), read as text: what must stay true when
# someone edits them. The running stack is checked by deploy/smoke-test.sh.
RSpec.describe "Deployment files" do
  def compose(name)
    YAML.safe_load(Rails.root.join(name).read, aliases: true).fetch("services")
  end

  # Names an env template offers, commented out or not.
  def settings_in(name)
    Rails.root.join(name).read.scan(/^#?([A-Z][A-Z0-9_]+)=/).flatten
  end

  let(:services) { compose("docker-compose.prod.yml") }
  let(:hub_settings) { services.dig("web", "environment").keys }

  describe "docker-compose.prod.yml" do
    it "publishes ports for Caddy only, and keeps the data services off the edge network" do
      expect(services.select { |_name, service| service["ports"] }.keys).to eq(["caddy"])
      expect(services.values_at("db", "redis").pluck("networks")).to all(eq(["data"]))
    end

    it "takes every password and key from the env file, and stops without it" do
      settings = services.values.flat_map { |service| service.fetch("environment", {}).to_a }
      sensitive = settings.select { |name, _| name.match?(/PASSWORD|KEY|TLS/) && name != "PASSWORD_BREACH_CHECK" }

      expect(sensitive.size).to be > 5
      sensitive.each do |name, value|
        optional = %w[SMTP_PASSWORD OIDC_SIGNING_KEY_PREVIOUS].include?(name)
        expect(value).to optional ? be_nil : match(/\A\$\{[A-Z_]+:\?set [A-Z_]+ in the env file\}\z/), name
      end
    end

    it "gives the password of the tables' owner to the database and the migration, never to the hub" do
      knowing = services.select { |_name, service| service["environment"].to_s.include?("POSTGRES_PASSWORD") }
      expect(knowing.keys).to contain_exactly("db", "migrate")
    end

    it "starts the hub after the migration and calls it healthy when /ready says so" do
      web = services["web"]
      expect(web.dig("depends_on", "migrate", "condition")).to eq("service_completed_successfully")
      expect(web.dig("healthcheck", "test").last).to end_with("/ready")
      expect(web.dig("environment", "MIGRATE_ON_START")).to eq("false")
      expect(services.dig("migrate", "command")).to eq(["./bin/rails", "hub:db:prepare"])
      expect(services.dig("caddy", "depends_on", "web", "condition")).to eq("service_healthy")
    end
  end

  # A setting the code reads but compose does not pass on would silently do nothing.
  # Any quoted NAME_LIKE_THIS counts: some are read through a helper, not from ENV itself.
  it "passes on every setting the app reads" do
    files = Rails.root.glob("{app,config,lib}/**/*.{rb,rake,yml}")
    code = files.flat_map { |path| path.readlines.grep_v(/^\s*#/) }.join
    read = code.scan(/["']([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)["']|ENV(?:\.fetch\(|\[)["']([A-Z0-9]+)["']/).flatten.compact
    not_for_operators = %w[BUNDLE_GEMFILE CI PIDFILE PORT RAILS_ENV SECRET_KEY_BASE_DUMMY POSTGRES_PASSWORD
                           APP_DATABASE_ROLE APP_DATABASE_PASSWORD]
    of_a_request = %w[CONTENT_LENGTH PATH_INFO REQUEST_METHOD SCRIPT_NAME]

    expect(read).to include("SIGN_IN_RATE_LIMIT", "LOG_FORMAT", "PORT")
    expect(read.uniq - not_for_operators - of_a_request - hub_settings).to be_empty
  end

  it "keeps database backups out of the image and the repository" do
    expect(Rails.root.join(".dockerignore").readlines(chomp: true)).to include("**/*.dump")
    expect(Rails.root.join(".gitignore").readlines(chomp: true)).to include("*.dump")
  end

  it "takes settings from the env file only, not from the calling shell" do
    Dir.mktmpdir do |dir|
      File.write("#{dir}/docker", %(#!/bin/sh\necho "${POSTGRES_HOST-unset} ${SMTP_PASSWORD-unset} $1"\n), perm: 0o755)
      File.write("#{dir}/settings", "")
      shell = { "PATH" => "#{dir}:#{ENV.fetch('PATH')}", "HUB_ENV_FILE" => "#{dir}/settings",
                "POSTGRES_HOST" => "localhost", "SMTP_PASSWORD" => "other" }

      output, = Open3.capture2e(shell, "bin/production", "up", chdir: Rails.root.to_s)
      expect(output).to eq("unset unset compose\n")
    end
  end

  it "offers every setting in the env template" do
    interpolated = %w[docker-compose.prod.yml deploy/compose.own-proxy.yml].flat_map do |file|
      Rails.root.join(file).read.scan(/\$\{([A-Z0-9_]+)/).flatten
    end
    passed_on = services.dig("web", "environment").select { |_name, value| value.nil? }.keys

    expect((interpolated + passed_on).uniq - settings_in("deploy/production.env.example")).to be_empty
  end

  it "documents every setting of the template in the README" do
    readme = Rails.root.join("README.md").read
    expect(settings_in("deploy/production.env.example").reject { |name| readme.include?("`#{name}`") }).to be_empty
  end

  it "has no password in the development files, and publishes their ports on loopback only" do
    development = compose("docker-compose.yml")

    expect(development.values_at("web", "db").map { |service| service.dig("environment", "POSTGRES_PASSWORD") })
      .to all(start_with("${POSTGRES_PASSWORD:?"))
    expect(Rails.root.join("config/database.yml").read).not_to include("development_password")
    expect(development.values_at("db", "redis").flat_map { |service| service["ports"] })
      .to all(start_with("127.0.0.1:"))
  end
end
