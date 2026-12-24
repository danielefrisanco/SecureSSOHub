require "rails_helper"
require "support/production_boot"

# config/initializers/rack_jwt_verifier.rb without a signing key, as in the
# asset precompile of the Docker build: the gem checks its key set when the
# middleware is built, and the guard must be mounted all the same.
RSpec.describe "the /api guard without a signing key" do
  include ProductionBoot

  it "boots in production, refuses every call and logs no deprecation" do
    output, status = boot_production(<<~RUBY)
      response = Rack::MockRequest.new(Rails.application).get("https://hub.test/api/v1/userinfo")
      print "guard=", response.status, " ", response.headers["www-authenticate"]
    RUBY

    expect(status).to be_success, output
    # The bare challenge is the guard's; the controller behind it would name an error.
    expect(output).to match(/guard=401 Bearer$/)
    expect(output).not_to match(/deprecat/i)
  end
end
