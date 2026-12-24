require "rails_helper"

# The consent page's wiring into Doorkeeper::AuthorizationsController. The page
# itself is spec/requests/oauth/consent_spec.rb; this guards the boot order.
RSpec.describe OAuth::ConsentScreen do
  # Under eager loading (CI sets CI=true, production) the controller's view
  # class is built before config/initializers/doorkeeper.rb prepends this
  # module; the view must still see the `consent` helper.
  it "exposes consent to the controller's views" do
    view_class = Doorkeeper::AuthorizationsController.view_context_class

    expect(view_class.method_defined?(:consent)).to be(true)
  end

  describe "the page's Content-Security-Policy" do
    def policy_for(redirect_uri)
      described_class::Consent.new(request_params: { redirect_uri: redirect_uri }).content_policy
    end

    it "admits the client's logo and redirect target, and nothing else" do
      expect(policy_for("https://client.test:8443/cb"))
        .to eq(ContentPolicy.build("img-src" => "'self' data: https:",
                                   "form-action" => "'self' https://client.test:8443"))
    end

    it "admits a private-use scheme, with or without an empty host" do
      %w[com.example.app:/cb com.example.app:///cb].each do |uri|
        expect(policy_for(uri)).to include("; form-action 'self' com.example.app:; ")
      end
    end

    # Valid in a URI, but `;` ends a CSP directive and `,` a whole policy.
    ["https://a;script-src/cb", "https://a,b.test/cb", "https://a'b.test/cb", "https://*/cb"].each do |uri|
      it "leaves a host like the one of #{uri} out of the policy" do
        expect(policy_for(uri)).to eq(ContentPolicy.build("img-src" => "'self' data: https:"))
      end
    end
  end
end
