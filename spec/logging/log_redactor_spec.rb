require "rails_helper"

RSpec.describe LogRedactor do
  subject(:redactor) { described_class.new { Rails.application.config.filter_parameters } }

  it "masks the values of sensitive fields, however deep" do
    expect(redactor.call({ password: "pw", user: { "email" => "ada@example.com", id: 7 } }))
      .to eq({ password: "[FILTERED]", user: { "email" => "[FILTERED]", id: 7 } })
  end

  it "masks name=value pairs in text by the same names" do
    {
      "GET /users/confirmation?confirmation_token=abc&locale=en" =>
        "GET /users/confirmation?confirmation_token=[FILTERED]&locale=en",
      "body: user[password]=pw&code=4711&code_verifier=v&client_id=app" =>
        "body: user[password]=[FILTERED]&code=[FILTERED]&code_verifier=[FILTERED]&client_id=app",
      "DETAIL:  Key (email)=(ada@example.com) already exists." =>
        "DETAIL:  Key (email)=([FILTERED]) already exists."
    }.each { |text, masked| expect(redactor.call(text)).to eq(masked) }
  end

  it "masks JWTs and Authorization values without needing a name" do
    jwt = OAuth::SigningKey.for(realm: :default).then { |key| JWT.encode({ sub: "x" }, key.private_key, "RS256") }

    expect(redactor.call("rejected #{jwt} from a client")).to eq("rejected [FILTERED] from a client")
    expect(redactor.call(["Authorization: Bearer abcdefgh12345"])).to eq(["Authorization: Bearer [FILTERED]"])
    expect(redactor.call("Basic YXBwOnNlY3JldA==")).to eq("Basic [FILTERED]")
  end

  it "leaves everything else alone" do
    entry = { event: "request", path: "/oauth/token", status: 200, client_id: "app", sub: "9f1c", ip: "::1", ok: true }
    expect(redactor.call(entry)).to eq(entry)
    expect(redactor.call("Readiness: database failed: a = b, retries=3"))
      .to eq("Readiness: database failed: a = b, retries=3")
  end

  it "asks for the filters again until the app has booted" do
    filters = []
    redactor = described_class.new { filters }
    allow(Rails.application).to receive(:initialized?).and_return(false)
    expect(redactor.call("pin=1")).to eq("pin=1")

    filters << :pin
    expect(redactor.call("pin=1")).to eq("pin=[FILTERED]")
  end
end
