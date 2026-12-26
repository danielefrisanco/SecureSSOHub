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

  it "masks quoted values by the same names, in JSON, Ruby and SQL" do
    {
      '{"user":{"password":"p\"w, x","otp": 4711,"id":7}}' =>
        '{"user":{"password":[FILTERED],"otp": [FILTERED],"id":7}}',
      %q({:password=>"pw", "secret" => "s", name: "Ada", token: 't'}) =>
        '{:password=>[FILTERED], "secret" => [FILTERED], name: "Ada", token: [FILTERED]}',
      %q("users"."encrypted_password" = 'x y' LIMIT 1) => '"users"."encrypted_password" = [FILTERED] LIMIT 1',
      'params: "{\"password\":\"pw\"}"' => 'params: "{\"password\":[FILTERED]',
      %q(note: "password='pw' was refused") => 'note: "password=[FILTERED] was refused"',
      '{"password":"cut off' => '{"password":[FILTERED]'
    }.each { |text, masked| expect(redactor.call(text)).to eq(masked) }
  end

  it "masks email addresses, but not the id of a mail that was sent" do
    expect(redactor.call("550 5.1.1 <ada.l+x@mail.example.com>: Recipient address rejected"))
      .to eq("550 5.1.1 <[FILTERED]>: Recipient address rejected")
    sent = { event: "mail_delivered", message_id: "6a1b.2c@hub.example.mail" }
    expect(redactor.call(sent)).to eq(sent)
  end

  it "masks a request body that Rails could not parse" do
    expect(redactor.call("Error occurred while parsing request parameters.\nContents:\n\n{\"a\": pw}\nmore"))
      .to eq("Error occurred while parsing request parameters.\nContents:\n[FILTERED]")
  end

  it "takes time in proportion to the text, whatever a client sends" do
    patterns = described_class.constants.map { |name| described_class.const_get(name) }.grep(Regexp)
    expect(patterns).to all(satisfy { |pattern| Regexp.linear_time?(pattern) })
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
    trace = "NoMethodError (undefined method 'email' for nil):\n  \napp/models/access_token.rb:12:in 'OAuth::Token#x'"
    expect(redactor.call(trace)).to eq(trace)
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
