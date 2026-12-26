require "rails_helper"

RSpec.describe JsonLogFormatter do
  subject(:formatter) { described_class.new }

  let(:time) { Time.new(2026, 12, 26, 13, 5, 7.25, "+01:00") }

  def entry(message, severity: "INFO", with: formatter)
    line = with.call(severity, time, nil, message)
    expect(line.count("\n")).to eq(1)
    expect(line).to end_with("\n")
    JSON.parse(line)
  end

  it "writes one JSON object per entry, in UTC" do
    expect(entry("  Booted\n", severity: "WARN"))
      .to eq("time" => "2026-12-26T12:05:07.250Z", "level" => "warn", "message" => "Booted")
  end

  it "keeps a multi-line message, such as a backtrace, on one line" do
    expect(entry("boom\n  app/a.rb:1\n  app/b.rb:2")["message"]).to eq("boom\n  app/a.rb:1\n  app/b.rb:2")
  end

  it "turns a hash into fields and an exception into its class, message and backtrace" do
    expect(entry({ event: "request", status: 200 })).to include("event" => "request", "status" => 200)

    error = ArgumentError.new("nope").tap { |e| e.set_backtrace(["app/a.rb:1"]) }
    expect(entry(error)).to include("message" => "nope", "error" => "ArgumentError", "backtrace" => ["app/a.rb:1"])
    expect(entry(nil)).to include("message" => "nil")
  end

  it "adds the context of the moment, without its blanks" do
    context = { request_id: "req-1", other: nil }
    with_context = described_class.new(context: -> { context })

    expect(entry("x", with: with_context)).to include("request_id" => "req-1")
    expect(entry("x", with: with_context)).not_to have_key("other")
  end

  it "survives bytes that are not UTF-8" do
    expect(entry("caf\xE9".b)["message"]).to eq("caf\uFFFD")
    expect(entry({ path: "/\xFF".b, list: ["\xFE"] })).to include("path" => "/\uFFFD", "list" => ["\uFFFD"])
  end

  it "passes every entry through the redactor" do
    masked = described_class.new(redact: ->(fields) { fields.merge(message: "masked") })
    expect(entry("secret", with: masked)["message"]).to eq("masked")
  end
end
