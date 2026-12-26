# Which format the hub logs in (TASK-033), from LOG_FORMAT: `json`, one object
# per line for a log collector (the default in production), or `text`, Rails'
# own lines for a person reading along. Plain Ruby: Puma asks before Rails is
# loaded (config/puma.rb).
module LogFormat
  FORMATS = %w[json text].freeze

  # @param env [Hash{String => String}]
  # @return [String] one of FORMATS
  def self.current(env = ENV)
    format = env.fetch("LOG_FORMAT") { env["RAILS_ENV"] == "production" ? "json" : "text" }
    raise "LOG_FORMAT must be one of #{FORMATS.join(', ')}, got #{format.inspect}" unless FORMATS.include?(format)

    format
  end

  def self.json?(env = ENV)
    current(env) == "json"
  end
end
