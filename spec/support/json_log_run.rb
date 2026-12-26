require "open3"

# The log of json_log_flows.rb, run once in a process of its own: the format is
# chosen at boot. Everything the script writes to the database is rolled back.
module JsonLogRun
  ENVIRONMENT = { "RAILS_ENV" => "test", "LOG_FORMAT" => "json", "CI" => "1", "PASSWORD_BREACH_CHECK" => "off" }.freeze
  # Without the runner's executor: every request brings its own.
  COMMAND = ["bin/rails", "runner", "--skip-executor", "spec/support/json_log_flows.rb"].freeze

  Result = Data.define(:lines, :facts) do
    # @return [Array<Hash>] the lines, parsed
    def entries
      lines.map { |line| JSON.parse(line) }
    end

    # @return [Array<Hash>] the entries of the requests to one endpoint
    def requests(method, path)
      entries.select { |entry| entry.values_at("event", "method", "path") == ["request", method, path] }
    end

    def text
      lines.join
    end
  end

  def self.result
    @result ||= begin
      output, status = Open3.capture2e(ENVIRONMENT, *COMMAND, chdir: Rails.root.to_s)
      raise output.lines.grep_v(/\A\{/).join unless status.success?

      *lines, facts = output.lines
      Result.new(lines: lines, facts: JSON.parse(facts))
    end
  end
end
