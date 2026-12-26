# Whether this process can serve traffic (TASK-033), for `GET /ready`: one probe
# per thing the hub depends on. `/up` only says that the process is alive.
#
# A failed probe is logged with its reason and reported by name alone — the
# endpoint is public. To add a dependency, add a probe to PROBES; it is required
# unless `optional?` says otherwise.
class Readiness
  class ProbeFailed < StandardError; end

  PROBES = {
    database: -> { ActiveRecord::Base.with_connection { |connection| connection.select_value("SELECT 1") } },
    # RedisCacheStore swallows connection errors, so read back what was written.
    cache: lambda {
      value = SecureRandom.hex(8)
      Rails.cache.write("readiness/#{value}", value, expires_in: 10.seconds)
      raise ProbeFailed, "wrote a value and could not read it back" if Rails.cache.read("readiness/#{value}") != value
    },
    signing_key: -> { OAuth::SigningKey.for(realm: :default).kid }
  }.freeze

  # @return [Readiness] with every probe run once
  def self.check
    new(PROBES.to_h { |name, probe| [name, passes?(name, probe)] })
  end

  def self.passes?(name, probe)
    probe.call
    true
  rescue StandardError => e
    Rails.logger.error("Readiness: #{name} failed: #{e.class}: #{e.message}")
    false
  end
  private_class_method :passes?

  # @param results [Hash{Symbol => Boolean}] probe name => passed
  def initialize(results)
    @results = results
  end

  # @return [Boolean] every required dependency works
  def ready?
    failed.all? { |name| optional?(name) }
  end

  # @return [Hash] what the endpoint says: `status` is ready, degraded (only an
  #   optional dependency is down) or unavailable
  def as_json(*)
    { status: status, checks: @results.transform_values { |passed| passed ? "ok" : "failed" } }
  end

  private

  def status
    return "ready" if failed.empty?

    ready? ? "degraded" : "unavailable"
  end

  def failed
    @results.reject { |_name, passed| passed }.keys
  end

  def optional?(name)
    name == :cache && !Rails.configuration.x.readiness.cache_required
  end
end
