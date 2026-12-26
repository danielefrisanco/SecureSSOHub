# One log entry per request (TASK-033), in place of Rails' "Started",
# "Processing", "Parameters" and "Completed" lines when LOG_FORMAT is json:
# method, path, status, duration and client address, plus who it was for when
# that is known — `client_id` (the token's `azp`, or the approved client an
# OAuth request names) and `sub` (the token's, or the signed-in user's sso_id).
# If an exception ended it, `error` is its class — for a 4xx the only trace of
# it (config/initializers/request_log.rb). The request id is added to every
# entry by the formatter (JsonLogFormatter).
#
# Never the query string, parameters, headers or body: they carry codes, tokens
# and passwords. A 5xx is logged as an error, so it survives a higher log level
# and the silenced health checks.
#
# Sits where Rails::Rack::Logger was: inside RequestContext, which fills
# Current, and outside everything that can answer or fail.
class RequestLog
  # @param app [#call]
  # @param logger [#call] returns the logger, asked per request
  def initialize(app, logger: -> { Rails.logger })
    @app = app
    @logger = logger
  end

  def call(env)
    # Taken now: Warden rewrites both when it hands the request to its failure app.
    line = { event: "request", method: env["REQUEST_METHOD"], path: "#{env['SCRIPT_NAME']}#{env['PATH_INFO']}" }
    started = now
    status = 500 # unless the app returns, it raised
    response = @app.call(env)
    status = response.first
    response
  ensure
    write(line.merge(status: status, duration_ms: (now - started).round(1), **error(env), **attribution(env)))
  end

  private

  def now
    Process.clock_gettime(Process::CLOCK_MONOTONIC, :float_millisecond)
  end

  def write(line)
    level = line[:status] >= 500 ? Logger::ERROR : Logger::INFO
    @logger.call.add(level, line)
  end

  # ActionDispatch::ShowExceptions leaves it there.
  def error(env)
    { error: env["action_dispatch.exception"]&.class&.name }.compact
  end

  def attribution(env)
    claims = env.fetch(RackJwtVerifier::Middleware::RACK_ENV_PAYLOAD_KEY, {})
    {
      ip: Current.ip&.to_s,
      client_id: claims["azp"] || Current.client_uid,
      sub: claims["sub"] || Current.user&.sso_id || Current.subject
    }.compact
  end
end
