# What `GET /ready` treats as an outage (Readiness, TASK-033).
#
#   READINESS_CACHE  optional (default): the hub is still ready without its cache
#                    (Redis) — sign-in and tokens keep working, only the rate
#                    limits stop counting — and /ready answers 200 "degraded";
#                    required: 503, for operators who would rather stop traffic
#                    than serve it without rate limits.
readiness_cache = ENV.fetch("READINESS_CACHE", "optional")
unless %w[optional required].include?(readiness_cache)
  raise "READINESS_CACHE must be one of optional, required, got #{readiness_cache.inspect}"
end

Rails.application.config.x.readiness.cache_required = readiness_cache == "required"
