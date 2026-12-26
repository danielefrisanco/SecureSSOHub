# Per-request context for the audit log (TASK-029) and the request log
# (TASK-033), reset by Rails after every request and job. RequestContext
# (lib/middleware) sets the address and request id; a Warden hook
# (config/initializers/audit.rb) sets the signed-in user, who is the actor of
# whatever the request changes unless the caller names one.
#
# For the request log only: `client_uid`, the client an OAuth request names
# (OAuth::RequestAttribution), and `subject`, the `sub` of a token issued in it
# (config/initializers/doorkeeper.rb).
class Current < ActiveSupport::CurrentAttributes
  attribute :ip, :request_id, :user, :client_uid, :subject
end
