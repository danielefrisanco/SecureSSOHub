# GET /ready — can this process serve traffic? 200 when it can, 503 when a
# required dependency is down (Readiness). For container health checks, load
# balancers and monitoring. API-only: no session, cookies or sign-in.
class ReadinessController < ActionController::API
  def show
    readiness = Readiness.check
    response.headers["Cache-Control"] = "no-store"
    render json: readiness, status: readiness.ready? ? :ok : :service_unavailable
  end
end
