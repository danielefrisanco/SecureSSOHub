module OAuth
  # Names the client of an OAuth request in the request log (RequestLog,
  # TASK-033), prepended into Doorkeeper's token and authorization controllers
  # from config/initializers/doorkeeper.rb. Only an approved client's id is
  # logged: anything else is whatever the caller typed. Runs before the rate
  # limits, so a refused request is attributed too.
  module RequestAttribution
    include PresentedClient

    def self.prepended(base)
      base.prepend_before_action :attribute_request_to_client
    end

    private

    def attribute_request_to_client
      client_id = presented_client_id
      Current.client_uid = client_id if Clients.usable?(client_id)
    end
  end
end
