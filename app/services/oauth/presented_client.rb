module OAuth
  # The client an OAuth request names, for Doorkeeper's controllers. Not
  # authenticated: a client_id is public, so this says who the request claims to
  # be from, never that it is.
  module PresentedClient
    private

    # Where Doorkeeper looks for it: HTTP Basic first, then the parameter.
    def presented_client_id
      if request.authorization.to_s.start_with?("Basic ")
        ActionController::HttpAuthentication::Basic.user_name_and_password(request).first.to_s
      else
        params[:client_id].to_s
      end
    end
  end
end
