# Required by doorkeeper-openid_connect 2.0 (per-client post-logout redirect URIs for
# RP-initiated logout); the hub does not offer that logout yet.
class AddPostLogoutRedirectUrisToOAuthApplications < ActiveRecord::Migration[8.1]
  def change
    add_column :oauth_applications, :post_logout_redirect_uris, :text
  end
end
