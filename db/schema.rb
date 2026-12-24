# This file is auto-generated from the current state of the database. Instead
# of editing this file, please use the migrations feature of Active Record to
# incrementally modify your database, and then regenerate this schema definition.
#
# This file is the source Rails uses to define your schema when running `bin/rails
# db:schema:load`. When creating a new database, `bin/rails db:schema:load` tends to
# be faster and is potentially less error prone than running all of your
# migrations from scratch. Old migrations may fail to apply correctly if those
# migrations use external dependencies or application code.
#
# It's strongly recommended that you check this file into your version control system.

ActiveRecord::Schema[8.1].define(version: 2026_12_24_084016) do
  # These are extensions that must be enabled in order to support this database
  enable_extension "pg_catalog.plpgsql"

  create_table "audit_events", force: :cascade do |t|
    t.bigint "actor_id"
    t.string "client_uid"
    t.datetime "created_at", null: false
    t.string "event", null: false
    t.inet "ip"
    t.string "jti"
    t.jsonb "metadata", default: {}, null: false
    t.string "request_id"
    t.bigint "subject_id"
    t.index ["actor_id", "created_at"], name: "index_audit_events_on_actor_id_and_created_at"
    t.index ["client_uid", "created_at"], name: "index_audit_events_on_client_uid_and_created_at"
    t.index ["created_at"], name: "index_audit_events_on_created_at"
    t.index ["event", "created_at"], name: "index_audit_events_on_event_and_created_at"
    t.index ["subject_id", "created_at"], name: "index_audit_events_on_subject_id_and_created_at"
  end

  create_table "oauth_access_grants", force: :cascade do |t|
    t.bigint "application_id", null: false
    t.string "code_challenge"
    t.string "code_challenge_method"
    t.datetime "created_at", null: false
    t.integer "expires_in", null: false
    t.text "redirect_uri", null: false
    t.string "resource"
    t.bigint "resource_owner_id", null: false
    t.datetime "revoked_at"
    t.string "scopes", default: "", null: false
    t.string "token", null: false
    t.index ["application_id"], name: "index_oauth_access_grants_on_application_id"
    t.index ["resource_owner_id"], name: "index_oauth_access_grants_on_resource_owner_id"
    t.index ["token"], name: "index_oauth_access_grants_on_token", unique: true
  end

  create_table "oauth_access_tokens", force: :cascade do |t|
    t.bigint "access_grant_id"
    t.bigint "application_id", null: false
    t.datetime "created_at", null: false
    t.integer "expires_in"
    t.string "jti"
    t.string "refresh_token"
    t.string "resource"
    t.bigint "resource_owner_id"
    t.datetime "revoked_at"
    t.string "scopes"
    t.string "token", null: false
    t.index ["access_grant_id"], name: "index_oauth_access_tokens_on_access_grant_id"
    t.index ["application_id"], name: "index_oauth_access_tokens_on_application_id"
    t.index ["jti"], name: "index_oauth_access_tokens_on_jti", unique: true
    t.index ["refresh_token"], name: "index_oauth_access_tokens_on_refresh_token", unique: true
    t.index ["resource_owner_id"], name: "index_oauth_access_tokens_on_resource_owner_id"
    t.index ["token"], name: "index_oauth_access_tokens_on_token", unique: true
  end

  create_table "oauth_applications", force: :cascade do |t|
    t.string "approval_state", default: "approved", null: false
    t.string "client_type", default: "confidential", null: false
    t.string "client_uri"
    t.boolean "confidential", default: true, null: false
    t.jsonb "contacts"
    t.datetime "created_at", null: false
    t.datetime "last_used_at"
    t.string "logo_uri"
    t.string "name", null: false
    t.bigint "owner_id"
    t.text "redirect_uri", null: false
    t.string "registered_via", default: "admin", null: false
    t.inet "registration_ip"
    t.string "scopes", default: "", null: false
    t.string "secret"
    t.string "software_id"
    t.string "software_version"
    t.string "uid", null: false
    t.datetime "updated_at", null: false
    t.text "post_logout_redirect_uris"
    t.index ["approval_state"], name: "index_oauth_applications_on_approval_state"
    t.index ["owner_id"], name: "index_oauth_applications_on_owner_id"
    t.index ["registration_ip", "created_at"], name: "index_oauth_applications_on_registration_ip_and_created_at"
    t.index ["uid"], name: "index_oauth_applications_on_uid", unique: true
  end

  create_table "oauth_consents", force: :cascade do |t|
    t.datetime "created_at", null: false
    t.datetime "granted_at", null: false
    t.bigint "oauth_application_id", null: false
    t.datetime "revoked_at"
    t.string "scopes", default: "", null: false
    t.datetime "updated_at", null: false
    t.bigint "user_id", null: false
    t.index ["oauth_application_id"], name: "index_oauth_consents_on_oauth_application_id"
    t.index ["user_id", "oauth_application_id"], name: "index_oauth_consents_live_per_user_and_client", unique: true, where: "(revoked_at IS NULL)"
    t.index ["user_id"], name: "index_oauth_consents_on_user_id"
  end

  create_table "oauth_openid_requests", force: :cascade do |t|
    t.bigint "access_grant_id", null: false
    t.string "nonce", null: false
    t.index ["access_grant_id"], name: "index_oauth_openid_requests_on_access_grant_id"
  end

  create_table "users", force: :cascade do |t|
    t.datetime "confirmation_sent_at"
    t.string "confirmation_token"
    t.datetime "confirmed_at"
    t.datetime "created_at", null: false
    t.datetime "current_sign_in_at"
    t.string "current_sign_in_ip"
    t.datetime "disabled_at"
    t.string "email", default: "", null: false
    t.string "encrypted_password", default: "", null: false
    t.integer "failed_attempts", default: 0, null: false
    t.boolean "is_admin", default: false
    t.datetime "last_sign_in_at"
    t.string "last_sign_in_ip"
    t.datetime "locked_at"
    t.string "name"
    t.datetime "remember_created_at"
    t.datetime "reset_password_sent_at"
    t.string "reset_password_token"
    t.integer "sign_in_count", default: 0, null: false
    t.string "sso_id", default: "", null: false
    t.string "unconfirmed_email"
    t.string "unlock_token"
    t.datetime "updated_at", null: false
    t.index ["confirmation_token"], name: "index_users_on_confirmation_token", unique: true
    t.index ["email"], name: "index_users_on_email", unique: true
    t.index ["reset_password_token"], name: "index_users_on_reset_password_token", unique: true
    t.index ["sso_id"], name: "index_users_on_sso_id", unique: true
    t.index ["unlock_token"], name: "index_users_on_unlock_token", unique: true
  end

  add_foreign_key "oauth_access_grants", "oauth_applications", column: "application_id"
  add_foreign_key "oauth_access_tokens", "oauth_access_grants", column: "access_grant_id", on_delete: :nullify
  add_foreign_key "oauth_access_tokens", "oauth_applications", column: "application_id"
  add_foreign_key "oauth_applications", "users", column: "owner_id"
  add_foreign_key "oauth_consents", "oauth_applications"
  add_foreign_key "oauth_consents", "users"
  add_foreign_key "oauth_openid_requests", "oauth_access_grants", column: "access_grant_id", on_delete: :cascade
end
