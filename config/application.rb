require_relative "boot"

require "rails"
# Pick the frameworks you want:
require "active_model/railtie"
require "active_job/railtie"
require "active_record/railtie"
require "action_controller/railtie"
require "action_mailer/railtie"
require "action_view/railtie"
require "action_cable/engine"
# require "rails/test_unit/railtie"

require_relative "../lib/logging/log_format"
require_relative "../lib/logging/json_log_formatter"
require_relative "../lib/logging/log_redactor"

# Require the gems listed in Gemfile, including any gems
# you've limited to :test, :development, or :production.
Bundler.require(*Rails.groups)

module SecureSsoHub
  class Application < Rails::Application
    # Initialize configuration defaults for originally generated Rails version.
    config.load_defaults 8.1

    # Please, add to the `ignore` list any other `lib` subdirectories that do
    # not contain `.rb` files, or that should not be reloaded or eager loaded.
    # Common ones are `templates`, `generators`, or `middleware`, for example.
    config.autoload_lib(ignore: %w[assets logging middleware tasks])

    # Configuration for the application, engines, and railties goes here.
    #
    # These settings can be overridden in specific environments using the files
    # in config/environments, which are processed later.
    #
    # config.time_zone = "Central Time (US & Canada)"
    # config.eager_load_paths << Rails.root.join("extras")

    # Log format (LOG_FORMAT, TASK-033). JSON goes to stdout, one object per line,
    # with the request id on each and sensitive values masked; the entry per request
    # is config/initializers/request_log.rb. Text is what the environment sets up.
    config.x.log_format = LogFormat.current
    if LogFormat.json?
      config.colorize_logging = false
      config.logger = ActiveSupport::Logger.new($stdout, formatter: JsonLogFormatter.new(
        context: -> { Rails.application.initialized? ? { request_id: Current.request_id } : {} },
        redact: LogRedactor.new { Rails.application.config.filter_parameters }
      ))
    end

    # Don't generate system test files.
    config.generators.system_tests = nil
  end
end
