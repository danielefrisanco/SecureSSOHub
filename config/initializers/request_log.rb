require_relative "../../lib/middleware/request_log"

# With LOG_FORMAT=json (config/application.rb, TASK-033) a request is one entry,
# written by RequestLog, and Rails' own lines about it are switched off: they are
# prose, several per request, and print the parameters. An exception that ends in
# a 5xx is still logged by Rails, as one entry.
if Rails.application.config.x.log_format == "json"
  Rails.application.config.middleware.swap(Rails::Rack::Logger, RequestLog)

  # Not one that ends in a 4xx: its message quotes the request. A form with a
  # stray % in the password is "invalid %-encoding (<the password>)", with no
  # name to mask it by. RequestLog names the exception's class instead.
  Rails.application.config.action_dispatch.log_rescued_responses = false

  Rails.application.config.after_initialize do
    # A rake task does not load them by itself.
    %w[action_controller action_dispatch action_view action_mailer].each { |name| require "#{name}/log_subscriber" }
    ActionController::LogSubscriber.detach_from :action_controller
    ActionDispatch::LogSubscriber.detach_from :action_dispatch
    ActionView::LogSubscriber.detach_from :action_view

    # Rails logs the whole mail at debug level, with the reset or confirmation
    # link in it. A failed delivery raises, and is logged as an exception.
    ActionMailer::LogSubscriber.detach_from :action_mailer
    ActiveSupport::Notifications.subscribe("deliver.action_mailer") do |event|
      next if event.payload[:exception]

      Rails.logger.info(event: "mail_delivered", mailer: event.payload[:mailer],
                        message_id: event.payload[:message_id], duration_ms: event.duration.round(1))
    end
  end
end
