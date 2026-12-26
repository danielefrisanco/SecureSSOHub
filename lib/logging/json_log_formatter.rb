require "json"
require "time"

# Logger formatter that writes every entry as one JSON object on one line
# (TASK-033): `time` (UTC), `level`, what `context` adds (the request id), then
# the message — a Hash becomes fields of its own, anything else `message`.
class JsonLogFormatter
  # @param context [#call] fields for every entry, asked each time
  # @param redact [#call] takes the entry, returns it without credentials (LogRedactor)
  def initialize(context: -> { {} }, redact: :itself.to_proc)
    @context = context
    @redact = redact
  end

  # The Logger formatter interface.
  #
  # @return [String]
  def call(severity, time, _progname, message)
    entry = { time: time.getutc.iso8601(3), level: severity.to_s.downcase }
    entry.merge!(@context.call.compact, fields(message))
    "#{JSON.generate(@redact.call(utf8(entry)))}\n"
  end

  private

  def fields(message)
    case message
    when Hash then message
    when Exception then { message: message.message, error: message.class.name, backtrace: message.backtrace }.compact
    when String then { message: message.strip }
    else { message: message.inspect }
    end
  end

  # JSON is UTF-8, but a request path or a database error may hold any bytes.
  def utf8(value)
    case value
    when Hash then value.transform_values { |item| utf8(item) }
    when Array then value.map { |item| utf8(item) }
    when String then value.dup.force_encoding(Encoding::UTF_8).scrub
    else value
    end
  end
end
