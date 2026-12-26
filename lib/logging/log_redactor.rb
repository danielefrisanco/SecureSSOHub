require "active_support/parameter_filter"
require "strscan"

# Last line of defence for the log (TASK-033): nothing in the app logs a
# credential on purpose, but an exception message or a gem might. Applies
# `filter_parameters` — the one list of sensitive names — to an entry's fields
# and to the names and values inside its text, and masks what is recognisable
# without a name: JWTs, Authorization header values, email addresses and the
# request body Rails quotes when it cannot parse it.
class LogRedactor
  MASK = ActiveSupport::ParameterFilter::FILTERED
  JWT = /\beyJ[\w-]+\.[\w-]+\.[\w-]*/
  AUTHORIZATION = %r{\b(Bearer|Basic|DPoP) +[\w.~+/-]{8,}=*}i
  # `token=abc` in a URL, and PostgreSQL's `Key (email)=(ada@example.com)`.
  PAIR = /(?<name>[\w\[\].-]+)(?<equals>\)?=\(?)(?<value>[^&\s"'<>)]+)/
  # Up to the value of `"token": "abc"`, `token: 'abc'` or `:token => "abc"`.
  NAME = /(?<name>[\w\[\].-]+)(?<quote>\\*["'])?\s*(?<sign>=>|[:=])\s*/
  # The value. One whose closing quote is missing or escaped goes on to the end.
  QUOTED = /\\*(?:"(?:\\.|[^"\\])*"?|'(?:\\.|[^'\\])*'?)/m
  # In JSON it may do without quotes: `"pin": 4711`. Elsewhere that is no value: `token.rb:12`.
  BARE = /[^\s,}\])&"'<>]+/
  EMAIL = /[[:word:].!#$%&*+?^~-]+@[[:word:]-]+(?:\.[[:word:]-]+)+/
  # Written by ActionDispatch::Http::Parameters at debug level.
  UNPARSED_BODY = /(?<=parsing request parameters\.\nContents:\n).+/m
  # Looks like an email address, and is what one searches a mail server's log for.
  MESSAGE_ID = "message_id".freeze

  # @yieldreturn [Array] the filters; asked again until the app has booted,
  #   because initializers and gems add theirs while it does
  def initialize(&filters)
    @filters = filters
  end

  # @param value [Object] a log entry or any part of one
  # @return [Object] the same shape, credentials masked
  def call(value)
    case value
    when Hash then parameter_filter.filter(value).to_h { |key, item| [key, key.to_s == MESSAGE_ID ? item : call(item)] }
    when Array then value.map { |item| call(item) }
    when String then redact(value)
    else value
    end
  end

  private

  def redact(text)
    text = text.sub(UNPARSED_BODY, MASK).gsub(JWT, MASK).gsub(AUTHORIZATION) { "#{Regexp.last_match(1)} #{MASK}" }
    text = text.gsub(PAIR) do
      pair = Regexp.last_match
      "#{pair[:name]}#{pair[:equals]}#{parameter_filter.filter_param(pair[:name], pair[:value])}"
    end
    redact_quoted(text).gsub(EMAIL, MASK)
  end

  # Steps over the name only, so that a value which is not masked is searched too.
  def redact_quoted(text)
    scanner = StringScanner.new(text)
    redacted = +""
    while (up_to_value = scanner.scan_until(NAME))
      redacted << up_to_value
      bare = scanner[:quote] && scanner[:sign] != "="
      redacted << MASK if sensitive?(scanner[:name]) && (scanner.skip(QUOTED) || (bare && scanner.skip(BARE)))
    end
    redacted << scanner.rest
  end

  def sensitive?(name)
    parameter_filter.filter_param(name, "") == MASK
  end

  def parameter_filter
    return @parameter_filter if @parameter_filter

    filter = ActiveSupport::ParameterFilter.new(@filters.call)
    @parameter_filter = filter if Rails.application&.initialized?
    filter
  end
end
