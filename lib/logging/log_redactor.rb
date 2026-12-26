require "active_support/parameter_filter"

# Last line of defence for the log (TASK-033): nothing in the app logs a
# credential on purpose, but an exception message or a gem might. Applies
# `filter_parameters` — the one list of sensitive names — to an entry's fields
# and to the `name=value` pairs inside its text, and masks what is recognisable
# without a name: JWTs and Authorization header values.
class LogRedactor
  MASK = ActiveSupport::ParameterFilter::FILTERED
  JWT = /\beyJ[\w-]+\.[\w-]+\.[\w-]*/
  AUTHORIZATION = %r{\b(Bearer|Basic|DPoP) +[\w.~+/-]{8,}=*}i
  # `token=abc` in a URL, and PostgreSQL's `Key (email)=(ada@example.com)`.
  PAIR = /(?<name>[\w\[\].-]+)(?<equals>\)?=\(?)(?<value>[^&\s"'<>)]+)/

  # @yieldreturn [Array] the filters; asked again until the app has booted,
  #   because initializers and gems add theirs while it does
  def initialize(&filters)
    @filters = filters
  end

  # @param value [Object] a log entry or any part of one
  # @return [Object] the same shape, credentials masked
  def call(value)
    case value
    when Hash then parameter_filter.filter(value).transform_values { |item| call(item) }
    when Array then value.map { |item| call(item) }
    when String then redact(value)
    else value
    end
  end

  private

  def redact(text)
    text = text.gsub(JWT, MASK).gsub(AUTHORIZATION) { "#{Regexp.last_match(1)} #{MASK}" }
    text.gsub(PAIR) do
      pair = Regexp.last_match
      "#{pair[:name]}#{pair[:equals]}#{parameter_filter.filter_param(pair[:name], pair[:value])}"
    end
  end

  def parameter_filter
    return @parameter_filter if @parameter_filter

    filter = ActiveSupport::ParameterFilter.new(@filters.call)
    @parameter_filter = filter if Rails.application&.initialized?
    filter
  end
end
