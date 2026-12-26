require "ipaddr"

# Whose X-Forwarded-For the hub believes (TASK-033). Rate limits, the audit log
# and the registration cap count the client's address (`request.remote_ip`):
# trust too little and every visitor has the proxy's address, trust too much and
# a visitor can choose their own. Rails reads the header whoever connects, so the
# hub's own port must be reachable through the proxy only.
#
#   TRUSTED_PROXIES  addresses or CIDR ranges of the reverse proxies, separated
#                    by commas or spaces. Replaces Rails' default, which is
#                    every loopback and private range — right behind a proxy on
#                    the same machine, too wide where visitors have private
#                    addresses themselves (an intranet).
#
# Validated at boot: a typo must not leave a proxy untrusted, and a range that
# holds every address would let anyone pick the address they are counted under.
trusted_proxies = ENV["TRUSTED_PROXIES"].to_s.split(/[\s,]+/).reject(&:empty?).map do |value|
  range = begin
    IPAddr.new(value)
  rescue IPAddr::Error
    raise "TRUSTED_PROXIES must list IP addresses or CIDR ranges, got #{value.inspect}"
  end
  raise "TRUSTED_PROXIES must not trust every address, got #{value.inspect}" if range.prefix.zero?

  range
end
Rails.application.config.action_dispatch.trusted_proxies = trusted_proxies if trusted_proxies.any?
