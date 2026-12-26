require "rails_helper"

# The client's address behind Caddy (TASK-033), as Rails computes it with the
# proxies of docker-compose.prod.yml trusted: Caddy connects from the edge
# network and sends X-Forwarded-For with the one address it saw, and removes a
# visitor's own Forwarded and Client-Ip headers (deploy/Caddyfile). The running
# stack is checked by deploy/smoke-test.sh.
RSpec.describe "The client address behind the proxy" do
  let(:caddy) { "10.213.47.2" }
  let(:trusted) { [IPAddr.new("10.213.47.0/24")] }

  def remote_ip(headers, from: caddy, proxies: trusted)
    seen = nil
    app = ->(env) { [200, {}, [seen = ActionDispatch::Request.new(env).remote_ip]] }
    env = Rack::MockRequest.env_for("/", { "REMOTE_ADDR" => from }.merge(headers))
    ActionDispatch::RemoteIp.new(app, true, proxies).call(env)
    seen
  end

  it "is the visitor's, not Caddy's" do
    expect(remote_ip({ "HTTP_X_FORWARDED_FOR" => "198.51.100.7" })).to eq("198.51.100.7")
    expect(remote_ip({ "HTTP_X_FORWARDED_FOR" => "2001:db8::7" })).to eq("2001:db8::7")
  end

  # Why the range is explicit: with Rails' default every private address counts
  # as a proxy, and a proxy that appends (nginx's usual setting) would let an
  # intranet visitor choose the address in front of their own.
  it "is an intranet visitor's own address, even if they send one themselves" do
    headers = { "HTTP_X_FORWARDED_FOR" => "203.0.113.9, 192.168.1.20" }

    expect(remote_ip(headers)).to eq("192.168.1.20")
    expect(remote_ip(headers, proxies: nil)).to eq("203.0.113.9")
  end

  # Rails does not ask who is connecting: trusting only the proxy does not stop
  # someone who reaches the hub past it. Compose does, by publishing no port of
  # `web` (spec/deploy/compose_spec.rb). If this starts to fail, Rails got better.
  it "is whatever the header says when someone connects past the proxy" do
    expect(remote_ip({ "HTTP_X_FORWARDED_FOR" => "203.0.113.9" }, from: "198.51.100.7")).to eq("203.0.113.9")
  end

  # Why Caddy drops them: Rails refuses the request when they disagree.
  it "cannot be told when Forwarded or Client-Ip name someone else" do
    %w[HTTP_FORWARDED HTTP_CLIENT_IP].zip(["for=203.0.113.9", "203.0.113.9"]).each do |name, value|
      expect { remote_ip({ "HTTP_X_FORWARDED_FOR" => "198.51.100.7", name => value }) }
        .to raise_error(ActionDispatch::RemoteIp::IpSpoofAttackError)
    end
    expect(Rails.root.join("deploy/Caddyfile").read).to include("header_up -Forwarded\n", "header_up -Client-Ip\n")
  end
end
