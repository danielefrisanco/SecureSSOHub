#!/usr/bin/env bash
# Starts the whole production stack on this machine with throwaway settings,
# checks what only a running stack can show, and removes it again (TASK-033;
# CI runs it). Needs docker with compose, curl, openssl and python3.
#
#   deploy/smoke-test.sh           build the image, then test it
#   HUB_IMAGE=… SKIP_BUILD=1 deploy/smoke-test.sh   test an image you have
#   KEEP=1 deploy/smoke-test.sh    leave the stack running to look around
#
# Runs as its own compose project on its own ports and network range, so it
# touches neither a development nor a production stack on the same host.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

work=$(mktemp -d)
settings="$work/settings"
export COMPOSE_PROJECT_NAME="hub-smoke-$$" HUB_ENV_FILE="$settings"
https_port=${SMOKE_HTTPS_PORT:-18443}
http_port=${SMOKE_HTTP_PORT:-18080}
hub="https://localhost:$https_port"
failures=0
# This machine's own addresses: through localhost Docker hides who connects.
address=$(ip -4 route get 192.0.2.1 | sed -n 's/.* src \([0-9.]*\).*/\1/p')
address6=$(ip -6 addr show scope global | sed -n 's/.*inet6 \([^/]*\).*/\1/p' | head -n 1)

smtp_password=smtp-$(openssl rand -hex 16)
cat >"$settings" <<EOF
HUB_HOST=localhost
HUB_TLS=internal
HUB_IMAGE=${HUB_IMAGE:-secure-sso-hub:smoke}
HUB_HTTP_PORT=$http_port
HUB_HTTPS_PORT=$https_port
HUB_EDGE_SUBNET=${SMOKE_SUBNET:-10.213.48.0/24}
HUB_IPV6=$([ -n "$address6" ] && echo true || echo false)
SECRET_KEY_BASE=$(openssl rand -hex 64)
OIDC_SIGNING_KEY=$(openssl genrsa 2048 2>/dev/null | base64 | tr -d '\n')
POSTGRES_PASSWORD=owner-$(openssl rand -hex 16)
SECURE_SSO_HUB_DATABASE_PASSWORD=role-$(openssl rand -hex 16)
SMTP_ADDRESS=smtp.invalid
SMTP_USERNAME=smoke
SMTP_PASSWORD=$smtp_password
MAILER_FROM=no-reply@hub.invalid
EOF

# Must lose against the settings file, like any variable of the calling shell.
export POSTGRES_HOST=from-the-shell.invalid

compose() { bin/production "$@"; }

cleanup() {
  if [ -n "${KEEP:-}" ]; then
    echo "Kept. Remove it with: COMPOSE_PROJECT_NAME=$COMPOSE_PROJECT_NAME HUB_ENV_FILE=$settings bin/production down -v"
    return
  fi
  compose down --volumes --timeout 3 >/dev/null 2>&1 || true
  rm -r "$work"
}
trap cleanup EXIT

# check "what must be true" command…
check() {
  local what=$1
  shift
  if "$@" >"$work/output" 2>&1; then
    echo "ok    $what"
  else
    echo "FAIL  $what"
    sed 's/^/        /' "$work/output" | tail -n 15
    failures=$((failures + 1))
  fi
}

get() { curl -ksS --max-time 10 "$@"; }
answers() { [ "$(get -o "$work/body" -w '%{http_code}' "$hub$1")" = "$2" ] && grep -q "$3" "$work/body"; }
eventually() { for _ in $(seq 40); do "$@" && return; sleep 0.5; done; cat "$work/body"; return 1; }
sql() { compose exec -T db psql -U postgres -d secure_sso_hub_production -tAc "$1"; }

[ -n "${SKIP_BUILD:-}" ] || compose build web
compose up -d || { echo "The stack did not start"; compose logs --no-color --tail 40; exit 1; }

# --- TLS, health, addresses ---------------------------------------------------
check "/ready answers over TLS, everything ok" eventually answers /ready 200 '"status":"ready"'
check "plain http is redirected to https" \
  sh -c "curl -sSI http://localhost:$http_port/ | grep -i '^location: https://localhost/'"
check "discovery names the public host as issuer" \
  answers /.well-known/openid-configuration 200 '"issuer":"https://localhost"'
check "only Caddy publishes ports" \
  sh -c "! docker ps --filter label=com.docker.compose.project=$COMPOSE_PROJECT_NAME --format '{{.Names}} {{.Ports}}' | grep -v caddy | grep -e '->'"

register() {
  get -X POST "$hub/oauth/register" -H 'Content-Type: application/json' "$@" \
    -d "{\"client_name\":\"smoke $RANDOM\",\"redirect_uris\":[\"https://client.invalid/cb\"],\"token_endpoint_auth_method\":\"none\"}"
}
spoofed=203.0.113.9
# counted ADDRESS URL_HOST: registers a client over that address, claiming another one.
counted() {
  register --resolve "localhost:$https_port:$2" \
    -H "X-Forwarded-For: $spoofed" -H "Forwarded: for=$spoofed" -H "Client-Ip: $spoofed" >"$work/client"
  grep client_id "$work/client" &&
    [ "$(sql "SELECT host(registration_ip) FROM oauth_applications ORDER BY id DESC LIMIT 1")" = "$1" ]
}
check "a visitor who sends proxy headers is served, under their real address $address" counted "$address" "$address"
[ -z "$address6" ] || check "over IPv6 too, $address6" counted "$address6" "[$address6]"

# --- The database role --------------------------------------------------------
check "the hub's role cannot change the audit log" compose exec -T web ./bin/rails hub:db:check
as_hub() { sql "SET ROLE secure_sso_hub; $1"; }
check "the hub's role can add to it" as_hub "INSERT INTO audit_events (event, created_at) VALUES ('smoke', now())"
for statement in "UPDATE audit_events SET event = 'x'" "DELETE FROM audit_events" "TRUNCATE audit_events" \
  "DROP TABLE audit_events" "ALTER TABLE users ADD COLUMN x int"; do
  denied() { ! as_hub "$1" >"$work/denied" 2>&1 && grep -E 'permission denied|must be owner' "$work/denied"; }
  check "refused: $statement" denied "$statement"
done
no_owner_password() { ! compose exec -T web printenv | grep -q "owner-"; }
check "web does not know the owner's password" no_owner_password
passes_on() { [ "$(compose exec -T web printenv SMTP_PASSWORD)" = "$smtp_password" ]; }
check "an optional setting in the env file reaches the hub" passes_on
check "a second deploy migrates again without trouble" compose run --rm migrate

# --- The first administrator, as in the README ---------------------------------
password=$(openssl rand -hex 12)
create_administrator() {
  compose exec -T web ./bin/rails runner "User.new(email: 'admin@hub.invalid', name: 'Admin', \
    password: '$password', is_admin: true).tap(&:skip_confirmation!).save!"
}
check "an administrator can be created" create_administrator
signs_in() {
  local token
  token=$(get -c "$work/cookies" "$hub/users/sign_in" |
    sed -n 's/.*name="authenticity_token" value="\([^"]*\)".*/\1/p' | head -n 1)
  [ "$(get -b "$work/cookies" -o "$work/body" -w '%{http_code}' -H "Origin: $hub" "$hub/users/sign_in" \
    --data-urlencode "authenticity_token=$token" --data-urlencode "user[email]=admin@hub.invalid" \
    --data-urlencode "user[password]=$password")" = 303 ]
}
check "and sign in through Caddy, cookies and CSRF check included" signs_in

# --- Logs --------------------------------------------------------------------
canary=canary-$(openssl rand -hex 8)
get -o /dev/null -H "Authorization: Bearer $canary" "$hub/api/v1/userinfo"
get -o /dev/null "$hub/users/confirmation?confirmation_token=$canary"
get -o /dev/null -d "grant_type=authorization_code&code=$canary&code_verifier=$canary&client_id=x&client_secret=$canary" \
  "$hub/oauth/token"
# Malformed on purpose: the errors about these quote what was sent.
get -o /dev/null --data-raw "user[password]=$canary%zz" "$hub/users/sign_in"
get -o /dev/null --data-raw "user[password]=$canary%E9" "$hub/users/sign_in"
get -o /dev/null -H 'Content-Type: application/json' --data-raw "{\"password\": $canary}" "$hub/users/sign_in"
json_logs() {
  docker logs "$(compose ps -q web)" 2>/dev/null >"$work/web.log"
  python3 - "$work/web.log" <<'PY'
import json, sys
entries = [json.loads(line) for line in open(sys.argv[1])]
requests = {(e["method"], e["path"], e["status"]): e for e in entries if e.get("event") == "request"}
token = requests[("POST", "/oauth/token", 400)]
assert token["request_id"] and token["ip"] and token["duration_ms"] > 0, token
assert ("GET", "/api/v1/userinfo", 401) in requests, list(requests)
assert requests[("POST", "/users/sign_in", 303)]["sub"], "the signed-in user is not named"
assert requests[("POST", "/users/sign_in", 400)]["error"], "the reason for a refusal is not named"
assert not any(path == "/ready" for _, path, _ in requests), "healthy checks are logged"
PY
}
check "the hub's stdout is JSON, one entry per request" json_logs

# --- Outages -----------------------------------------------------------------
compose stop --timeout 1 redis >/dev/null 2>&1
check "without Redis the hub is degraded, not down" eventually answers /ready 200 '"status":"degraded"'
compose stop --timeout 1 db >/dev/null 2>&1
check "without its database it is unavailable" eventually answers /ready 503 '"database":"failed"'
compose start db redis >/dev/null 2>&1
check "and it recovers by itself" eventually answers /ready 200 '"status":"ready"'

compose stop --timeout 5 web >/dev/null 2>&1
get -o /dev/null "$hub/users/password/edit?reset_password_token=$canary"
check "Caddy logs the failed request" sh -c "docker logs $(compose ps -q caddy) 2>&1 | grep -q 'users/password/edit'"
no_leak() { ! compose logs --no-color 2>&1 | grep -e "$canary" -e "$password" -e "$smtp_password" -e admin@hub.invalid; }
check "no token, code, password or email address is in any log" no_leak

[ "$failures" = 0 ] || { echo "$failures check(s) failed"; compose logs --tail 40; exit 1; }
echo "All checks passed"
