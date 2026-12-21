#!/bin/sh
# End-to-end check of a running deployment:
#   register -> /v1/users/me -> refresh -> replay the spent token (401 AUTH_REFRESH_REUSED)
#   -> the replay also revoked its successor.
# With PROMETHEUS_URL, also waits until Prometheus has scraped auth_refresh_reuse_total.
#
#   sh scripts/smoke.sh http://localhost:8080 [http://localhost:9090]
set -eu
base=${1:?usage: smoke.sh BASE_URL [PROMETHEUS_URL]}
prom=${2:-}
fail() { echo "smoke: $*" >&2; exit 1; }
field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p"; }
post() { curl -sS -X POST "$base$1" -H 'content-type: application/json' -d "$2" -w '\n%{http_code}'; }

curl -fs --retry 60 --retry-delay 2 --retry-all-errors -o /dev/null "$base/health/ready" || fail "$base never became ready"

email="smoke-$(date +%s)-$$@example.com"
pair=$(post /v1/auth/register "{\"email\":\"$email\",\"password\":\"correct-horse-battery\",\"name\":\"Smoke\"}")
[ "$(echo "$pair" | tail -1)" = 201 ] || fail "register: $pair"
access=$(echo "$pair" | field accessToken)
first=$(echo "$pair" | field refreshToken)

curl -fsS "$base/v1/users/me" -H "authorization: Bearer $access" | grep -q "\"email\":\"$email\"" || fail "/v1/users/me"

second=$(post /v1/auth/refresh "{\"refreshToken\":\"$first\"}" | field refreshToken)
[ -n "$second" ] || fail "refresh"

replay=$(post /v1/auth/refresh "{\"refreshToken\":\"$first\"}")
[ "$(echo "$replay" | tail -1)" = 401 ] && echo "$replay" | grep -q AUTH_REFRESH_REUSED || fail "replay: $replay"
[ "$(post /v1/auth/refresh "{\"refreshToken\":\"$second\"}" | tail -1)" = 401 ] || fail "the replay did not revoke the successor"

if [ -n "$prom" ]; then
  for _ in $(seq 1 30); do
    if curl -fsS "$prom/api/v1/query" --data-urlencode 'query=sum(auth_refresh_reuse_total)' | grep -q '"value":\[[0-9.]*,"[1-9]'; then
      echo "smoke: ok (Prometheus saw the replay)"
      exit 0
    fi
    sleep 2
  done
  fail "Prometheus never reported auth_refresh_reuse_total"
fi
echo "smoke: ok"
