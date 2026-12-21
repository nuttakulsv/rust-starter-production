#!/bin/sh
# Builds the release binaries, runs the starter against PostgreSQL and drives it
# with tools/bench.
#
#   sh bench/run.sh [driver flags, e.g. -duration 10s -c 32 -overload 2]
#
# DATABASE_URL (with DATABASE_USERNAME and DATABASE_PASSWORD) uses a server of
# your own; without it an embedded PostgreSQL starts in .data/bench-postgres.
set -eu
ulimit -n 8192 2>/dev/null || true # the overload run opens thousands of connections
cd "$(dirname "$0")/.."
out=.data/bench
bin=target/release
mkdir -p "$out"
pids=""
cleanup() {
  for p in $pids; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

cargo build --release --locked --workspace --bins
[ -f "$out/jwt.pem" ] || openssl genpkey -algorithm ed25519 -out "$out/jwt.pem"

if [ -z "${DATABASE_URL:-}" ]; then
  : > "$out/db.url"
  "$bin/dev" --db-only .data/bench-postgres > "$out/db.url" 2> "$out/db.log" &
  db=$!
  pids=$db
  until [ -s "$out/db.url" ]; do
    kill -0 "$db" 2>/dev/null || { cat "$out/db.log" >&2; exit 1; }
    sleep 0.5
  done
  DATABASE_URL=$(cat "$out/db.url")
  export DATABASE_URL
fi

# Loopback only: these rate limits are no place for a network.
APP_ENV=prod JWT_PRIVATE_KEY_FILE="$out/jwt.pem" BIND_ADDRESS=127.0.0.1 MANAGEMENT_BIND_ADDRESS=127.0.0.1 \
  RATE_LIMIT_MAX=1000000000 AUTH_RATE_LIMIT_MAX=1000000000 \
  "$bin/starter" > "$out/server.log" 2>&1 &
server=$!
pids="$pids $server"
curl -fs --retry 60 --retry-delay 1 --retry-all-errors -o /dev/null http://127.0.0.1:8080/health/ready

{
  echo "$(rustc --version), $(uname -sm), $(getconf _NPROCESSORS_ONLN) CPUs, commit $(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
  echo
} > "$out/report.md"
"$bin/bench" "$@" | tee -a "$out/report.md"
echo "Server RSS after the run: $(( $(ps -o rss= -p "$server") / 1024 )) MiB" | tee -a "$out/report.md"
