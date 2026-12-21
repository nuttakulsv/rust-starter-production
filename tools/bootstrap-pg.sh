#!/bin/sh
set -eu
umask 077
version=17.12.0
case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) echo "Unsupported PostgreSQL platform" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64v8 ;;
  *) echo "Unsupported PostgreSQL architecture" >&2; exit 1 ;;
esac
if [ "$#" -gt 0 ]; then
  cache=$1
elif [ -n "${EMBEDDED_POSTGRES_DIR:-}" ]; then
  cache=$EMBEDDED_POSTGRES_DIR
elif [ -n "${XDG_CACHE_HOME:-}" ]; then
  cache=$XDG_CACHE_HOME/rust-starter-production/postgres
elif [ "$os" = darwin ]; then
  cache=$HOME/Library/Caches/rust-starter-production/postgres
else
  cache=$HOME/.cache/rust-starter-production/postgres
fi
artifact=embedded-postgres-binaries-$os-$arch
jar=$artifact-$version.jar
url=https://repo.maven.apache.org/maven2/io/zonky/test/postgres/$artifact/$version/$jar
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
installed() {
  [ -x "$cache/$version/bin/postgres" ] &&
  [ -x "$cache/$version/bin/initdb" ] &&
  [ -x "$cache/$version/bin/pg_ctl" ] &&
  [ -d "$cache/$version/lib" ] && [ -d "$cache/$version/share" ]
}
if installed; then exit 0; fi
checksum=$(awk -v jar="$jar" '$2 == jar {print $1}' "$script_dir/pg17.sha256")
case "$checksum" in
  TODO-lead|"") echo "Missing pinned SHA-256 for $jar ($url); expected distribution $cache/$version" >&2; exit 1 ;;
esac
mkdir -p "$cache"
lock=$cache/.bootstrap-lock
attempt=0
until mkdir "$lock" 2>/dev/null; do
  if installed; then exit 0; fi
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 900 ]; then
    echo "Timed out waiting for $lock" >&2
    exit 1
  fi
  # A killed installer cannot leave the shared cache locked indefinitely.
  if [ -n "$(find "$lock" -maxdepth 0 -mmin +10 -print 2>/dev/null)" ]; then
    rmdir "$lock" 2>/dev/null || true
  fi
  sleep 1
done
stage=
cleanup() {
  if [ -n "$stage" ]; then rm -rf "$stage"; fi
  rmdir "$lock" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
if installed; then exit 0; fi
stage=$(mktemp -d "$cache/.pg-stage.XXXXXX")
curl -fL --connect-timeout 15 --max-time 300 "$url" -o "$stage/$jar"
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$stage/$jar" | awk '{print $1}')
else
  actual=$(shasum -a 256 "$stage/$jar" | awk '{print $1}')
fi
if [ "$actual" != "$checksum" ]; then echo "SHA-256 mismatch for $jar" >&2; exit 1; fi
unzip -p "$stage/$jar" '*.txz' > "$stage/postgres.txz"
mkdir "$stage/tree"
tar -xJf "$stage/postgres.txz" -C "$stage/tree"
for binary in postgres initdb pg_ctl; do test -x "$stage/tree/bin/$binary"; done
test -d "$stage/tree/lib"
test -d "$stage/tree/share"
"$stage/tree/bin/postgres" --version | grep -Eq 'PostgreSQL\) 17\.12([[:space:]]|$)'
if [ -e "$cache/$version" ]; then echo "Incomplete PostgreSQL distribution at $cache/$version" >&2; exit 1; fi
mv "$stage/tree" "$cache/$version"
