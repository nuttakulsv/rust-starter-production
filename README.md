# rust-starter-production

English | [ภาษาไทย](README.th.md)

A Rust backend starter (axum + SQLx) that runs the moment you clone it, and deploys as **one monolith or as two services from the same binary**. Bounded at every resource it touches, race-tested where it matters, and observable from the first request.

[![CI](https://github.com/nuttakulsv/rust-starter-production/actions/workflows/ci.yml/badge.svg)](https://github.com/nuttakulsv/rust-starter-production/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Rust](https://img.shields.io/badge/Rust-1.94%2B-000000?logo=rust&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-17-4169E1?logo=postgresql&logoColor=white)

```console
$ git clone https://github.com/nuttakulsv/rust-starter-production.git
$ cd rust-starter-production
$ cargo run --bin dev
{"level":"INFO","message":"Listening","public":"0.0.0.0:8080","management":"127.0.0.1:8081","target":"all"}
```

No Docker, no `createdb`, no `.env` to copy, no key to generate. `tools/dev` starts a real PostgreSQL 17 server from pinned binaries ([zonky embedded-postgres](https://github.com/zonkyio/embedded-postgres), fetched once from Maven Central and checked against `tools/pg17.sha256`), keeps its data in `./.data/postgres`, creates a signing key in `./.data/dev-key.pem` and runs the app. The production binary, `starter`, does not contain any of that: `cargo tree -p rust-starter-production -e normal` has no `localpg` in it. You need Rust 1.94 or newer, plus `curl`, `unzip` and `tar` for the one-time PostgreSQL download (macOS and Linux).

To start your own service from it, click **Use this template** on GitHub, or clone it and delete `.git`.

It is the Rust sibling of [go-starter-production](https://github.com/nuttakulsv/go-starter-production), [springboot-starter-production](https://github.com/nuttakulsv/springboot-starter-production) and [nestjs-starter-production](https://github.com/nuttakulsv/nestjs-starter-production): the same endpoints, request and response bodies and `errorCode`s, so a frontend written against one works against the others. (Log lines in this README are shortened.)

## What you get

| | |
|---|---|
| **Auth** | Register, login, refresh, logout, change password. Ed25519 (EdDSA) access tokens with a published JWKS; opaque refresh tokens stored as SHA-256 digests, rotated on every use, with reuse detection that revokes the whole sign-in. A password change signs out every device at once. |
| **Two deployment shapes** | `--target all` runs everything in one process. `--target api` + `--target identity` split it: identity owns passwords, refresh tokens and the signing key on a private network; api verifies tokens locally from a cached JWKS and serves the rest. Same binary, same tests, same API. |
| **Bounded resources** | A cap on concurrent requests, a separate queue for Argon2id (each hash takes 19 MiB, off the async runtime), a sized PostgreSQL pool, per-IP rate limits, body limits, connection slots and socket deadlines. Past a limit the service answers `503` + `Retry-After` quickly instead of slowing down for everybody. |
| **Errors** | Every failure, including 404/405 from the router, extractor rejections and panics, is an [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) problem with a stable `errorCode` and the request id. |
| **Observability** | JSON logs with request and trace ids, OpenTelemetry traces across the api → identity call, Prometheus metrics on a separate management port. |
| **Tests** | 38 unit tests and an end-to-end suite that starts real processes on real ports against a real PostgreSQL, run against the monolith **and** against api + identity as separate processes. |
| **Delivery** | Distroless non-root image, CI on the Rust floor (1.94) and stable, clippy with `-D warnings`, cargo-deny for licenses and advisories, Dependabot. |

No ORM, no macros that need a database at build time, no dependency injection container. The main dependencies are axum, hyper, SQLx, jwt-compact with ed25519-dalek, argon2, reqwest, the Prometheus client and OpenTelemetry.

## The auth flow, from a terminal

```console
$ curl -s -X POST localhost:8080/v1/auth/register -H 'Content-Type: application/json' \
    -d '{"email":"somchai@example.com","password":"correct-horse-battery","name":"สมชาย ใจดี"}'
{"tokenType":"Bearer","accessToken":"eyJhbGciOiJFZERTQSIsImtp…","expiresIn":900,"refreshToken":"…"}

$ curl -s localhost:8080/v1/users/me -H "Authorization: Bearer $ACCESS"
{"id":"13229586-e8fe-4c9c-8d50-1790f4c70105","email":"somchai@example.com","name":"สมชาย ใจดี","role":"user","createdAt":"2026-12-21T23:33:10.526823Z"}

$ curl -s -X POST localhost:8080/v1/auth/refresh -H 'Content-Type: application/json' -d "{\"refreshToken\":\"$REFRESH\"}"
{"tokenType":"Bearer","accessToken":"…","expiresIn":900,"refreshToken":"…"}

# The same refresh token again, as a thief replaying a stolen copy would:
$ curl -s -X POST localhost:8080/v1/auth/refresh -H 'Content-Type: application/json' -d "{\"refreshToken\":\"$REFRESH\"}"
{"type":"about:blank","title":"Unauthorized","status":401,"detail":"Refresh token was already used. All sessions from this sign-in have been revoked.","instance":"/v1/auth/refresh","errorCode":"AUTH_REFRESH_REUSED","requestId":"6d880f35d80a5481b2f8bd995403b0d5"}

$ curl -s localhost:8081/actuator/prometheus | grep ^auth_
auth_login_failures_total 0
auth_refresh_reuse_total 1
```

The replay also revoked the token the first refresh returned, so whoever holds it is signed out too. Alert on `auth_refresh_reuse_total`: it means a refresh token was stolen or a client has a bug.

| Method | Path | Auth | |
|---|---|---|---|
| `POST` | `/v1/auth/register` | — | `201` token pair |
| `POST` | `/v1/auth/login` | — | `200` token pair |
| `POST` | `/v1/auth/refresh` | — | `200` new pair; the old refresh token is spent |
| `POST` | `/v1/auth/logout` | — | `204`; ends that sign-in |
| `GET` | `/v1/users/me` | Bearer | the signed-in user |
| `PATCH` | `/v1/users/me` | Bearer | change `name` |
| `POST` | `/v1/users/me/password` | Bearer | new pair; every other session ends |
| `GET` | `/v1/users?page=&limit=` | Bearer, admin | paginated list |
| `GET` | `/health/live`, `/health/ready` | — | probes |
| `GET` | `/docs`, `/docs/json` | — | Swagger UI and OpenAPI (off in `prod` unless `SWAGGER_ENABLED=true`) |
| `GET` | `/.well-known/jwks.json` | — | public signing keys |

## One binary, monolith or microservices

```text
                         --target all (default)
  client ──► :8080  [ admission · CORS · body limit · rate limit · bearer · users · identity ] ──► PostgreSQL

                         --target api + --target identity
  client ──► :8080  api [ admission · CORS · body limit · rate limit · bearer (cached JWKS) · users ]
                         │  private HTTP: INTERNAL_TOKEN, traceparent, request id, no retries
                         ▼
             :8090  identity [ register · login · refresh · logout · password · JWKS ]  (private network)
                         both ──► PostgreSQL (api with a role that cannot read password hashes)
```

Try the split on your laptop with `cargo run --bin dev -- --split` (api on 8080, identity on 8090, same embedded database).

What the split buys you, and what it keeps:

- **Scale the expensive part on its own.** Login and register spend most of their time in Argon2id; profile reads spend almost none. Run two identity replicas and ten api replicas, or the other way round.
- **A smaller blast radius.** Only identity has the private key and can read password hashes. `deploy/roles.sql` gives api a PostgreSQL role with `SELECT` on six columns of `users` and `UPDATE` on two; the end-to-end tests run the api with exactly that role.
- **Reads survive a short identity outage.** api verifies access tokens itself with keys fetched from identity's JWKS (cached 5 minutes, usable up to 15, one fetch for any number of concurrent misses). `/v1/users/me` keeps working while identity restarts; sign-ins answer `503` until it is back.
- **The same consistency.** Registration and the first session are still one transaction; refresh, replay handling, logout and password change still serialise on the same per-user PostgreSQL lock. Splitting did not move a transaction boundary into an HTTP call, and api never retries a call to identity, so a lost reply cannot spend a refresh token twice.
- **Identity trusts nobody by network position alone.** Every private call carries `INTERNAL_TOKEN`, compared in constant time before the body is read, on the decoded and cleaned path. The password route also verifies the user's own access token and takes the user id from it. Put mTLS in front of identity in production as well.

## Built to stay fast under load

Each limit protects one resource, answers early, and shows up in the metrics.

| Limit | Default | Past the limit |
|---|---|---|
| Concurrent business requests per process (`MAX_IN_FLIGHT`) | 64 | `503 SERVICE_UNAVAILABLE`, `Retry-After: 1`, before logging, tracing or any other check. Health, JWKS and metrics keep answering. |
| Concurrent Argon2id hashes (`HASH_CONCURRENCY`) | min(2, CPUs), plus a queue of twice that | waits up to 100 ms, then `503`. Hashes run on the blocking pool, so they never stall the async workers; a hash already running keeps its slot until it finishes, even if the client left. |
| PostgreSQL connections per process (`DATABASE_POOL_MAX`) | 10 | waits up to 2 s. Passwords are hashed **before** a transaction starts, so no connection sits idle during the 19 MiB hash. |
| Requests per IP per minute (`RATE_LIMIT_MAX`, `AUTH_RATE_LIMIT_MAX`) | 100, 10 for auth | `429` with seconds to the next minute. 64 lock shards; IPv6 counted per /64; auth routes recognised on the percent-decoded path, so `/v1/%61uth/login` is still an auth request. Past 262,144 clients in a minute, newcomers are counted per /24 or /48, so one network's flood of fresh addresses shares a single budget while other networks keep theirs. |
| Request body (`BODY_LIMIT`) | 100 KB | `413` before the body is read when `Content-Length` says so, while reading otherwise. |
| Connections and slow clients | 8,192 public connections; header 5 s, body 15 s, write 20 s, idle 60 s, 32 KiB headers | accept pauses while every slot is taken; a stalled connection is closed. A failed accept skips that connection, and running out of file descriptors pauses only that listener. |

On `SIGTERM` the process fails its readiness probe, waits `SHUTDOWN_PROPAGATION_DELAY` for the load balancer to notice, lets in-flight requests finish (up to 30 s), then closes the pool and flushes traces. A test holds a write on a row lock across `SIGTERM` and checks that it committed.

## Tested the way it gets attacked

The tests that matter most start real servers on real ports against a real PostgreSQL, fire requests at the same moment, and then check the database. Every public group runs twice: against the monolith, and against two api processes in front of two identity processes on one database.

| Race | Rounds | Without the per-user lock | With it |
|---|---|---|---|
| A stolen refresh token replayed while its owner refreshes | 15 | a live token escaped revocation in 7 | 0 |
| Logout while the same token refreshes | 15 | a live token escaped in 6 | 0 |
| Password change while a client refreshes back to back | 15 | a pre-change session survived in 13 | 0 |
| 12 refreshes of one token at once | 1 | exactly one wins | exactly one wins |
| 12 registrations of one email at once | 1 | one `201`, eleven `409` | one `201`, eleven `409` |

The "without" column comes from turning `lock_user` into a no-op and running `cargo test --test e2e -- --group races`: a race test that passes either way proves nothing. (The last two rows hold without the lock on purpose: a conditional `UPDATE` and a unique index cover them.) The same discipline caught two bugs in the tests themselves while this starter was written: a logout race that never let the rotation win, and an admission test that raced the server's own cleanup.

Also covered: edited, unsigned, expired and wrong-key tokens; a refresh token used as an access token; access tokens issued before a password change; mass assignment of `role` and `id`; deeply nested JSON; SQL-looking input; identical answers for an unknown email and a wrong password; 100 simultaneous requests from one IP against a limit of 40 (exactly 40 pass); admission filled with half-sent bodies, then recovering after clients disconnect; one JWKS fetch for 100 cold requests; cached keys through an identity outage; a refresh reply lost on the way back; the restricted api role's grants; trace context across the private call; access logs free of passwords and tokens.

## Benchmarks

`make bench` builds the release binary, starts it with an embedded PostgreSQL and drives it with `tools/bench` (64 virtual users, a warm-up, then three 20-second rounds per scenario; every virtual user has its own account). The numbers below come from the manual **Benchmark** workflow on GitHub's free runners (2 vCPUs shared by the server, PostgreSQL and the load generator), three runs. Runners differ (the fastest run did 1.9× the slowest on the cheapest route), so compare numbers only within one run, and expect several times more on a real server.

| Scenario | ok req/s (median of 3 rounds, slowest–fastest run) | p99 latency | What it costs |
|---|---|---|---|
| `GET /health/live` | 34,800 – 65,700 | 2.1 – 3.8 ms | the full middleware stack, no database |
| `GET /v1/users/me` | 4,700 – 8,200 | 11 – 19 ms | token verification, `token_version` check and the user row: two primary-key reads |
| `POST /v1/auth/refresh` | 1,100 – 1,700 | 66 – 118 ms | a transaction with the per-user lock, seven statements, a new Ed25519 signature |
| `POST /v1/auth/login` | 26 – 54 | 180 – 250 ms | Argon2id, two at a time on 2 CPUs; the other 63 virtual users get a fast `503` |

**Overload.** The same runs then offer `/v1/users/me` twice the rate it just sustained, as an open model (arrivals do not wait for answers). The service kept serving 75–84% of its capacity with p99 under 30 ms and turned the rest away with `503` in about 1–2 ms at the median; server memory stayed at 115–136 MiB. Rejection happens before logging, tracing and metrics on purpose, so a refused request costs almost nothing.

Run it yourself with `make bench`, or `sh bench/run.sh -duration 10s -c 32 -overload 2`; `DATABASE_URL` points it at your own PostgreSQL. Every request writes an access-log line to `.data/bench/server.log`, as in production; a full run writes over a gigabyte there.

## Observability

- **Logs**: one JSON line per request with `requestId`, `traceId`, `spanId`, target, route pattern (never raw ids), status, duration and bytes. No bodies, tokens, cookies or query strings. Requests refused by admission are counted, not logged.
- **Traces**: OpenTelemetry with W3C trace context, exported over OTLP/HTTP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set. A request through api and identity is one trace. The `X-Request-Id` response header is the trace id, so a user's bug report leads straight to it.
- **Metrics** on `MANAGEMENT_PORT` (8081) at `/actuator/prometheus`: `http_server_requests_seconds` by method, route and status; `auth_login_failures_total`; `auth_refresh_reuse_total`; `sqlx_pool_connections_*`, admission, hash-queue and rate-limit gauges; CPU, memory and file descriptors (`process_*`) on Linux. Never publish the management port to the internet.

## Project layout

```text
src/bin/starter.rs  production entry point (--target all | api | identity)
src/app/            config, wiring per target, listeners and connection slots, readiness, graceful drain
src/httpx/          problems, request id, JSON + validation, CORS, body limit, rate limit, admission
src/identity/       register, login, refresh, logout, password, admin seed, Argon2id gate, private HTTP + client
src/users/          /me, rename, admin list
src/token/          Ed25519 issuer, verifier, bearer layer, JWKS and the remote key cache
src/postgres/       pool, embedded checksummed migrations
src/observe/        JSON logs, OpenTelemetry, Prometheus
tools/localpg/      embedded PostgreSQL for dev and tests only
tools/dev/          embedded PostgreSQL + dev key, then the app (--split for two services)
tools/bench/        load driver used by bench/run.sh
tests/              black-box end-to-end suite, both deployment shapes
deploy/             roles.sql for the restricted api role, prometheus.yml
scripts/smoke.sh    end-to-end check of a running deployment
```

Each feature module owns its routes and its SQL. To add a feature, copy `src/users`: a `store.rs` with the queries, the routes in `mod.rs`, registered in `src/app/mod.rs`.

## Configuration

Everything is an environment variable; an optional `.env` in the working directory is read first and the real environment wins. All problems are reported together at startup, and secret values are never printed.

| Variable | Default | |
|---|---|---|
| `APP_ENV` | `dev` | `prod` turns off Swagger and samples 10% of traces |
| `TARGET` (or `--target`) | `all` | `all`, `api` or `identity` |
| `PORT`, `MANAGEMENT_PORT` | `8080`, `8081` | |
| `BIND_ADDRESS`, `MANAGEMENT_BIND_ADDRESS` | `0.0.0.0`; management `127.0.0.1` in dev | |
| `DATABASE_URL` | — | `postgres://…` (a `jdbc:postgresql://…` URL also works); with `DATABASE_USERNAME`, `DATABASE_PASSWORD` |
| `DATABASE_POOL_MAX` | `10` | per process |
| `JWT_PRIVATE_KEY_FILE` | — | PKCS#8 PEM Ed25519 key; `all` and `identity` only. `openssl genpkey -algorithm ed25519 -out jwt.pem` |
| `JWT_PUBLIC_KEYS_FILE` | — | extra public keys (JWK set) to keep accepting during key rotation |
| `IDENTITY_URL` | — | `api` only, e.g. `http://identity:8090` |
| `INTERNAL_TOKEN` | — | `api` and `identity`; at least 32 characters, the same on both |
| `ACCESS_TOKEN_TTL`, `REFRESH_TOKEN_TTL` | `15m`, `30d` | |
| `RATE_LIMIT_MAX`, `AUTH_RATE_LIMIT_MAX` | `100`, `10` | per IP per minute |
| `TRUST_PROXY`, `TRUSTED_PROXIES` | `none`, private ranges | `native` reads `X-Forwarded-For` only through the listed proxies |
| `BODY_LIMIT` | `100KB` | |
| `MAX_IN_FLIGHT`, `HASH_CONCURRENCY` | `64`, min(2, CPUs) | |
| `CORS_ORIGINS` | — | comma-separated, `https://*.example.com` allowed |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | — | creates an admin at startup; promotes an existing user only if the password matches |
| `SWAGGER_ENABLED` | on in dev, off in prod | |
| `LOG_LEVEL`, `LOGGING_LEVEL_HTTP` | `INFO` | `LOGGING_LEVEL_HTTP=WARN` silences access logs |
| `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME` | —, `rust-starter-production` | e.g. `http://jaeger:4318` |
| `MANAGEMENT_TRACING_ENABLED`, `MANAGEMENT_TRACING_SAMPLING_PROBABILITY` | `true`; `1.0`, `0.1` in prod | |
| `SHUTDOWN_PROPAGATION_DELAY` | `1s` | |

`.env.example` lists every setting with its default.

## Commands

| | |
|---|---|
| `make dev` · `cargo run --bin dev` | the monolith with an embedded database |
| `make dev-split` · `cargo run --bin dev -- --split` | identity on 8090 and api on 8080 |
| `make test` · `cargo test --workspace` | everything; the end-to-end suite takes about 2½ minutes on a laptop |
| `cargo test --test e2e -- --group races` | only the concurrency tests (`--topology all` or `split` for one shape) |
| `make lint` | `cargo fmt --check` and clippy with `-D warnings` |
| `make deny` | licenses, advisories and duplicate crates (`cargo install cargo-deny`) |
| `make ci` | what CI runs: tests, lint, deny |
| `make bench` | the load test below, against the release binary |
| `cargo build --release --bin starter` | the production binary (about 10 MB) |

## Run it with Docker

```console
$ make key                                    # .data/jwt.pem, the signing key
$ docker compose --profile monolith up --build
$ make up-split                               # or: api on :8080, identity with no published port
```

The image is distroless (no shell, no package manager), runs as uid 65532 and holds the binary plus glibc; TLS is rustls, so there is no OpenSSL. In the `split` profile identity is only on an internal network; a one-shot `db-roles` container applies `deploy/roles.sql` after identity has migrated, and api connects as the restricted `starter_api` role. Add `--profile observability` for Prometheus on `127.0.0.1:9090` and Jaeger on `127.0.0.1:16686`, with `OTEL_EXPORTER_OTLP_ENDPOINT=http://jaeger:4318`. CI brings up both shapes this way and runs `scripts/smoke.sh` against each: register, `/me`, refresh, a replay that must answer `AUTH_REFRESH_REUSED` and revoke its successor, then Prometheus must report `auth_refresh_reuse_total` and Jaeger must list the services.

## Limitations and FAQ

**Why no ORM, and why not SQLx's `query!` macros?** The parts of this code that matter are SQL: `pg_advisory_xact_lock`, `INSERT … ON CONFLICT DO NOTHING`, `UPDATE … WHERE revoked_at IS NULL`. An ORM would hide them or fight them. The compile-time macros would need a running database or a committed query cache on every build, including CI and Docker; runtime queries keep `cargo build` working anywhere, and the end-to-end suite runs every query against real PostgreSQL. Each feature keeps its queries in one `store.rs`.

**Why Ed25519 instead of a shared HS256 secret?** With a shared secret, every service that verifies tokens can also forge them. With Ed25519 only identity holds the private key; api and any service you add later only need the public JWKS. Signing and verifying are also fast and the tokens are small.

**Can it take over from the Go, Spring or NestJS starter?** The schema is the Go starter's migration file byte for byte, and password hashes use the same Argon2id PHC format and parameters (the tests verify hashes produced by the Spring starter), so the `users` and `refresh_tokens` rows carry over with everyone's password and sessions. The migrator starts from an empty schema; it does not adopt a database that Flyway created.

**Logout does not invalidate the access token.** Logout ends the sign-in; the access token in hand works until it expires (15 minutes by default). A password change is stronger: tokens carry the user's `token_version` and every request checks it with one primary-key lookup.

**Rate limits are per process.** Counters live in memory, so three replicas allow three times the budget. That is usually fine behind a load balancer that also limits; otherwise replace the limiter with one backed by Redis.

**Unknown routes answer 401, not 404, without a token.** The server does not reveal which routes exist. With a valid token an unknown route is a 404.

**Why Argon2id and not bcrypt?** bcrypt reads only the first 72 bytes of a password, which is 24 Thai characters. Passwords are NFKC-normalised first, so สระอำ typed as one character or two still matches.

**cargo-deny ignores two advisories.** `deny.toml` explains each: a curve25519-dalek bug that only exists in its AVX-512 backend, which version 4 enables only on nightly compilers (this starter builds on stable; the fix needs ed25519-dalek 3, which jwt-compact 0.8 does not accept yet), and chrono's "unmaintained" notice, which comes in through sqlx and jwt-compact.

**Can the embedded database end up in production?** No: `localpg` is a separate workspace crate that only `tools/dev` and the tests depend on.

## Where the ideas come from

Before writing this we read Rust services people actually learn from and kept what they agree on:

- [tokio-rs/axum](https://github.com/tokio-rs/axum) examples: own the rejection mapping, keep the socket peer, and drive hyper connections explicitly for header limits and drain, but with connection slots and a drain deadline the examples leave out.
- [LukeMathWalker/zero-to-production](https://github.com/LukeMathWalker/zero-to-production): verify passwords off the async executor, do dummy work for an unknown email, and test through a real listener with an isolated database.
- [launchbadge/realworld-axum-sqlx](https://github.com/launchbadge/realworld-axum-sqlx): feature-owned routers merged at the top, a cheap shared pool handle, typed failures translated at the edge.
- [loco-rs/loco](https://github.com/loco-rs/loco): decide what a process is (all, api, identity) once, before building listeners.
- [rust-lang/crates.io](https://github.com/rust-lang/crates.io): test losing the database and recovering, and measure pool use while a connection is actually held.
- [go-starter-production](https://github.com/nuttakulsv/go-starter-production): the behaviour this starter matches test for test, including the race tests and the zero-setup database.

## Acknowledgements

- Refresh token rotation with reuse detection follows the OAuth 2.0 Security Best Current Practice ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)).
- Error responses follow [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457).
- Password hashing parameters come from the [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
- [zonky embedded-postgres](https://github.com/zonkyio/embedded-postgres) publishes the PostgreSQL binaries that make the zero-setup database possible.

## License

[MIT](LICENSE)
