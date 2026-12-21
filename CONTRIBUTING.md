# Contributing

Thanks for taking the time. Issues and pull requests are welcome in English or Thai.

## Setup

```bash
cargo run --bin dev
```

No database or Docker needed: `tools/dev` starts an embedded PostgreSQL. Rust 1.94 or newer is the only requirement (plus `curl`, `unzip` and `tar` for the one-time PostgreSQL download).

## Before opening a pull request

```bash
cargo fmt --all && make ci   # tests, clippy -D warnings, cargo-deny
```

- Keep changes focused. One feature or fix per pull request.
- Schema changes go in a new migration under `src/postgres/migrations/` with the next number, added to the list in `src/postgres/migrate.rs`. Never edit a migration that has been released: the migrator checks checksums.
- New endpoints need a case in `tests/cases/`; the public groups run against the monolith and against api + identity automatically.
- Anything that touches auth gets a case in `tests/cases/security.rs` (what would an attacker try?) and, if two requests can race, in `tests/cases/races.rs`. A race test should fail when you remove the lock or constraint it guards; try that before you push.
- Changes that might cost performance: run `make bench` before and after and put both tables in the pull request.
- This is a starter, so the bar for new dependencies is high. If the standard library or a crate that is already here can do it, prefer that. `cargo deny check` must stay green; an advisory exception in `deny.toml` needs a reason.

## Reporting a security issue

Please do not open a public issue. See [SECURITY.md](SECURITY.md).
