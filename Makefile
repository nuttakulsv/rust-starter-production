.PHONY: dev dev-split test lint deny ci key docker up up-split down bench

dev:          ## the monolith with an embedded PostgreSQL
	cargo run --bin dev
dev-split:    ## identity on :8090 and api on :8080
	cargo run --bin dev -- --split
test:
	cargo test --locked --workspace
lint:
	cargo fmt --all -- --check
	cargo clippy --locked --workspace --all-targets -- -D warnings
deny:         ## licenses, advisories, duplicate crates (cargo install cargo-deny)
	cargo deny check
ci: test lint deny

key: .data/jwt.pem
# The file is 0644 so the container's uid 65532 can read the bind mount; .data is
# 0700, so other users on this machine cannot reach it. Local use only: in
# production the key comes from your secret store.
.data/jwt.pem:
	mkdir -p .data
	chmod 700 .data
	openssl genpkey -algorithm ed25519 -out $@
	chmod 644 $@

docker:
	docker build -t rust-starter-production .
up: key       ## the monolith on :8080 with PostgreSQL
	docker compose --profile monolith up --build --detach
up-split: key ## api on :8080, identity on a private network
	INTERNAL_TOKEN=$${INTERNAL_TOKEN:-$$(openssl rand -hex 32)} docker compose --profile split up --build --detach
down:
	docker compose --profile monolith --profile split --profile observability down

bench:
	sh bench/run.sh
