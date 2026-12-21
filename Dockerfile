# syntax=docker/dockerfile:1
# bookworm matches the runtime's glibc (Debian 12).
FROM rust:1.100-slim-bookworm AS build
WORKDIR /src
COPY . .
# target/ is a cache mount, so the binary is copied out in the same step.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin starter && cp target/release/starter /starter

# glibc and libgcc only (TLS is rustls): no shell, no package manager, runs as uid 65532.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /starter /starter
ENV APP_ENV=prod
EXPOSE 8080 8081
HEALTHCHECK --timeout=3s CMD ["/starter", "--healthcheck"]
ENTRYPOINT ["/starter"]
