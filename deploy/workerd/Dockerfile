# syntax=docker/dockerfile:1

FROM rust:1.85-bookworm AS builder

RUN rustup target add wasm32-unknown-unknown \
    && cargo install --locked worker-build

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY xtask ./xtask

ENV RUSTFLAGS="--remap-path-prefix=/src=/app --remap-path-prefix=/usr/local/cargo=/cargo"
RUN cd crates/twenty-worker && worker-build --release

FROM debian:bookworm-slim AS runtime

ARG WORKERD_VERSION=1.20250214.0
ARG TARGETARCH=amd64

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && ARCH="$( [ "$TARGETARCH" = "arm64" ] && echo "arm64" || echo "64" )" \
    && curl -fsSL "https://github.com/cloudflare/workerd/releases/download/v${WORKERD_VERSION}/workerd-linux-${ARCH}.gz" \
        | gzip -d > /usr/local/bin/workerd \
    && chmod +x /usr/local/bin/workerd \
    && useradd --system --uid 10001 --create-home workerd \
    && mkdir -p /app /data/r2 /data/do \
    && chown -R workerd:workerd /app /data

WORKDIR /app
COPY --from=builder /src/crates/twenty-worker/build /app/build
COPY deploy/workerd/config.capnp /app/config.capnp

USER workerd
EXPOSE 8787
VOLUME ["/data"]

ENV TWENTY_BASE_DOMAIN=localhost

ENTRYPOINT ["/usr/local/bin/workerd"]
CMD ["serve", "--verbose", "/app/config.capnp"]
