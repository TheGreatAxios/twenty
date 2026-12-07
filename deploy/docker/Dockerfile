# syntax=docker/dockerfile:1

FROM rust:1.85-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY xtask ./xtask

ENV RUSTFLAGS="--remap-path-prefix=/src=/app --remap-path-prefix=/usr/local/cargo=/cargo"
RUN cargo build --release --locked -p twenty-cli

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home twenty \
    && mkdir -p /data \
    && chown -R twenty:twenty /data

COPY --from=builder /src/target/release/twenty /usr/local/bin/twenty

USER twenty
WORKDIR /data
EXPOSE 8787
VOLUME ["/data"]

ENV TWENTY_ADDR=0.0.0.0:8787
ENV TWENTY_DATA_DIR=/data
ENV TWENTY_BASE_DOMAIN=localhost

ENTRYPOINT ["/usr/local/bin/twenty"]
CMD ["serve"]
