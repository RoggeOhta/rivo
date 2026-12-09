# Stage 1: Build single stripped Rust release binary (edition 2024 requires Rust >= 1.85)
FROM rust:1-slim-bookworm AS rust-builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations
COPY benches ./benches
RUN cargo build --release --bin rivo

# Stage 2: Minimal headless production runtime (zero Node/Bun, zero external DB, zero wallet daemons)
FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin rivo

WORKDIR /app
COPY --from=rust-builder /build/target/release/rivo /usr/local/bin/rivo
COPY config.testnet.toml /app/config.testnet.toml
RUN chmod 0444 /app/config.testnet.toml \
    && mkdir -p /app/data \
    && chown rivo:rivo /app/data \
    && chmod 0700 /app/data

USER rivo
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/rivo", "healthcheck", "--url", "http://127.0.0.1:8080/v1/health"]

ENTRYPOINT ["/usr/local/bin/rivo"]
CMD ["serve"]
