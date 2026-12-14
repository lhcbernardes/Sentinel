# ── Construção ─────────────────────────────────────────
FROM rust:1-bookworm AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libpcap-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*

# Compila as dependências antes do código para reaproveitar o cache.
COPY Cargo.toml Cargo.lock ./
COPY benches ./benches
RUN mkdir src && echo "fn main() {}" > src/main.rs && touch src/lib.rs \
    && cargo build --release --locked --bin sentinel-rs \
    && rm -rf src

# A interface (static/) vai dentro do binário.
COPY src ./src
COPY static ./static
RUN touch src/main.rs src/lib.rs && cargo build --release --locked --bin sentinel-rs

# ── Execução ───────────────────────────────────────────
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap0.8 ca-certificates iptables curl \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /app/data
COPY --from=builder /app/target/release/sentinel-rs /usr/local/bin/
WORKDIR /app

# Roda como root porque o iptables é um programa à parte e não herda as
# permissões dadas só ao binário. O docker-compose.yml retira todas as
# capacidades do root, menos as que o serviço usa.
ENV DB_PATH=/app/data/sentinel.db
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
    CMD a="${LISTEN_ADDR:-0.0.0.0:8080}"; h="${a%:*}"; \
        case "$h" in 0.0.0.0) h=127.0.0.1 ;; "[::]") h="[::1]" ;; esac; \
        curl -fsS "http://$h:${a##*:}/api/v1/health" || exit 1
ENTRYPOINT ["/usr/local/bin/sentinel-rs"]
