# ==========================================
# AeroShield — Rust Backend
# ==========================================
FROM rust:slim as builder

LABEL maintainer="UNDERTAKER"

# Install foundationdb clients for building
RUN apt-get update && apt-get install -y wget clang libclang-dev && \
    wget https://github.com/apple/foundationdb/releases/download/7.1.41/foundationdb-clients_7.1.41-1_amd64.deb && \
    dpkg -i foundationdb-clients_7.1.41-1_amd64.deb || apt-get install -y -f && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /usr/src/aeroshield-backend
COPY Cargo.toml ./
COPY src ./src

# Build for release
RUN cargo build --release

# ==========================================
# Runtime environment
# ==========================================
FROM debian:bookworm-slim

# Install nmap, ca-certificates, and foundationdb clients
RUN apt-get update && apt-get install -y nmap nmap-common ca-certificates wget && \
    wget https://github.com/apple/foundationdb/releases/download/7.1.41/foundationdb-clients_7.1.41-1_amd64.deb && \
    dpkg -i foundationdb-clients_7.1.41-1_amd64.deb && \
    rm foundationdb-clients_7.1.41-1_amd64.deb && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy the compiled binary from the builder
COPY --from=builder /usr/src/aeroshield-backend/target/release/aeroshield-backend /app/aeroshield-backend

EXPOSE 8000

ENV ENVIRONMENT=production

CMD ["/app/aeroshield-backend"]
