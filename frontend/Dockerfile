# ==========================================
# AeroShield — Yew Frontend (WebAssembly)
# ==========================================
FROM rust:slim as builder

# Install dependencies, target wasm32 and trunk bundler
RUN apt-get update && apt-get install -y pkg-config libssl-dev wget && \
    rustup target add wasm32-unknown-unknown && \
    wget -qO- https://github.com/trunk-rs/trunk/releases/download/v0.21.4/trunk-x86_64-unknown-linux-gnu.tar.gz | tar -xzf- -C /usr/local/cargo/bin

WORKDIR /usr/src/aeroshield-frontend

COPY Cargo.toml ./
COPY index.html ./
COPY src ./src



# Build the WebAssembly bundle
RUN trunk build --release

# ==========================================
# Runtime environment (Nginx)
# ==========================================
FROM nginx:alpine

LABEL maintainer="UNDERTAKER — CNISAI/AVSEC 2026"

# Copy compiled WASM + HTML from builder
COPY --from=builder /usr/src/aeroshield-frontend/dist /usr/share/nginx/html

EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
