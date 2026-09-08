# ==========================================
# AeroShield — Yew Frontend (WebAssembly)
# ==========================================
FROM rust:1.80-slim as builder

# Install target wasm32 and trunk bundler
RUN rustup target add wasm32-unknown-unknown && \
    cargo install trunk

WORKDIR /usr/src/aeroshield-frontend

COPY Cargo.toml ./
COPY index.html ./
COPY src ./src

# Copy CSS from original frontend
COPY ../frontend/src/*.css ./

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
