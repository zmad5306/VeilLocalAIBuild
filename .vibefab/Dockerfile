# VibeFab build & verification sandbox for Veil
# Provides Rust 1.95+ (rustfmt/clippy), cargo-deny, cargo-audit, Node.js 22 LTS,
# Valgrind, PostgreSQL client libs, Tauri v2 Linux GTK/WebKit headers, and Xvfb.
FROM rust:1.95.0-bookworm

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    clang \
    cmake \
    curl \
    dbus-x11 \
    git \
    libayatana-appindicator3-dev \
    libgtk-3-dev \
    libjavascriptcoregtk-4.1-dev \
    libpq-dev \
    librsvg2-dev \
    libsoup-3.0-dev \
    libssl-dev \
    libwebkit2gtk-4.1-dev \
    lld \
    pkg-config \
    postgresql-client \
    ripgrep \
    valgrind \
    xauth \
    xvfb \
    xz-utils \
    && rm -rf /var/lib/apt/lists/*

RUN rustup component add rustfmt clippy
RUN rustup target add x86_64-pc-windows-msvc aarch64-apple-darwin

# Node.js 22 LTS -> /usr/local/bin/{node,npm,npx}
ARG NODE_VERSION=22.14.0
RUN set -eux; \
    ARCH="$(dpkg --print-architecture)"; \
    case "$ARCH" in \
      amd64) NODE_ARCH="x64" ;; \
      arm64) NODE_ARCH="arm64" ;; \
      *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz" \
      | tar -xJ -C /usr/local --strip-components=1; \
    node --version && npm --version

# cargo-deny & cargo-audit -> /usr/local/bin (stays on PATH even when CARGO_HOME=/cache/cargo)
RUN set -eux; \
    ARCH="$(uname -m)"; \
    if [ "$ARCH" = "x86_64" ]; then \
      curl -fsSL "https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz" \
        | tar -xz --strip-components=1 -C /usr/local/bin --wildcards '*/cargo-deny'; \
      curl -fsSL "https://github.com/rustsec/rustsec/releases/download/cargo-audit/v0.23.0/cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz" \
        | tar -xz --strip-components=1 -C /usr/local/bin --wildcards '*/cargo-audit'; \
    else \
      cargo install --locked cargo-deny cargo-audit; \
      mv /usr/local/cargo/bin/cargo-deny /usr/local/cargo/bin/cargo-audit /usr/local/bin/; \
    fi; \
    chmod 0755 /usr/local/bin/cargo-deny /usr/local/bin/cargo-audit; \
    cargo-deny --version && cargo-audit --version

WORKDIR /workspace
