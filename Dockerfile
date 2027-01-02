# syntax=docker/dockerfile:1

# Build C dependencies against headers from the target Alpine architecture.
FROM alpine:3.21 AS target-headers
RUN apk add --no-cache musl-dev

# --- Stage 1: Build Static Rust Binary ---
# Compile on the builder CPU. Only the short Alpine runtime stage needs emulation.
FROM --platform=$BUILDPLATFORM rust:1.85-alpine3.21 AS builder
ARG TARGETARCH
ARG BUILDARCH
WORKDIR /app
COPY --from=target-headers /usr/include /target-sysroot/usr/include

RUN apk add --no-cache musl-dev \
    && case "$TARGETARCH" in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; *) exit 1 ;; esac \
    && if [ "$BUILDARCH" != "$TARGETARCH" ]; then \
        apk add --no-cache clang llvm \
        && rustup target add "$arch-unknown-linux-musl" \
        && mkdir .cargo \
        && printf '[build]\ntarget = "%s-unknown-linux-musl"\n[target.%s-unknown-linux-musl]\nlinker = "rust-lld"\n[env]\nCC_%s_unknown_linux_musl = "clang"\nCFLAGS_%s_unknown_linux_musl = "--sysroot=/target-sysroot"\n' \
              "$arch" "$arch" "$arch" "$arch" > .cargo/config.toml \
        && echo "$arch-unknown-linux-musl" > /target-triple; \
    fi

# Cache dependencies separately from source code
COPY Cargo.toml Cargo.lock ./
RUN mkdir src \
    && echo "fn main() {}" > src/main.rs \
    && echo "" > src/lib.rs \
    && cargo build --release --locked \
    && rm -rf src

# Build actual application
COPY src ./src
RUN touch src/main.rs src/lib.rs \
    && cargo build --release --locked \
    && if [ "$BUILDARCH" = "$TARGETARCH" ]; then \
        strip -o /mc-proxy target/release/mc-proxy; \
    else llvm-strip -o /mc-proxy "target/$(cat /target-triple)/release/mc-proxy"; fi

# --- Stage 2: Stage Minimal Distroless Rootfs (nft + wg + exact shared libs + certs + tzdata) ---
FROM alpine:3.21 AS runtime-deps

RUN apk add --no-cache coreutils nftables wireguard-tools-wg ca-certificates tzdata

RUN mkdir -p \
      /rootfs/usr/local/bin \
      /rootfs/usr/sbin \
      /rootfs/usr/bin \
      /rootfs/etc/ssl/certs \
      /rootfs/usr/share \
      /rootfs/etc/mc-proxy/feeds \
      /rootfs/etc/mc-proxy/geoip \
      /rootfs/run/mc-proxy \
    && cp /usr/sbin/nft /rootfs/usr/sbin/nft \
    && cp /usr/bin/wg /rootfs/usr/bin/wg \
    && { ldd /usr/sbin/nft; ldd /usr/bin/wg; } \
         | awk '/=>/ {print $3} /^[[:space:]]*\// {print $1}' \
         | sort -u \
         | xargs -r -I{} cp -L --parents {} /rootfs \
    && cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt \
    && cp -r /usr/share/zoneinfo /rootfs/usr/share/zoneinfo

# --- Stage 3: Final Distroless Image (Zero Shell, Zero Package Manager) ---
FROM scratch

COPY --from=runtime-deps /rootfs /
COPY --from=builder /mc-proxy /usr/local/bin/mc-proxy

WORKDIR /etc/mc-proxy

HEALTHCHECK --interval=30s --timeout=35s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/mc-proxy", "status"]

ENTRYPOINT ["/usr/local/bin/mc-proxy"]
CMD ["--config", "/etc/mc-proxy/config.toml"]
