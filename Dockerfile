# Build the Rust/Aya eBPF SPA daemon.
# bpf-linker is taken from the upstream prebuilt musl tarballs, so no LLVM
# toolchain has to be installed in the image.
FROM docker.m.daocloud.io/library/rust:1-slim-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl zstd \
    && rm -rf /var/lib/apt/lists/*

# aya-build compiles the eBPF crate with `rustup run nightly ... -Z build-std=core`.
RUN rustup toolchain install nightly --profile minimal --component rust-src

ARG TARGETARCH
RUN set -eu; \
    case "${TARGETARCH:-$(uname -m)}" in \
        amd64|x86_64) triple=x86_64-unknown-linux-musl ;; \
        arm64|aarch64) triple=aarch64-unknown-linux-musl ;; \
        *) echo "unsupported architecture: ${TARGETARCH:-$(uname -m)}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://github.com/aya-rs/bpf-linker/releases/latest/download/bpf-linker-${triple}.tar.zst" \
        -o /tmp/bpf-linker.tar.zst; \
    mkdir -p /opt/bpf-linker; \
    tar --use-compress-program=unzstd -xpf /tmp/bpf-linker.tar.zst -C /opt/bpf-linker; \
    find /opt/bpf-linker -type f -name bpf-linker -exec cp {} /usr/local/bin/bpf-linker \; ; \
    chmod 0755 /usr/local/bin/bpf-linker; \
    rm -f /tmp/bpf-linker.tar.zst; \
    bpf-linker --version

WORKDIR /src
COPY . .
RUN cargo build --release --package spa

FROM docker.m.daocloud.io/library/debian:bookworm-slim
COPY --from=builder /src/target/release/spa /usr/local/bin/spa
ENTRYPOINT ["/usr/local/bin/spa"]
CMD ["serve", "--help"]
