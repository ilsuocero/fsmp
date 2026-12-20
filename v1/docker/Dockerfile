FROM rust:1-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release \
    --bin fsmp-directory \
    --bin fsmp-witness \
    --bin fsmp-dropbox \
    --bin fsmp-ohttp

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
RUN useradd --system --create-home --uid 10001 fsmp && mkdir -p /data && chown -R fsmp:fsmp /data
COPY --from=builder /src/target/release/fsmp-directory /usr/local/bin/
COPY --from=builder /src/target/release/fsmp-witness /usr/local/bin/
COPY --from=builder /src/target/release/fsmp-dropbox /usr/local/bin/
COPY --from=builder /src/target/release/fsmp-ohttp /usr/local/bin/
USER fsmp
WORKDIR /home/fsmp
