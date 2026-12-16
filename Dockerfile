FROM rust:1-bookworm AS tester

WORKDIR /app
COPY Cargo.toml ./
COPY crates ./crates
COPY bins ./bins

RUN cargo build --workspace --release

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=tester /app/target/release/fsmpd /usr/local/bin/fsmpd
COPY --from=tester /app/target/release/fsmp-org /usr/local/bin/fsmp-org

RUN mkdir -p /data
ENV FSMP_DATA_DIR=/data
EXPOSE 7780 1143 1025

CMD ["/usr/local/bin/fsmpd"]
