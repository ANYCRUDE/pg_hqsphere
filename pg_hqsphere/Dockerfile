# Multi-stage Dockerfile for pg_hqsphere (PostgreSQL + HQ-Sphere native extension)
# Build from repository root:
#   docker build -f pg_hqsphere/Dockerfile -t pg_hqsphere:pg16 .
# Run:
#   docker run --rm -e POSTGRES_PASSWORD=postgres -p 5432:5432 pg_hqsphere:pg16
# Then connect and run:
#   CREATE EXTENSION pg_hqsphere;

ARG PG_MAJOR=16
FROM rust:1.93.1-slim-bookworm AS toolchain

FROM postgres:${PG_MAJOR}-bookworm AS builder
ARG PG_MAJOR

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        pkg-config \
        postgresql-server-dev-${PG_MAJOR} \
    && rm -rf /var/lib/apt/lists/*

COPY --from=toolchain /usr/local/cargo/bin /usr/local/cargo/bin
COPY --from=toolchain /usr/local/rustup /usr/local/rustup
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY include ./include
COPY pg_hqsphere ./pg_hqsphere

RUN make -C pg_hqsphere PG_CFLAGS=-Werror && make -C pg_hqsphere install

FROM postgres:${PG_MAJOR}-bookworm
ARG PG_MAJOR

LABEL org.opencontainers.image.title="pg_hqsphere" \
      org.opencontainers.image.description="PostgreSQL with HQ-Sphere: GIN candidate search for 64-bit Hamming keys, structural fingerprints and stream analysis" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

COPY --from=builder /usr/lib/postgresql/${PG_MAJOR}/lib/pg_hqsphere.so \
                    /usr/lib/postgresql/${PG_MAJOR}/lib/pg_hqsphere.so
COPY --from=builder /usr/share/postgresql/${PG_MAJOR}/extension/pg_hqsphere.control \
                    /usr/share/postgresql/${PG_MAJOR}/extension/pg_hqsphere.control
COPY --from=builder /usr/share/postgresql/${PG_MAJOR}/extension/pg_hqsphere--*.sql \
                    /usr/share/postgresql/${PG_MAJOR}/extension/
