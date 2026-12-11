# Multi-stage Dockerfile for pg_hqsphere (PostgreSQL + HQ-Sphere native extension)
# Build from repository root:
#   docker build -f pg_hqsphere/Dockerfile -t pg_hqsphere:pg16 .
# Run:
#   docker run --rm -e POSTGRES_PASSWORD=postgres -p 5432:5432 pg_hqsphere:pg16
# Then connect and run:
#   CREATE EXTENSION pg_hqsphere;

ARG PG_MAJOR=16

FROM postgres:${PG_MAJOR}-bookworm AS builder
ARG PG_MAJOR

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        curl \
        pkg-config \
        postgresql-server-dev-${PG_MAJOR} \
    && rm -rf /var/lib/apt/lists/*

ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --profile minimal --default-toolchain stable

WORKDIR /build
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates
COPY include ./include
COPY pg_hqsphere ./pg_hqsphere

RUN cargo build --release -p hq-ffi \
    && make -C pg_hqsphere \
    && make -C pg_hqsphere install

FROM postgres:${PG_MAJOR}-bookworm
ARG PG_MAJOR

LABEL org.opencontainers.image.title="pg_hqsphere" \
      org.opencontainers.image.description="PostgreSQL with HQ-Sphere: 0% FN Exact Hamming/pHash GIN MIH Index, 56-Byte Binary Fingerprinting & O(1)-RAM Stego X-Ray" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

COPY --from=builder /usr/lib/postgresql/${PG_MAJOR}/lib/pg_hqsphere.so \
                    /usr/lib/postgresql/${PG_MAJOR}/lib/pg_hqsphere.so
COPY --from=builder /usr/share/postgresql/${PG_MAJOR}/extension/pg_hqsphere.control \
                    /usr/share/postgresql/${PG_MAJOR}/extension/pg_hqsphere.control
COPY --from=builder /usr/share/postgresql/${PG_MAJOR}/extension/pg_hqsphere--0.1.0.sql \
                    /usr/share/postgresql/${PG_MAJOR}/extension/pg_hqsphere--0.1.0.sql
