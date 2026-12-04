FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:stable-slim
COPY --from=build /src/target/release/rsbench /usr/local/bin/rsbench
# Per-core parity with the Python pod: one runtime worker thread on a 1 CPU limit.
ENV TOKIO_WORKER_THREADS=1
CMD ["rsbench"]
