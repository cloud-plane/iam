FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:stable-slim
COPY --from=build /src/target/release/tlsrs /usr/local/bin/tlsrs
ENV TOKIO_WORKER_THREADS=1
CMD ["tlsrs"]
