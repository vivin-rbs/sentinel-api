# syntax=docker/dockerfile:1
FROM rust:1-slim AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM debian:stable-slim
RUN useradd --system --no-create-home sentinel
WORKDIR /app
COPY --from=build /app/target/release/sentinel-api /usr/local/bin/sentinel-api
COPY gateway.docker.toml /app/gateway.toml
COPY policy.toml /app/policy.toml
USER sentinel
EXPOSE 8080 8081
ENV SENTINEL_CONFIG=/app/gateway.toml
CMD ["sentinel-api"]
