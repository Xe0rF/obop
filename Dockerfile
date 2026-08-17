FROM rust:1.97-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --locked --release

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --home /nonexistent --shell /usr/sbin/nologin obop \
    && mkdir -p /var/lib/obop \
    && chown obop:obop /var/lib/obop
COPY --from=builder /src/target/release/obop /usr/local/bin/obop
USER obop
WORKDIR /var/lib/obop
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/obop"]
CMD ["--config", "/etc/obop/config.toml", "serve"]
