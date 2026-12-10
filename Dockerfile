# ---- build -----------------------------------------------------------------
FROM rust:1-bookworm AS build
WORKDIR /src

COPY . .
RUN cargo build --release --locked -p server \
 && cp target/release/server /airlock-relay \
 && mkdir -p /data

# ---- runtime ---------------------------------------------------------------
# distroless/cc: glibc + libgcc only, no shell or package manager. TLS roots are
# compiled into the binary (rustls + webpki-roots) and SQLite is bundled.
FROM gcr.io/distroless/cc-debian12:nonroot

WORKDIR /app
COPY --from=build /airlock-relay /usr/local/bin/airlock-relay
COPY --from=build --chown=nonroot:nonroot /data /data
# Base settings only (no providers, no secrets). Layer your own config on top:
#   - mount /app/appsettings.Production.json  (provider shapes, URLs)
#   - pass secrets as env vars, e.g. Providers__shopee__Secret=...
COPY deploy/docker/appsettings.json /app/appsettings.json

ENV RUSTNX_ENVIRONMENT=Production \
    Server__Host=0.0.0.0 \
    Server__Port=8080 \
    Admin__Host=0.0.0.0 \
    Admin__Port=9090 \
    Relay__DatabasePath=/data/airlock.db

USER nonroot
VOLUME ["/data"]
# 8080: public ingress. 9090: internal admin/metrics/health; never expose publicly.
EXPOSE 8080 9090

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/airlock-relay", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/airlock-relay"]
