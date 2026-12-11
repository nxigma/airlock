# ---- admin UI ----------------------------------------------------------------
FROM node:22-bookworm-slim AS ui
WORKDIR /ui

COPY ui/package.json ui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY ui/ ./
RUN npm run build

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
# Admin UI, served on the internal port under /ui/ when Admin:Tokens are set.
COPY --from=ui /ui/dist /app/ui

ENV RUSTNX_ENVIRONMENT=Production \
    Server__Host=0.0.0.0 \
    Server__Port=8080 \
    Admin__Host=0.0.0.0 \
    Admin__Port=9090 \
    Relay__DatabasePath=/data/airlock.db \
    Admin__UiPath=/app/ui

USER nonroot
VOLUME ["/data"]
# 8080: public ingress. 9090: internal admin/metrics/health; never expose publicly.
EXPOSE 8080 9090

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/airlock-relay", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/airlock-relay"]
