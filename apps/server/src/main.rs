//! airlock-relay HTTP host: provider ingress, admin replay, metrics, health.
//!
//! Run from this directory so `appsettings.json` is picked up, e.g.
//! `cargo run -p server`. Every setting can be overridden by an environment
//! variable using `__` as the section separator, e.g.
//! `Relay__WebhookSecret=whsec_...`.
//!
//! The listener binds to `Server:Host` (default `127.0.0.1`); the container
//! image sets it to `0.0.0.0`.

mod admin;
mod health;
mod providers;
mod routes;
mod services;

use std::sync::Arc;
use std::time::Duration;

use delivery::{DeliveryWorker, EnvelopeSender, HttpEnvelopeSender};
use http::StatusCode;
use rustnx::health_checks::{
    HealthCheckOptions, HealthChecksServiceCollectionExt, HealthChecksWebApplicationExt,
};
use rustnx::hosting::HostServiceCollectionExt;
use rustnx::telemetry::{
    MetricsRegistry, TelemetryOptions, TelemetryStore, TelemetryWebApplicationExt,
};
use rustnx::web::{Results, WebApplication};
use serde_json::json;
use signing::WebhookSigner;
use storage::Storage;

use crate::providers::ProviderRegistry;

/// Current Unix time in milliseconds.
pub(crate) fn unix_now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        std::process::exit(i32::from(!probe_liveness()));
    }

    let mut builder = WebApplication::builder_with_args(std::env::args().skip(1));

    let (host, port, database_path, webhook_secret, delivery_url) = {
        let config = builder.configuration();
        (
            match config.get_string("Server:Host") {
                Some(value) if !value.trim().is_empty() => value
                    .trim()
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| format!("Server:Host must be an IP address, got {value:?}"))?,
                _ => std::net::IpAddr::from([127, 0, 0, 1]),
            },
            config
                .get_string("Server:Port")
                .and_then(|value| value.parse::<u16>().ok())
                .unwrap_or(8080),
            required(config, "Relay:DatabasePath")?,
            required(config, "Relay:WebhookSecret")?,
            required(config, "Relay:DeliveryUrl")?,
        )
    };

    let registry = ProviderRegistry::from_config(builder.configuration()).map_err(|error| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, error.to_string())
    })?;
    let admins = admin::AdminTokens::from_config(builder.configuration()).map_err(|error| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, error.to_string())
    })?;
    if !admins.is_enabled() {
        tracing::warn!("no Admin:Tokens configured; the admin API is disabled");
    }

    let storage = Storage::open(&database_path).await?;
    let signer = WebhookSigner::from_secret(&webhook_secret)?;
    let sender: Arc<dyn EnvelopeSender> = Arc::new(HttpEnvelopeSender::new(delivery_url)?);
    let worker = Arc::new(DeliveryWorker::new(storage.clone(), signer, sender));

    let metrics = MetricsRegistry::new();

    builder
        .services()
        .add_instance(storage.clone())
        .add_instance(registry)
        .add_instance(admins)
        .add_instance(metrics.clone())
        .add_instance(TelemetryStore::new(TelemetryOptions {
            service_name: "airlock-relay".to_string(),
            ..TelemetryOptions::default()
        }));

    builder
        .services()
        .add_health_checks()
        .add_registration(health::database_check(storage.clone()))
        .add_registration(health::queue_check(storage.clone()));

    builder
        .services()
        .add_background_service(move |_| Ok(services::DeliveryService::new(Arc::clone(&worker))));

    builder.services().add_background_service({
        let updater = services::MetricsUpdater::new(
            storage.clone(),
            metrics.clone(),
            Duration::from_secs(15),
        );
        move |_| Ok(updater.clone())
    });

    let mut app = builder.try_build()?;

    app.use_telemetry();
    app.map_metrics("/metrics")?;

    app.map_post("/webhooks/:provider", routes::ingest_webhook)?;
    app.map_post("/admin/events/:id/replay", routes::replay_event)?;

    app.map_get("/health/live", || async {
        Results::json(StatusCode::OK, &json!({ "status": "Healthy" }))
    })?;
    app.map_health_checks_with(
        "/health/ready",
        HealthCheckOptions::default().with_tag("ready"),
    )?;
    app.map_health_checks_with(
        "/health/queue",
        HealthCheckOptions::default().with_tag("queue"),
    )?;
    app.map_health_checks("/health")?;

    app.run((host, port)).await?;
    Ok(())
}

/// `airlock-relay healthcheck`: probe `/health/live` on loopback and exit
/// 0 when it answers 200. Lets a shell-less container image run a
/// `HEALTHCHECK` without bundling curl.
fn probe_liveness() -> bool {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};

    let port = std::env::var("Server__Port")
        .ok()
        .and_then(|value| value.trim().parse::<u16>().ok())
        .unwrap_or(8080);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let timeout = Duration::from_secs(2);

    let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    if stream
        .write_all(b"GET /health/live HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .is_err()
    {
        return false;
    }

    let mut head = [0_u8; 16];
    let Ok(read) = stream.read(&mut head) else {
        return false;
    };
    // "HTTP/1.x 200 ..."
    head[..read].get(9..12) == Some(b"200".as_slice())
}

fn required(
    config: &rustnx::hosting::Configuration,
    key: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    match config.get_string(key) {
        Some(value) if !value.trim().is_empty() => Ok(value),
        _ => Err(format!("missing required configuration: {key}").into()),
    }
}
