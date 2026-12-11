//! airlock-relay HTTP host.
//!
//! Two listeners in one process:
//!
//! - **public** (`Server:Host`/`Server:Port`, default `127.0.0.1:8080`):
//!   provider ingress `POST /webhooks/:provider` and `GET /health/live`. This
//!   is the only listener a public reverse proxy should reach.
//! - **internal** (`Admin:Host`/`Admin:Port`, default `127.0.0.1:9090`): the
//!   admin API, `/metrics`, `/health*` and the telemetry stream. Keep it on a
//!   private network (VPN, Tailscale, SSH tunnel).
//!
//! Run from this directory so `appsettings.json` is picked up, e.g.
//! `cargo run -p server`. Every setting can be overridden by an environment
//! variable using `__` as the section separator, e.g.
//! `Relay__WebhookSecret=whsec_...`.

mod admin;
mod api;
mod health;
mod live;
mod providers;
mod retention;
mod routes;
mod services;
mod session;

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use delivery::{DeliveryWorker, EnvelopeSender, HttpEnvelopeSender};
use http::StatusCode;
use rustnx::health_checks::{
    HealthCheckOptions, HealthChecksServiceCollectionExt, HealthChecksWebApplicationExt,
};
use rustnx::hosting::{CancellationToken, HostServiceCollectionExt, LoggingServiceCollectionExt};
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

    let mut public = WebApplication::builder_with_args(std::env::args().skip(1));
    let mut internal = WebApplication::builder_with_args(std::env::args().skip(1));

    let (public_addr, internal_addr, database_path, webhook_secret, delivery_url) = {
        let config = public.configuration();
        (
            SocketAddr::new(
                ip_setting(config, "Server:Host")?,
                port_setting(config, "Server:Port", 8080)?,
            ),
            SocketAddr::new(
                ip_setting(config, "Admin:Host")?,
                port_setting(config, "Admin:Port", 9090)?,
            ),
            required(config, "Relay:DatabasePath")?,
            required(config, "Relay:WebhookSecret")?,
            config
                .get_string("Relay:DeliveryUrl")
                .map(|url| url.trim().to_owned())
                .filter(|url| !url.is_empty()),
        )
    };
    if public_addr.port() == internal_addr.port() {
        return Err("Server:Port and Admin:Port must differ".into());
    }

    let registry = ProviderRegistry::from_config(public.configuration()).map_err(invalid_input)?;
    let targets = registry
        .delivery_targets(delivery_url)
        .map_err(invalid_input)?;
    let admins = admin::AdminTokens::from_config(public.configuration()).map_err(invalid_input)?;
    let retention =
        retention::RetentionPolicy::from_config(public.configuration()).map_err(invalid_input)?;
    let secure_cookie = match public.configuration().get_string("Admin:SecureCookie") {
        Some(value) if !value.trim().is_empty() => value.trim().parse::<bool>().map_err(|_| {
            invalid_input(format!(
                "Admin:SecureCookie must be true or false, got {value:?}"
            ))
        })?,
        _ => true,
    };
    let sessions = session::Sessions::new(secure_cookie).map_err(invalid_input)?;
    // The built admin UI (ui/dist). The image sets /app/ui.
    let ui_path = public
        .configuration()
        .get_string("Admin:UiPath")
        .map(|path| path.trim().to_owned())
        .filter(|path| !path.is_empty());

    let storage = Storage::open(&database_path).await?;
    let signer = WebhookSigner::from_secret(&webhook_secret)?;
    let sender: Arc<dyn EnvelopeSender> = Arc::new(HttpEnvelopeSender::new());
    let metrics = MetricsRegistry::new();
    let feed = live::LiveFeed::new();
    let worker = Arc::new(
        DeliveryWorker::new(storage.clone(), signer, sender, targets).with_observer(
            live::Observers(vec![
                Box::new(services::MetricsObserver::new(metrics.clone())),
                Box::new(feed.clone()),
            ]),
        ),
    );

    let mut telemetry_options = TelemetryOptions::default();
    telemetry_options.service_name = "airlock-relay".to_string();
    let telemetry = TelemetryStore::new(telemetry_options.clone());

    // Public listener: provider ingress only. It owns the background services
    // and the tracing layer, so spans from ingress and delivery reach the store.
    public
        .services()
        .add_instance(storage.clone())
        .add_instance(registry.clone())
        .add_instance(feed.clone())
        .add_instance(metrics.clone())
        .add_instance(telemetry_options.clone())
        .add_instance(telemetry.clone());
    public.services().add_tracing_layer({
        let telemetry = telemetry.clone();
        move || Box::new(telemetry.layer())
    });
    public
        .services()
        .add_background_service(move |_| Ok(services::DeliveryService::new(Arc::clone(&worker))));
    public.services().add_background_service({
        let updater = services::MetricsUpdater::new(
            storage.clone(),
            metrics.clone(),
            Duration::from_secs(15),
        );
        move |_| Ok(updater.clone())
    });
    if retention.is_enabled() {
        let service = services::RetentionService::new(
            storage.clone(),
            metrics.clone(),
            retention,
            Duration::from_secs(60 * 60),
            feed.clone(),
        );
        public
            .services()
            .add_background_service(move |_| Ok(service.clone()));
    }

    // Internal listener: admin API, metrics, health and the telemetry stream.
    // Bind it to a private interface; never route it through the public proxy.
    internal
        .services()
        .add_instance(storage.clone())
        .add_instance(admins.clone())
        .add_instance(sessions)
        .add_instance(feed.clone())
        .add_instance(registry)
        .add_instance(metrics.clone())
        .add_instance(telemetry_options)
        .add_instance(telemetry);
    internal
        .services()
        .add_health_checks()
        .add_registration(health::database_check(storage.clone()))
        .add_registration(health::queue_check(storage.clone()));

    let mut public = public.try_build()?;
    let mut internal = internal.try_build()?;

    if !admins.is_enabled() {
        tracing::warn!("no Admin:Tokens configured; the admin API is disabled");
    }

    public.use_telemetry();
    public.map_post("/webhooks/:provider", routes::ingest_webhook)?;
    public.map_get("/health/live", live)?;

    internal.map_metrics("/metrics")?;
    internal.map_telemetry("/_rustnx/telemetry")?;
    internal.map_post("/admin/events/:id/replay", routes::replay_event)?;
    internal.map_post("/api/session", api::sign_in)?;
    internal.map_get("/api/session", api::current_session)?;
    internal.map_delete("/api/session", api::sign_out)?;
    internal.map_get("/api/overview", api::overview)?;
    internal.map_get("/api/events", api::list_events)?;
    internal.map_get("/api/events/:id", api::event_detail)?;
    internal.map_post("/api/events/:id/replay", api::replay_event)?;
    internal.map_post("/api/dlq/replay", api::replay_dead)?;
    internal.map_get("/api/stream", api::stream)?;
    match &ui_path {
        Some(path) if !admins.is_enabled() => {
            tracing::info!(
                path = path.as_str(),
                "admin UI not served: no Admin:Tokens configured"
            );
        }
        Some(path) if std::path::Path::new(path).join("index.html").is_file() => {
            internal.map_static("/ui", path)?;
            internal.map_get("/", redirect_to_ui)?;
        }
        Some(path) => {
            tracing::warn!(
                path = path.as_str(),
                "Admin:UiPath has no index.html; admin UI not served"
            );
        }
        None => {}
    }
    internal.map_get("/health/live", live)?;
    internal.map_health_checks_with(
        "/health/ready",
        HealthCheckOptions::default().with_tag("ready"),
    )?;
    internal.map_health_checks_with(
        "/health/queue",
        HealthCheckOptions::default().with_tag("queue"),
    )?;
    internal.map_health_checks("/health")?;

    let public = public.bind(public_addr).await?;
    let internal = internal.bind(internal_addr).await?;
    tracing::info!(
        public = %public.local_addr(),
        internal = %internal.local_addr(),
        "airlock-relay listening"
    );

    // One shutdown for both listeners: a signal, or either server stopping
    // (e.g. an error), stops the other.
    let shutdown = CancellationToken::new();
    tokio::spawn({
        let shutdown = shutdown.clone();
        async move {
            shutdown_signal().await;
            shutdown.cancel();
        }
    });

    let public = tokio::spawn({
        let shutdown = shutdown.clone();
        async move {
            let result = public.run_with_shutdown(shutdown.clone()).await;
            shutdown.cancel();
            result
        }
    });
    let internal = tokio::spawn({
        let shutdown = shutdown.clone();
        async move {
            let result = internal.run_with_shutdown(shutdown.clone()).await;
            shutdown.cancel();
            result
        }
    });

    let (public, internal) = tokio::join!(public, internal);
    public??;
    internal??;
    Ok(())
}

async fn redirect_to_ui() -> rustnx::web::WebResult<rustnx::web::WebResponse> {
    let mut response = Results::status(StatusCode::FOUND);
    response.headers_mut().insert(
        http::header::LOCATION,
        http::HeaderValue::from_static("/ui/"),
    );
    Ok(response)
}

async fn live() -> rustnx::web::WebResult<rustnx::web::WebResponse> {
    Results::json(StatusCode::OK, &json!({ "status": "Healthy" }))
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = terminate.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn invalid_input(error: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, error.to_string())
}

fn ip_setting(
    config: &rustnx::hosting::Configuration,
    key: &str,
) -> Result<IpAddr, Box<dyn std::error::Error>> {
    match config.get_string(key) {
        Some(value) if !value.trim().is_empty() => value
            .trim()
            .parse::<IpAddr>()
            .map_err(|_| format!("{key} must be an IP address, got {value:?}").into()),
        _ => Ok(IpAddr::from([127, 0, 0, 1])),
    }
}

fn port_setting(
    config: &rustnx::hosting::Configuration,
    key: &str,
    default: u16,
) -> Result<u16, Box<dyn std::error::Error>> {
    match config.get_string(key) {
        Some(value) if !value.trim().is_empty() => value
            .trim()
            .parse::<u16>()
            .map_err(|_| format!("{key} must be a port number, got {value:?}").into()),
        _ => Ok(default),
    }
}

/// `airlock-relay healthcheck`: probe `/health/live` on the public port over
/// loopback and exit 0 when it answers 200. Lets a shell-less container image run a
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
