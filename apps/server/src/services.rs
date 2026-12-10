//! Background services: the delivery worker and the queue-metrics refresher.

use std::sync::Arc;
use std::time::Duration;

use delivery::DeliveryWorker;
use rustnx::hosting::{BackgroundFuture, BackgroundService, CancellationToken, DiError};
use rustnx::telemetry::MetricsRegistry;
use storage::Storage;

/// Adapts the framework-agnostic [`DeliveryWorker`] to RustNX's
/// [`BackgroundService`].
#[derive(Clone)]
pub struct DeliveryService {
    worker: Arc<DeliveryWorker>,
}

impl DeliveryService {
    pub fn new(worker: Arc<DeliveryWorker>) -> Self {
        Self { worker }
    }
}

impl BackgroundService for DeliveryService {
    fn execute(&self, stopping_token: CancellationToken) -> BackgroundFuture {
        let worker = Arc::clone(&self.worker);
        Box::pin(async move {
            worker
                .run(stopping_token)
                .await
                .map_err(|error| DiError::Host(error.to_string()))
        })
    }
}

/// Periodically publishes queue gauges so `/metrics` reflects backlog without
/// scraping the database on every Prometheus scrape.
#[derive(Clone)]
pub struct MetricsUpdater {
    storage: Storage,
    metrics: MetricsRegistry,
    interval: Duration,
}

impl MetricsUpdater {
    pub fn new(storage: Storage, metrics: MetricsRegistry, interval: Duration) -> Self {
        Self {
            storage,
            metrics,
            interval,
        }
    }
}

impl BackgroundService for MetricsUpdater {
    fn execute(&self, stopping_token: CancellationToken) -> BackgroundFuture {
        let storage = self.storage.clone();
        let metrics = self.metrics.clone();
        let interval = self.interval;

        Box::pin(async move {
            loop {
                match storage.queue_stats().await {
                    Ok(stats) => {
                        metrics.set_gauge(
                            "relaygate_queue_depth",
                            "Events awaiting delivery",
                            &[],
                            stats.depth() as f64,
                        );
                        metrics.set_gauge(
                            "relaygate_dlq_depth",
                            "Events in the dead-letter queue",
                            &[],
                            stats.dead as f64,
                        );
                        let oldest_age_seconds = stats
                            .oldest_pending_at_ms
                            .map(|received| {
                                (crate::unix_now_ms().saturating_sub(received) / 1000).max(0)
                            })
                            .unwrap_or(0);
                        metrics.set_gauge(
                            "relaygate_oldest_pending_age_seconds",
                            "Age of the oldest undelivered event",
                            &[],
                            oldest_age_seconds as f64,
                        );
                    }
                    Err(error) => {
                        tracing::warn!(error = %error, "failed to refresh queue metrics");
                    }
                }

                tokio::select! {
                    () = stopping_token.cancelled() => return Ok(()),
                    () = tokio::time::sleep(interval) => {}
                }
            }
        })
    }
}
