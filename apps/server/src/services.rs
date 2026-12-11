//! Background services: the delivery worker, the queue-metrics refresher and
//! retention.

use std::sync::Arc;
use std::time::Duration;

use delivery::{AttemptRecord, DeliveryObserver, DeliveryWorker};
use domain::DeliveryOutcome;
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

/// Publishes per-attempt delivery metrics:
/// `airlock_deliveries_total{provider,outcome}` and
/// `airlock_delivery_duration_seconds`.
#[derive(Clone)]
pub struct MetricsObserver {
    metrics: MetricsRegistry,
}

impl MetricsObserver {
    pub fn new(metrics: MetricsRegistry) -> Self {
        Self { metrics }
    }
}

impl DeliveryObserver for MetricsObserver {
    fn on_attempt(&self, record: &AttemptRecord<'_>) {
        let outcome = match record.outcome {
            DeliveryOutcome::Delivered => "delivered",
            DeliveryOutcome::Retry if record.exhausted => "dead",
            DeliveryOutcome::Retry => "retry",
            DeliveryOutcome::Dead => "dead",
        };
        self.metrics.increment_counter(
            "airlock_deliveries_total",
            "Delivery attempts to the downstream receiver by outcome",
            &[
                ("provider", record.event.provider.as_str()),
                ("outcome", outcome),
            ],
            1,
        );
        // rustnx histograms take no labels yet, so latency is not per provider.
        self.metrics.observe_histogram(
            "airlock_delivery_duration_seconds",
            "Latency of delivery attempts to the downstream receiver",
            record.duration_ms.max(0) as f64 / 1_000.0,
        );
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
                            "airlock_queue_depth",
                            "Events awaiting delivery",
                            &[],
                            stats.depth() as f64,
                        );
                        metrics.set_gauge(
                            "airlock_dlq_depth",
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
                            "airlock_oldest_pending_age_seconds",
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

/// Deletes settled events past their retention, at startup and then every
/// `interval`.
#[derive(Clone)]
pub struct RetentionService {
    storage: Storage,
    metrics: MetricsRegistry,
    policy: crate::retention::RetentionPolicy,
    interval: Duration,
    live: crate::live::LiveFeed,
}

impl RetentionService {
    pub fn new(
        storage: Storage,
        metrics: MetricsRegistry,
        policy: crate::retention::RetentionPolicy,
        interval: Duration,
        live: crate::live::LiveFeed,
    ) -> Self {
        Self {
            storage,
            metrics,
            policy,
            interval,
            live,
        }
    }
}

impl BackgroundService for RetentionService {
    fn execute(&self, stopping_token: CancellationToken) -> BackgroundFuture {
        let this = self.clone();
        Box::pin(async move {
            loop {
                let (delivered_before, dead_before) = this.policy.cutoffs(crate::unix_now_ms());
                match this
                    .storage
                    .purge_settled(delivered_before, dead_before)
                    .await
                {
                    Ok(report) => {
                        for (status, purged) in
                            [("delivered", report.delivered), ("dead", report.dead)]
                        {
                            this.metrics.increment_counter(
                                "airlock_purged_events_total",
                                "Settled events deleted by retention",
                                &[("status", status)],
                                purged,
                            );
                        }
                        if report.delivered + report.dead > 0 {
                            tracing::info!(
                                delivered = report.delivered,
                                dead = report.dead,
                                "retention deleted settled events"
                            );
                            this.live.purged(report.delivered, report.dead);
                        }
                    }
                    Err(error) => tracing::error!(error = %error, "retention purge failed"),
                }

                tokio::select! {
                    () = stopping_token.cancelled() => return Ok(()),
                    () = tokio::time::sleep(this.interval) => {}
                }
            }
        })
    }
}
