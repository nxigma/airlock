//! Health checks: database readiness and queue backlog.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rustnx::health_checks::{
    HealthCheck, HealthCheckContext, HealthCheckFuture, HealthCheckRegistration, HealthCheckResult,
};
use storage::Storage;

use crate::unix_now_ms;

struct FnCheck<F>(F);

impl<F, Fut> HealthCheck for FnCheck<F>
where
    F: Fn(HealthCheckContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = HealthCheckResult> + Send + 'static,
{
    fn check(&self, context: HealthCheckContext) -> HealthCheckFuture<'_> {
        Box::pin((self.0)(context))
    }
}

/// Readiness: the database accepts commands.
pub fn database_check(storage: Storage) -> HealthCheckRegistration {
    let check = FnCheck(move |_context: HealthCheckContext| {
        let storage = storage.clone();
        async move {
            match storage.ping().await {
                Ok(()) => HealthCheckResult::healthy(),
                Err(error) => HealthCheckResult::unhealthy("database unavailable")
                    .with_error(error.to_string()),
            }
        }
    });

    HealthCheckRegistration::new("database", Arc::new(check))
        .with_tags(["ready"])
        .with_timeout(Duration::from_secs(2))
}

/// Queue backlog, reported as `Degraded`/`Unhealthy` past the configured age.
pub fn queue_check(storage: Storage) -> HealthCheckRegistration {
    let check = FnCheck(move |_context: HealthCheckContext| {
        let storage = storage.clone();
        async move {
            match storage.queue_stats().await {
                Ok(stats) => {
                    let oldest_age_seconds = stats
                        .oldest_pending_at_ms
                        .map(|received| (unix_now_ms().saturating_sub(received) / 1000).max(0))
                        .unwrap_or(0);

                    let result = if oldest_age_seconds > 30 * 60 {
                        HealthCheckResult::unhealthy("queue is backing up")
                    } else if oldest_age_seconds > 5 * 60 {
                        HealthCheckResult::degraded("queue is delayed")
                    } else {
                        HealthCheckResult::healthy()
                    };

                    result
                        .with_data("depth", stats.depth())
                        .with_data("dlq_depth", stats.dead)
                        .with_data("oldest_pending_age_seconds", oldest_age_seconds)
                }
                Err(error) => HealthCheckResult::unhealthy("queue stats unavailable")
                    .with_error(error.to_string()),
            }
        }
    });

    HealthCheckRegistration::new("queue", Arc::new(check))
        .with_tags(["queue"])
        .with_timeout(Duration::from_secs(2))
}
