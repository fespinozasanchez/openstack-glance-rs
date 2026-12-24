//! Event notification publisher abstraction for `glance-rs`.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Notification event emitted for Glance image and metadata lifecycle changes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GlanceEvent {
    /// Event type string (e.g. `"image.create"`, `"image.delete"`).
    pub event_type: String,
    /// Structured JSON event payload.
    pub payload: Value,
}

/// Sink for publishing [`GlanceEvent`] notifications.
#[async_trait]
pub trait EventPublisher: Send + Sync {
    /// Publish a single [`GlanceEvent`].
    async fn publish(&self, event: GlanceEvent);
}

/// No-op event publisher that discards all notifications.
#[derive(Debug, Default, Clone)]
pub struct NoopPublisher;

#[async_trait]
impl EventPublisher for NoopPublisher {
    async fn publish(&self, _event: GlanceEvent) {}
}

/// Event publisher that emits notifications via structured `tracing` logs.
#[derive(Debug, Default, Clone)]
pub struct LoggingPublisher;

#[async_trait]
impl EventPublisher for LoggingPublisher {
    async fn publish(&self, event: GlanceEvent) {
        tracing::info!(
            event_type = %event.event_type,
            payload = %event.payload,
            "glance notification event"
        );
    }
}
