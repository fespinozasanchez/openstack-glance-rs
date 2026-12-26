//! Event notification publisher abstraction for `glance-rs`.
//!
//! Provides `NoopPublisher`, `LoggingPublisher`, and `RabbitMqPublisher`
//! compatible with `oslo.messaging` `2.0` JSON envelopes.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use lapin::{
    BasicProperties, Channel, Connection, ConnectionProperties, ExchangeKind,
    options::{BasicPublishOptions, ExchangeDeclareOptions},
    types::FieldTable,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::RwLock;
use uuid::Uuid;

/// Default RabbitMQ exchange name for Glance notifications.
pub const DEFAULT_NOTIFICATION_EXCHANGE: &str = "glance";
/// Default notification topic prefix.
pub const DEFAULT_NOTIFICATION_TOPIC: &str = "notifications";

/// Notification event emitted for Glance image and metadata lifecycle changes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GlanceEvent {
    /// Event type string (e.g. `"image.create"`, `"image.delete"`).
    pub event_type: String,
    /// Structured JSON event payload.
    pub payload: Value,
}

impl GlanceEvent {
    /// Build an `oslo.messaging` v2.0 notification envelope JSON document.
    pub fn to_oslo_envelope(&self, publisher_id: &str, priority: &str) -> Value {
        let msg_id = Uuid::new_v4().to_string();
        let now = Utc::now().format("%Y-%m-%d %H:%M:%S%.6f").to_string();
        let inner = json!({
            "message_id": msg_id,
            "publisher_id": publisher_id,
            "event_type": self.event_type,
            "priority": priority,
            "payload": self.payload,
            "timestamp": now,
        });
        json!({
            "oslo.version": "2.0",
            "oslo.message": inner.to_string(),
        })
    }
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

/// Parse an OpenStack `rabbit://` / `amqp://` (or `amqps://`) multi-host
/// transport URL into individual AMQP endpoint URLs for failover.
pub fn parse_transport_urls(transport_url: &str) -> Vec<String> {
    let trimmed = transport_url.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("rabbit://") {
        ("amqp", r)
    } else if let Some(r) = trimmed.strip_prefix("amqp://") {
        ("amqp", r)
    } else if let Some(r) = trimmed.strip_prefix("amqps://") {
        ("amqps", r)
    } else {
        return vec![trimmed.to_string()];
    };

    // Separate optional query string
    let (without_query, query) = match rest.split_once('?') {
        Some((base, q)) => (base, Some(q)),
        None => (rest, None),
    };

    // Separate hosts/creds from optional /vhost
    let (authority_part, vhost) = match without_query.find('/') {
        Some(idx) => (&without_query[..idx], &without_query[idx..]),
        None => (without_query, "/"),
    };

    // Split multi-host entries (each may optionally repeat credentials)
    let mut urls = Vec::new();
    let mut inherited_creds: Option<&str> = None;

    for segment in authority_part.split(',') {
        let seg = segment.trim();
        if seg.is_empty() {
            continue;
        }
        let (creds, host) = match seg.rsplit_once('@') {
            Some((c, h)) => {
                inherited_creds = Some(c);
                (Some(c), h)
            }
            None => (inherited_creds, seg),
        };
        if host.is_empty() {
            continue;
        }
        let mut url = match creds {
            Some(c) if !c.is_empty() => format!("{scheme}://{c}@{host}{vhost}"),
            _ => format!("{scheme}://{host}{vhost}"),
        };
        if let Some(q) = query
            && !q.is_empty()
        {
            url.push('?');
            url.push_str(q);
        }
        urls.push(url);
    }

    urls
}

/// RabbitMQ AMQP publisher compatible with `oslo_messaging_notifications`.
pub struct RabbitMqPublisher {
    amqp_urls: Vec<String>,
    exchange: String,
    topics: Vec<String>,
    publisher_id: String,
    channel: Arc<RwLock<Option<Channel>>>,
}

impl RabbitMqPublisher {
    /// Construct a [`RabbitMqPublisher`] from a single AMQP URL and exchange.
    pub fn new(amqp_url: impl Into<String>, exchange: impl Into<String>) -> Self {
        Self::from_transport_url(&amqp_url.into(), exchange, vec![DEFAULT_NOTIFICATION_TOPIC.to_string()], "image.glance-rs")
    }

    /// Construct a [`RabbitMqPublisher`] from an OpenStack multi-host `transport_url`.
    pub fn from_transport_url(
        transport_url: &str,
        exchange: impl Into<String>,
        topics: Vec<String>,
        publisher_id: impl Into<String>,
    ) -> Self {
        let topics = if topics.is_empty() {
            vec![DEFAULT_NOTIFICATION_TOPIC.to_string()]
        } else {
            topics
        };
        Self {
            amqp_urls: parse_transport_urls(transport_url),
            exchange: exchange.into(),
            topics,
            publisher_id: publisher_id.into(),
            channel: Arc::new(RwLock::new(None)),
        }
    }

    /// Return the expanded AMQP failover URLs.
    pub fn amqp_urls(&self) -> &[String] {
        &self.amqp_urls
    }

    /// Return the configured AMQP exchange name.
    pub fn exchange(&self) -> &str {
        &self.exchange
    }

    /// Return the configured notification topics.
    pub fn topics(&self) -> &[String] {
        &self.topics
    }

    async fn get_or_connect(&self) -> Option<Channel> {
        if let Some(ch) = self.channel.read().await.as_ref()
            && ch.status().connected()
        {
            return Some(ch.clone());
        }

        for url in &self.amqp_urls {
            match Connection::connect(url, ConnectionProperties::default()).await {
                Ok(conn) => match conn.create_channel().await {
                    Ok(ch) => {
                        let _ = ch
                            .exchange_declare(
                                &self.exchange,
                                ExchangeKind::Topic,
                                ExchangeDeclareOptions {
                                    durable: false,
                                    ..Default::default()
                                },
                                FieldTable::default(),
                            )
                            .await;
                        *self.channel.write().await = Some(ch.clone());
                        return Some(ch);
                    }
                    Err(e) => {
                        tracing::warn!(url = %redact_url_creds(url), error = %e, "RabbitMQ channel creation failed");
                    }
                },
                Err(e) => {
                    tracing::warn!(url = %redact_url_creds(url), error = %e, "RabbitMQ notification connect failed");
                }
            }
        }
        None
    }
}

fn redact_url_creds(url: &str) -> String {
    if let Some((scheme, rest)) = url.split_once("://")
        && let Some((_, after_at)) = rest.rsplit_once('@')
    {
        return format!("{scheme}://***@{after_at}");
    }
    url.to_string()
}

#[async_trait]
impl EventPublisher for RabbitMqPublisher {
    async fn publish(&self, event: GlanceEvent) {
        let Some(ch) = self.get_or_connect().await else {
            return;
        };
        let body = event
            .to_oslo_envelope(&self.publisher_id, "INFO")
            .to_string();
        for topic in &self.topics {
            let routing_key = format!("{topic}.info");
            if let Err(e) = ch
                .basic_publish(
                    &self.exchange,
                    &routing_key,
                    BasicPublishOptions::default(),
                    body.as_bytes(),
                    BasicProperties::default().with_content_type("application/json".into()),
                )
                .await
            {
                tracing::warn!(
                    event_type = %event.event_type,
                    routing_key = %routing_key,
                    error = %e,
                    "failed to publish Glance notification"
                );
                // Clear cached channel so next publish reconnects cleanly.
                *self.channel.write().await = None;
                break;
            }
        }
    }
}
