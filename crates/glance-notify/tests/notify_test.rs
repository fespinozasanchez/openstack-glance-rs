use glance_notify::{
    EventPublisher, GlanceEvent, LoggingPublisher, NoopPublisher, RabbitMqPublisher,
    parse_transport_urls,
};
use serde_json::{Value, json};

#[tokio::test]
async fn noop_and_logging_publishers_accept_events() {
    let event = GlanceEvent {
        event_type: "image.create".to_string(),
        payload: json!({
            "id": "img-123",
            "status": "queued"
        }),
    };

    let noop = NoopPublisher;
    noop.publish(event.clone()).await;

    let logger = LoggingPublisher;
    logger.publish(event).await;
}

#[test]
fn glance_event_roundtrips_json() {
    let event = GlanceEvent {
        event_type: "image.delete".to_string(),
        payload: json!({ "id": "img-456" }),
    };

    let serialized = serde_json::to_string(&event).expect("serialize");
    let decoded: GlanceEvent = serde_json::from_str(&serialized).expect("deserialize");
    assert_eq!(decoded, event);
}

#[test]
fn oslo_envelope_matches_version_2_schema() {
    let event = GlanceEvent {
        event_type: "image.update".to_string(),
        payload: json!({ "id": "img-789", "name": "ubuntu" }),
    };

    let env = event.to_oslo_envelope("image.glance-rs", "INFO");
    assert_eq!(env.get("oslo.version").and_then(Value::as_str), Some("2.0"));
    let inner_str = env
        .get("oslo.message")
        .and_then(Value::as_str)
        .expect("oslo.message must be stringified JSON");
    let inner: Value = serde_json::from_str(inner_str).expect("valid inner JSON");
    assert_eq!(inner.get("event_type").and_then(Value::as_str), Some("image.update"));
    assert_eq!(inner.get("publisher_id").and_then(Value::as_str), Some("image.glance-rs"));
    assert_eq!(inner.get("priority").and_then(Value::as_str), Some("INFO"));
    assert_eq!(inner.get("payload").and_then(|p| p.get("id")).and_then(Value::as_str), Some("img-789"));
    assert!(inner.get("message_id").and_then(Value::as_str).is_some_and(|s| !s.is_empty()));
    assert!(inner.get("timestamp").and_then(Value::as_str).is_some_and(|s| !s.is_empty()));
}

#[test]
fn parses_single_and_multihost_transport_urls() {
    assert!(parse_transport_urls("").is_empty());
    assert!(parse_transport_urls("   ").is_empty());

    assert_eq!(
        parse_transport_urls("rabbit://user:pass@mq1.example.invalid:5672/glance"),
        vec!["amqp://user:pass@mq1.example.invalid:5672/glance"]
    );
    assert_eq!(
        parse_transport_urls(
            "rabbit://u:p@mq1.example.invalid:5672,u2:p2@mq2.example.invalid:5672/vhost?heartbeat=60"
        ),
        vec![
            "amqp://u:p@mq1.example.invalid:5672/vhost?heartbeat=60",
            "amqp://u2:p2@mq2.example.invalid:5672/vhost?heartbeat=60",
        ]
    );
    // Inherit credentials when subsequent hosts omit them
    assert_eq!(
        parse_transport_urls("rabbit://u:p@mq1.example.invalid:5672,mq2.example.invalid:5672"),
        vec![
            "amqp://u:p@mq1.example.invalid:5672/",
            "amqp://u:p@mq2.example.invalid:5672/",
        ]
    );
    assert_eq!(
        parse_transport_urls("amqps://mq.example.invalid:5671/"),
        vec!["amqps://mq.example.invalid:5671/"]
    );
}

#[tokio::test]
async fn rabbitmq_publisher_fails_gracefully_when_broker_unreachable() {
    // Bind and immediately drop a local port so connection is refused quickly.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);

    let publisher = RabbitMqPublisher::from_transport_url(
        &format!("rabbit://guest:guest@127.0.0.1:{port}/"),
        "glance",
        vec![],
        "image.glance-rs",
    );
    assert_eq!(publisher.exchange(), "glance");
    assert_eq!(publisher.topics(), &["notifications".to_string()]);
    assert_eq!(publisher.amqp_urls().len(), 1);

    // Must not panic or hang when broker is unreachable.
    publisher
        .publish(GlanceEvent {
            event_type: "image.create".to_string(),
            payload: json!({ "id": "img-unreachable" }),
        })
        .await;
}
