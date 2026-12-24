use glance_notify::{EventPublisher, GlanceEvent, LoggingPublisher, NoopPublisher};
use serde_json::json;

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
