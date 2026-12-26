use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use glance_store::{
    CinderStore, HttpStore, ImageStore, S3Store, StoreError, SwiftSloSegment, SwiftStore,
    build_complete_multipart_xml, build_slo_manifest_json, canonicalize_s3_query, compute_hashes,
    is_slo_header, parse_initiate_multipart_upload_id, parse_keystone_object_store_endpoint,
    parse_slo_manifest_paths, parse_swift_user, percent_encode_rfc3986,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

#[derive(Debug, Clone)]
struct RecordedReq {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug, Clone)]
struct MockResp {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl MockResp {
    fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            reason: "OK",
            headers: vec![],
            body: body.into(),
        }
    }
    fn status(status: u16, reason: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            reason,
            headers: vec![],
            body: body.into(),
        }
    }
    fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.headers.push((k.into(), v.into()));
        self
    }
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<RecordedReq> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    Some(RecordedReq {
        method,
        target,
        headers,
        body,
    })
}

async fn spawn_mock_server<F>(handler: F) -> (String, Arc<Mutex<Vec<RecordedReq>>>)
where
    F: Fn(&RecordedReq) -> MockResp + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("local addr");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_bg = recorded.clone();
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let recorded_conn = recorded_bg.clone();
            let handler_conn = handler.clone();
            tokio::spawn(async move {
                if let Some(req) = read_http_request(&mut socket).await {
                    let resp = handler_conn(&req);
                    recorded_conn.lock().unwrap().push(req);
                    let mut out = format!(
                        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                        resp.status,
                        resp.reason,
                        resp.body.len()
                    );
                    for (k, v) in &resp.headers {
                        out.push_str(&format!("{k}: {v}\r\n"));
                    }
                    out.push_str("\r\n");
                    let _ = socket.write_all(out.as_bytes()).await;
                    let _ = socket.write_all(&resp.body).await;
                    let _ = socket.shutdown().await;
                }
            });
        }
    });

    (format!("http://{addr}"), recorded)
}

#[test]
fn pure_helpers_s3_and_swift_edge_cases() {
    assert_eq!(percent_encode_rfc3986("a-b_c.d~e/f g"), "a-b_c.d~e%2Ff%20g");
    assert_eq!(canonicalize_s3_query(""), "");
    assert_eq!(canonicalize_s3_query("uploads"), "uploads=");
    assert_eq!(
        canonicalize_s3_query("uploadId=id/1&partNumber=2&a=b"),
        "a=b&partNumber=2&uploadId=id%2F1"
    );

    assert_eq!(
        parse_initiate_multipart_upload_id(
            "<InitiateMultipartUploadResult><UploadId>up-123</UploadId></InitiateMultipartUploadResult>"
        )
        .unwrap(),
        "up-123"
    );
    assert!(parse_initiate_multipart_upload_id("<Result/>").is_err());
    assert!(parse_initiate_multipart_upload_id("<UploadId>").is_err());
    assert!(parse_initiate_multipart_upload_id("<UploadId>   </UploadId>").is_err());

    let xml = build_complete_multipart_xml(&[
        (1, "etag1".to_string()),
        (2, "\"etag2\"".to_string()),
        (3, "\"unclosed".to_string()),
    ]);
    assert_eq!(
        xml,
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"etag1\"</ETag></Part><Part><PartNumber>2</PartNumber><ETag>\"etag2\"</ETag></Part><Part><PartNumber>3</PartNumber><ETag>\"\"unclosed\"</ETag></Part></CompleteMultipartUpload>"
    );

    let segs = vec![SwiftSloSegment {
        path: "/glance_segments/img-1/00000001".to_string(),
        etag: "abc123".to_string(),
        size_bytes: 10,
    }];
    let manifest = build_slo_manifest_json(&segs).unwrap();
    assert_eq!(
        parse_slo_manifest_paths(&manifest).unwrap(),
        vec!["/glance_segments/img-1/00000001"]
    );
    assert!(parse_slo_manifest_paths("not-json").is_err());

    assert!(is_slo_header(Some("True")));
    assert!(is_slo_header(Some("true")));
    assert!(is_slo_header(Some("1")));
    assert!(!is_slo_header(Some("false")));
    assert!(!is_slo_header(None));

    assert_eq!(
        parse_swift_user("service:glance"),
        (Some("service".to_string()), "glance".to_string())
    );
    assert_eq!(parse_swift_user("glance"), (None, "glance".to_string()));
    assert_eq!(parse_swift_user(":glance"), (None, ":glance".to_string()));

    let catalog = json!({
        "token": {
            "catalog": [
                {
                    "type": "compute",
                    "endpoints": [{ "interface": "public", "url": "http://nova.invalid" }]
                },
                {
                    "type": "object-store",
                    "endpoints": [
                        { "interface": "internal", "url": "http://swift-int.invalid/v1/a/" },
                        { "interface": "public", "url": "http://swift-pub.invalid/v1/a/" }
                    ]
                }
            ]
        }
    });
    assert_eq!(
        parse_keystone_object_store_endpoint(&catalog, "public").as_deref(),
        Some("http://swift-pub.invalid/v1/a")
    );
    assert_eq!(
        parse_keystone_object_store_endpoint(&catalog, "admin").as_deref(),
        Some("http://swift-int.invalid/v1/a")
    );
    assert_eq!(parse_keystone_object_store_endpoint(&json!({}), "public"), None);
}

#[tokio::test]
async fn swift_keystone_auth_caching_slo_upload_stream_and_delete() {
    let auth_hits = Arc::new(AtomicUsize::new(0));
    let auth_hits_srv = auth_hits.clone();
    let objects: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let objects_srv = objects.clone();

    let (base_url, reqs) = spawn_mock_server(move |req| {
        if req.method == "POST" && req.target == "/v3/auth/tokens" {
            auth_hits_srv.fetch_add(1, Ordering::SeqCst);
            let body = json!({
                "token": {
                    "expires_at": "2099-01-01T00:00:00Z",
                    "catalog": [
                        {
                            "type": "object-store",
                            "endpoints": [
                                { "interface": "public", "url": "http://placeholder.invalid" }
                            ]
                        }
                    ]
                }
            })
            .to_string();
            return MockResp::status(201, "Created", body)
                .with_header("X-Subject-Token", "tok-swift-123");
        }
        // Require token on all storage requests
        if req.headers.get("x-auth-token").map(String::as_str) != Some("tok-swift-123") {
            return MockResp::status(401, "Unauthorized", b"missing token");
        }
        let path = req.target.split('?').next().unwrap_or(&req.target);
        match req.method.as_str() {
            "PUT" => {
                objects_srv
                    .lock()
                    .unwrap()
                    .insert(path.to_string(), req.body.clone());
                let etag = compute_hashes(&req.body, "md5").0;
                MockResp::status(201, "Created", b"").with_header("ETag", etag)
            }
            "HEAD" => {
                if let Some(data) = objects_srv.lock().unwrap().get(path) {
                    let mut r = MockResp::ok(b"").with_header("Content-Length", data.len().to_string());
                    if path == "/glance/slo-img" {
                        r = r.with_header("X-Static-Large-Object", "True");
                    }
                    r
                } else {
                    MockResp::status(404, "Not Found", b"")
                }
            }
            "GET" => {
                if let Some(data) = objects_srv.lock().unwrap().get(path) {
                    MockResp::ok(data.clone())
                } else {
                    MockResp::status(404, "Not Found", b"")
                }
            }
            "DELETE" => {
                objects_srv.lock().unwrap().remove(path);
                MockResp::status(204, "No Content", b"")
            }
            _ => MockResp::status(405, "Method Not Allowed", b""),
        }
    })
    .await;

    let store = SwiftStore::new(
        "swift-mock",
        Some(base_url.clone()),
        "glance",
        Some(base_url.clone()),
        Some("service:glance".to_string()),
        Some("secret".to_string()),
        false,
        None,
        None,
    )
    .unwrap()
    .with_large_object_config(20, 10);

    // 1) Small upload -> single PUT, no SLO manifest
    let small = Bytes::from_static(b"tiny-image");
    let (tx, rx) = mpsc::channel(2);
    tx.send(Ok(small.clone())).await.unwrap();
    drop(tx);
    let stored_small = store
        .put_stream("small-img", rx, Some(small.len() as u64), 1024, "sha256")
        .await
        .expect("small swift put_stream");
    assert_eq!(stored_small.size, small.len() as u64);
    assert_eq!(store.get(&stored_small.uri).await.unwrap(), small);

    // 2) Large upload (> 20 bytes, chunk size 10 bytes) -> 3 segments + SLO manifest
    let large = Bytes::from_static(b"0123456789abcdefghijXYZ99"); // 25 bytes -> 10 + 10 + 5
    let (exp_md5, exp_algo, exp_hash) = compute_hashes(&large, "sha512");
    let (tx, rx) = mpsc::channel(4);
    let p1 = large.slice(0..12);
    let p2 = large.slice(12..25);
    tokio::spawn(async move {
        tx.send(Ok(p1)).await.unwrap();
        tx.send(Ok(p2)).await.unwrap();
    });
    let stored_slo = store
        .put_stream("slo-img", rx, Some(large.len() as u64), 1024, "sha512")
        .await
        .expect("SLO swift put_stream");
    assert_eq!(stored_slo.size, 25);
    assert_eq!(stored_slo.checksum_md5, exp_md5);
    assert_eq!(stored_slo.os_hash_algo, exp_algo);
    assert_eq!(stored_slo.os_hash_value, exp_hash);

    // Token must have been fetched ONLY ONCE thanks to caching
    assert_eq!(auth_hits.load(Ordering::SeqCst), 1);

    // Verify 3 segments and manifest JSON were uploaded
    let manifest_raw = store.get(&stored_slo.uri).await.unwrap();
    let paths = parse_slo_manifest_paths(std::str::from_utf8(&manifest_raw).unwrap()).unwrap();
    assert_eq!(
        paths,
        vec![
            "/glance_segments/slo-img/00000001",
            "/glance_segments/slo-img/00000002",
            "/glance_segments/slo-img/00000003",
        ]
    );

    // Delete SLO object must include ?multipart-manifest=delete
    store.delete(&stored_slo.uri).await.expect("delete SLO");
    let recorded = reqs.lock().unwrap().clone();
    assert!(recorded.iter().any(|r| {
        r.method == "DELETE" && r.target == "/glance/slo-img?multipart-manifest=delete"
    }));
}

#[tokio::test]
async fn swift_slo_cleans_up_segments_on_failure() {
    let (base_url, reqs) = spawn_mock_server(move |req| {
        if req.method == "PUT" && req.target.contains("multipart-manifest=put") {
            return MockResp::status(500, "Internal Server Error", b"manifest failed");
        }
        MockResp::status(201, "Created", b"").with_header("ETag", "deadbeef")
    })
    .await;

    let store = SwiftStore::new(
        "swift-fail",
        Some(base_url),
        "glance",
        None,
        None,
        None,
        false,
        None,
        Some("tok".to_string()),
    )
    .unwrap()
    .with_large_object_config(10, 8);

    let (tx, rx) = mpsc::channel(2);
    tx.send(Ok(Bytes::from_static(b"0123456789ABCDEF")))
        .await
        .unwrap();
    drop(tx);
    let err = store
        .put_stream("fail-img", rx, Some(16), 1024, "sha256")
        .await
        .expect_err("manifest error must fail");
    assert!(matches!(err, StoreError::Io(_)));

    let recorded = reqs.lock().unwrap().clone();
    let deletes: Vec<&str> = recorded
        .iter()
        .filter(|r| r.method == "DELETE")
        .map(|r| r.target.as_str())
        .collect();
    assert!(deletes.contains(&"/glance_segments/fail-img/00000001"));
    assert!(deletes.contains(&"/glance_segments/fail-img/00000002"));
}

#[tokio::test]
async fn s3_streaming_multipart_upload_and_abort_on_failure() {
    let abort_count = Arc::new(AtomicUsize::new(0));
    let abort_srv = abort_count.clone();
    let fail_part2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fail_part2_srv = fail_part2.clone();

    let (base_url, reqs) = spawn_mock_server(move |req| {
        if req.method == "POST" && req.target.ends_with("?uploads") {
            let xml = "<InitiateMultipartUploadResult><UploadId>up-abc-1</UploadId></InitiateMultipartUploadResult>";
            return MockResp::ok(xml);
        }
        if req.method == "PUT" && req.target.contains("partNumber=") {
            if fail_part2_srv.load(Ordering::SeqCst) && req.target.contains("partNumber=2") {
                return MockResp::status(503, "Service Unavailable", b"boom");
            }
            let etag = format!("\"{}\"", compute_hashes(&req.body, "md5").0);
            return MockResp::ok(b"").with_header("ETag", etag);
        }
        if req.method == "POST" && req.target.contains("uploadId=up-abc-1") {
            return MockResp::ok("<CompleteMultipartUploadResult/>");
        }
        if req.method == "DELETE" && req.target.contains("uploadId=up-abc-1") {
            abort_srv.fetch_add(1, Ordering::SeqCst);
            return MockResp::status(204, "No Content", b"");
        }
        if req.method == "GET" {
            return MockResp::ok(b"streamed-s3-body".to_vec());
        }
        MockResp::ok(b"")
    })
    .await;

    let store = S3Store::new(
        "s3-mock",
        Some(base_url),
        "glance-bucket",
        Some("ak".to_string()),
        Some("sk".to_string()),
        Some("us-east-1".to_string()),
        Some(15),
        Some(10),
        None,
    )
    .unwrap();

    // 1) Successful multipart streaming upload (25 bytes -> 3 parts: 10, 10, 5)
    let payload = Bytes::from_static(b"0123456789abcdefghij12345");
    let (exp_md5, exp_algo, exp_hash) = compute_hashes(&payload, "sha512");
    let (tx, rx) = mpsc::channel(4);
    let c1 = payload.slice(0..12);
    let c2 = payload.slice(12..25);
    tokio::spawn(async move {
        tx.send(Ok(c1)).await.unwrap();
        tx.send(Ok(c2)).await.unwrap();
    });
    let stored = store
        .put_stream("mp-img", rx, Some(25), 1024, "sha512")
        .await
        .expect("S3 multipart put_stream");
    assert_eq!(stored.size, 25);
    assert_eq!(stored.checksum_md5, exp_md5);
    assert_eq!(stored.os_hash_algo, exp_algo);
    assert_eq!(stored.os_hash_value, exp_hash);

    // Verify Initiate -> 3 UploadParts -> Complete, all SigV4 signed!
    let recorded = reqs.lock().unwrap().clone();
    assert!(recorded.iter().any(|r| {
        r.method == "POST"
            && r.target == "/glance-bucket/mp-img?uploads"
            && r.headers.contains_key("authorization")
    }));
    assert_eq!(
        recorded
            .iter()
            .filter(|r| r.method == "PUT" && r.target.contains("partNumber="))
            .count(),
        3
    );
    let complete = recorded
        .iter()
        .find(|r| r.method == "POST" && r.target == "/glance-bucket/mp-img?uploadId=up-abc-1")
        .expect("CompleteMultipartUpload sent");
    let complete_xml = String::from_utf8_lossy(&complete.body);
    assert!(complete_xml.contains("<PartNumber>1</PartNumber>"));
    assert!(complete_xml.contains("<PartNumber>2</PartNumber>"));
    assert!(complete_xml.contains("<PartNumber>3</PartNumber>"));

    // Verify streaming GET
    let (mut get_rx, size_hint) = store.get_stream(&stored.uri).await.unwrap();
    assert_eq!(size_hint, Some(16));
    let mut got = Vec::new();
    while let Some(c) = get_rx.recv().await {
        got.extend_from_slice(&c.unwrap());
    }
    assert_eq!(got, b"streamed-s3-body");

    // 2) Failing part 2 must send AbortMultipartUpload
    fail_part2.store(true, Ordering::SeqCst);
    let (tx, rx) = mpsc::channel(2);
    tx.send(Ok(payload)).await.unwrap();
    drop(tx);
    let err = store
        .put_stream("mp-fail", rx, Some(25), 1024, "sha256")
        .await
        .expect_err("part 2 failure must error");
    assert!(matches!(err, StoreError::Io(_)));
    assert_eq!(abort_count.load(Ordering::SeqCst), 1);

    // 3) Exceeding max_size during multipart must also send AbortMultipartUpload
    fail_part2.store(false, Ordering::SeqCst);
    let (tx, rx) = mpsc::channel(2);
    tx.send(Ok(Bytes::from(vec![b'x'; 30]))).await.unwrap();
    drop(tx);
    let err = store
        .put_stream("mp-cap", rx, Some(25), 20, "sha256")
        .await
        .expect_err("size cap exceeded must error");
    assert!(matches!(err, StoreError::Invalid(_)));
    assert_eq!(abort_count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn cinder_v3_control_plane_and_dataplane_boundary() {
    let (base_url, reqs) = spawn_mock_server(move |req| match (req.method.as_str(), req.target.as_str()) {
        ("POST", "/volumes") => MockResp::status(
            202,
            "Accepted",
            json!({ "volume": { "id": "vol-new-1", "size": 2 } }).to_string(),
        ),
        ("GET", "/volumes/vol-new-1") => MockResp::ok(
            json!({ "volume": { "id": "vol-new-1", "size": 2, "status": "available" } }).to_string(),
        ),
        ("POST", "/volumes/vol-new-1/action") => MockResp::status(202, "Accepted", b""),
        ("DELETE", "/volumes/vol-new-1") => MockResp::status(202, "Accepted", b""),
        _ => MockResp::status(404, "Not Found", b""),
    })
    .await;

    let store = CinderStore::new(
        "cinder-mock",
        Some(base_url),
        Some("ssd".to_string()),
        true,
        None,
        None,
        Some("tok-cinder".to_string()),
    )
    .unwrap();

    let vol_id = store.create_volume("img-vol", 2, None).await.unwrap();
    assert_eq!(vol_id, "vol-new-1");
    assert_eq!(
        store.get_size("cinder://vol-new-1").await.unwrap(),
        2 * 1_073_741_824
    );
    store.extend_volume("cinder://vol-new-1", 4).await.unwrap();
    store.delete("cinder://vol-new-1").await.unwrap();
    assert!(matches!(
        store.get_size("cinder://missing").await,
        Err(StoreError::NotFound(_))
    ));
    assert!(matches!(
        store.put("img-1", Bytes::from_static(b"x"), "sha256").await,
        Err(StoreError::Unsupported(_))
    ));
    assert!(matches!(
        store.get("cinder://vol-new-1").await,
        Err(StoreError::Unsupported(_))
    ));

    let recorded = reqs.lock().unwrap().clone();
    assert!(recorded.iter().all(|r| {
        r.headers.get("x-auth-token").map(String::as_str) == Some("tok-cinder")
    }));
}

#[tokio::test]
async fn http_store_streams_with_headers_and_preserves_ssrf_guard() {
    let (base_url, reqs) = spawn_mock_server(move |req| {
        if req.target == "/redirect-meta" {
            return MockResp::status(302, "Found", b"")
                .with_header("Location", "http://metadata.google.internal./computeMetadata/v1/");
        }
        MockResp::ok(b"remote-image-bytes".to_vec())
    })
    .await;

    let public_guard = HttpStore::new_with_options("http-strict", false).unwrap();
    assert!(public_guard
        .get_stream_with_headers(&format!("{base_url}/img"), &[("X-Auth-Token", "t1")])
        .await
        .is_err());
    assert!(public_guard
        .get_stream_with_headers("http://metadata.google.internal./v1", &[])
        .await
        .is_err());

    let local_ok = HttpStore::new_with_options("http-local", true).unwrap();
    let (mut rx, len) = local_ok
        .get_stream_with_headers(&format!("{base_url}/v2/images/1/file"), &[("X-Auth-Token", "tok-dl")])
        .await
        .unwrap();
    assert_eq!(len, Some(18));
    let mut data = Vec::new();
    while let Some(chunk) = rx.recv().await {
        data.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(data, b"remote-image-bytes");

    let recorded = reqs.lock().unwrap().clone();
    assert_eq!(
        recorded[0].headers.get("x-auth-token").map(String::as_str),
        Some("tok-dl")
    );

    // Redirect to trailing-dot metadata host must be blocked even with allow_private=true
    let err = local_ok
        .get_stream_with_headers(&format!("{base_url}/redirect-meta"), &[])
        .await
        .expect_err("redirect to metadata host must be blocked");
    assert!(matches!(err, StoreError::Invalid(_)));
}
