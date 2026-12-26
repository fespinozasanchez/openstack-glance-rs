use std::collections::BTreeMap;
use std::io::Write;
use std::process::Command;

use axum::http::StatusCode;
use flate2::Compression;
use flate2::write::GzEncoder;
use glance_api::{
    CompressionFormat, GlanceDownloadMeta, PropertyProtectionFormat, PropertyProtections,
    build_glance_download_urls, compute_injected_metadata, decompress_staged_file,
    decompress_staged_file_with_bins, detect_compression_magic, exceeds_size_cap,
    is_import_plugin_enabled, normalize_service_interface, prefetch_glance_download_meta,
    resolve_glance_endpoint, should_ignore_injection_for_roles, validate_glance_download_meta,
};
use glance_auth::{KeystoneHttpValidator, StaticTokenValidator};
use glance_policy::{PolicyContext, PolicyEnforcer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn unique_tmp_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "glance_import_plugins_{label}_{}_{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn gzip_bytes(input: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    enc.write_all(input).expect("gzip write");
    enc.finish().expect("gzip finish")
}

fn compress_with_cli(bin: &str, input: &[u8]) -> Vec<u8> {
    let mut child = Command::new(bin)
        .arg("-c")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn compressor");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(input)
        .expect("write stdin");
    let out = child.wait_with_output().expect("wait compressor");
    assert!(out.status.success(), "{bin} compression failed");
    out.stdout
}

fn policy_ctx(roles: &[&str]) -> PolicyContext {
    PolicyContext {
        user_id: "u1".to_string(),
        project_id: "p1".to_string(),
        roles: roles.iter().map(|s| (*s).to_string()).collect(),
        is_admin: roles.contains(&"admin"),
        system_scope: None,
    }
}

#[test]
fn magic_byte_detection_identifies_gzip_bzip2_xz_and_plain() {
    assert_eq!(
        detect_compression_magic(&[0x1f, 0x8b, 0x08, 0x00]),
        CompressionFormat::Gzip
    );
    assert_eq!(
        detect_compression_magic(&[0x42, 0x5a, 0x68, 0x39]),
        CompressionFormat::Bzip2
    );
    assert_eq!(
        detect_compression_magic(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00]),
        CompressionFormat::Xz
    );
    assert_eq!(
        detect_compression_magic(&[0x51, 0x46, 0x49, 0xfb]),
        CompressionFormat::None
    );
    // Truncated headers must NOT false-match
    assert_eq!(detect_compression_magic(&[0x1f]), CompressionFormat::None);
    assert_eq!(
        detect_compression_magic(&[0x42, 0x5a]),
        CompressionFormat::None
    );
    assert_eq!(
        detect_compression_magic(&[0xfd, 0x37, 0x7a, 0x58, 0x5a]),
        CompressionFormat::None
    );
    assert_eq!(detect_compression_magic(&[]), CompressionFormat::None);

    assert!(!exceeds_size_cap(100, 0));
    assert!(!exceeds_size_cap(100, 100));
    assert!(exceeds_size_cap(101, 100));

    assert_eq!(CompressionFormat::None.as_str(), "none");
    assert_eq!(CompressionFormat::Gzip.as_str(), "gzip");
    assert_eq!(CompressionFormat::Bzip2.as_str(), "bzip2");
    assert_eq!(CompressionFormat::Xz.as_str(), "xz");
}

#[tokio::test]
async fn gzip_decompress_roundtrip_zip_bomb_cap_and_error_cleanup() {
    let dir = unique_tmp_dir("gzip");

    // Round-trip valid gzip
    let payload = b"hello glance decompression payload!".repeat(64);
    let gz_path = dir.join("img.gz");
    std::fs::write(&gz_path, gzip_bytes(&payload)).unwrap();
    let res = decompress_staged_file(&gz_path, 1024 * 1024, Some("bare"))
        .await
        .expect("gzip decompress ok");
    assert!(res.decompressed);
    assert_eq!(res.format, CompressionFormat::Gzip);
    assert_eq!(res.output_size, payload.len() as u64);
    assert_eq!(std::fs::read(&gz_path).unwrap(), payload);
    assert!(!dir.join("img.gz.uc").exists());

    // Zip-bomb test: 2 MiB of zeros compresses tiny, MUST be blocked at 4 KiB cap!
    let bomb_raw = vec![0u8; 2 * 1024 * 1024];
    let bomb_gz = gzip_bytes(&bomb_raw);
    assert!(
        bomb_gz.len() < 4096,
        "compressed zip-bomb should be smaller than cap"
    );
    let bomb_path = dir.join("bomb.gz");
    std::fs::write(&bomb_path, &bomb_gz).unwrap();
    let err = decompress_staged_file(&bomb_path, 4096, Some("bare"))
        .await
        .expect_err("zip-bomb must be rejected");
    assert_eq!(err.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(!dir.join("bomb.gz.uc").exists(), "temp file must be deleted");

    // container_format=compressed skips decompression (upstream parity)
    let skip_path = dir.join("keep.gz");
    std::fs::write(&skip_path, &bomb_gz).unwrap();
    let skipped = decompress_staged_file(&skip_path, 16, Some("compressed"))
        .await
        .expect("compressed container skipped");
    assert!(!skipped.decompressed);
    assert_eq!(skipped.format, CompressionFormat::None);

    // Corrupted gzip fails cleanly and deletes temp file
    let bad_path = dir.join("corrupt.gz");
    std::fs::write(&bad_path, b"\x1f\x8b\x08\x00not-valid-deflate-data").unwrap();
    let bad_err = decompress_staged_file(&bad_path, 1024 * 1024, Some("bare"))
        .await
        .expect_err("corrupt gzip fails");
    assert_eq!(bad_err.status, StatusCode::BAD_REQUEST);
    assert!(!dir.join("corrupt.gz.uc").exists());

    // Uncompressed passthrough leaves file untouched
    let plain_path = dir.join("plain.raw");
    std::fs::write(&plain_path, b"raw-disk-bytes").unwrap();
    let plain_res = decompress_staged_file(&plain_path, 1024, Some("bare"))
        .await
        .expect("plain passthrough");
    assert!(!plain_res.decompressed);
    assert_eq!(std::fs::read(&plain_path).unwrap(), b"raw-disk-bytes");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bzip2_and_xz_decompress_roundtrip_zip_bomb_cap_and_missing_binary() {
    let dir = unique_tmp_dir("bz_xz");
    let sample = b"glance-rs bzip2 and xz streaming test! ".repeat(128);
    let bomb = vec![0u8; 512 * 1024];

    // bzip2 round-trip + zip-bomb cap
    let bz_path = dir.join("img.bz2");
    std::fs::write(&bz_path, compress_with_cli("bzip2", &sample)).unwrap();
    let bz_res = decompress_staged_file(&bz_path, 1024 * 1024, Some("bare"))
        .await
        .expect("bzip2 decompress ok");
    assert!(bz_res.decompressed);
    assert_eq!(bz_res.format, CompressionFormat::Bzip2);
    assert_eq!(std::fs::read(&bz_path).unwrap(), sample);
    assert!(!dir.join("img.bz2.uc").exists());

    let bz_bomb = dir.join("bomb.bz2");
    std::fs::write(&bz_bomb, compress_with_cli("bzip2", &bomb)).unwrap();
    let bz_err = decompress_staged_file(&bz_bomb, 2048, Some("bare"))
        .await
        .expect_err("bzip2 zip-bomb rejected");
    assert_eq!(bz_err.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(!dir.join("bomb.bz2.uc").exists());

    // xz round-trip + zip-bomb cap
    let xz_path = dir.join("img.xz");
    std::fs::write(&xz_path, compress_with_cli("xz", &sample)).unwrap();
    let xz_res = decompress_staged_file(&xz_path, 1024 * 1024, Some("bare"))
        .await
        .expect("xz decompress ok");
    assert!(xz_res.decompressed);
    assert_eq!(xz_res.format, CompressionFormat::Xz);
    assert_eq!(std::fs::read(&xz_path).unwrap(), sample);
    assert!(!dir.join("img.xz.uc").exists());

    let xz_bomb = dir.join("bomb.xz");
    std::fs::write(&xz_bomb, compress_with_cli("xz", &bomb)).unwrap();
    let xz_err = decompress_staged_file(&xz_bomb, 2048, Some("bare"))
        .await
        .expect_err("xz zip-bomb rejected");
    assert_eq!(xz_err.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(!dir.join("bomb.xz.uc").exists());

    // Missing binary returns 503 Service Unavailable
    let miss_path = dir.join("miss.xz");
    std::fs::write(&miss_path, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x01]).unwrap();
    let miss_err = decompress_staged_file_with_bins(
        &miss_path,
        1024,
        Some("bare"),
        "nonexistent-bzip2-bin",
        "nonexistent-xz-bin",
    )
    .await
    .expect_err("missing xz bin returns 503");
    assert_eq!(miss_err.status, StatusCode::SERVICE_UNAVAILABLE);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inject_metadata_respects_roles_reserved_keys_length_and_property_protections() {
    let enabled = vec![
        "image_decompression".to_string(),
        "INJECT_IMAGE_METADATA".to_string(),
    ];
    assert!(is_import_plugin_enabled(&enabled, "image_decompression"));
    assert!(is_import_plugin_enabled(&enabled, "inject_image_metadata"));
    assert!(!is_import_plugin_enabled(&enabled, "no_op"));

    assert!(should_ignore_injection_for_roles(
        &["member".to_string(), "Admin".to_string()],
        &["admin".to_string()]
    ));
    assert!(!should_ignore_injection_for_roles(
        &["member".to_string()],
        &["admin".to_string()]
    ));

    let ini = r#"
[^hw_.*]
create = member
read = @
update = admin
delete = !

[^allowed_.*]
create = member
read = @
update = member
delete = !

[^secret_.*]
create = admin
read = admin
update = admin
delete = admin
"#;
    let pp = PropertyProtections::from_ini(ini, PropertyProtectionFormat::Roles).unwrap();
    let policy = PolicyEnforcer::new();
    let member_ctx = policy_ctx(&["member"]);

    let mut existing = BTreeMap::new();
    existing.insert("hw_existing".to_string(), "old".to_string());

    let long_key = "a".repeat(256);
    let max_ok_key = format!("allowed_{}", "x".repeat(247)); // total 255
    assert_eq!(max_ok_key.len(), 255);

    let mut inject = BTreeMap::new();
    inject.insert("hw_cpu_arch".to_string(), "x86_64".to_string()); // Create allowed
    inject.insert("hw_existing".to_string(), "new".to_string()); // Update denied for member
    inject.insert("secret_flag".to_string(), "1".to_string()); // Create denied for member
    inject.insert("unmatched_key".to_string(), "v".to_string()); // Fail-closed denied
    inject.insert("os_glance_import".to_string(), "bad".to_string()); // Reserved skipped
    inject.insert("os_glance.stage".to_string(), "bad".to_string()); // Reserved skipped
    inject.insert(long_key.clone(), "too-long".to_string()); // >255 skipped
    inject.insert(max_ok_key.clone(), "exact".to_string()); // 255 allowed

    let res = compute_injected_metadata(
        &existing,
        &inject,
        &member_ctx.roles,
        &["admin".to_string()],
        &pp,
        &member_ctx,
        &policy,
    );
    assert!(!res.skipped_by_role);
    assert_eq!(res.to_apply.len(), 2);
    assert_eq!(
        res.to_apply.get("hw_cpu_arch").map(String::as_str),
        Some("x86_64")
    );
    assert_eq!(
        res.to_apply.get(&max_ok_key).map(String::as_str),
        Some("exact")
    );
    assert_eq!(res.skipped_reserved.len(), 2);
    assert_eq!(res.skipped_invalid, vec![long_key]);
    assert!(res.skipped_protected.contains(&"hw_existing".to_string()));
    assert!(res.skipped_protected.contains(&"secret_flag".to_string()));
    assert!(res.skipped_protected.contains(&"unmatched_key".to_string()));

    // Ignored role skips everything
    let admin_ctx = policy_ctx(&["admin"]);
    let skipped = compute_injected_metadata(
        &existing,
        &inject,
        &admin_ctx.roles,
        &["admin".to_string()],
        &pp,
        &admin_ctx,
        &policy,
    );
    assert!(skipped.skipped_by_role);
    assert!(skipped.to_apply.is_empty());
}

#[tokio::test]
async fn glance_download_resolves_catalog_prefetches_meta_and_enforces_ssrf() {
    assert_eq!(normalize_service_interface(None), "public");
    assert_eq!(normalize_service_interface(Some("internalURL")), "internal");
    assert_eq!(normalize_service_interface(Some("admin")), "admin");
    assert_eq!(normalize_service_interface(Some("publicURL")), "public");

    // SSRF guard on metadata and file URLs
    let (m, f) = build_glance_download_urls("https://glance.example.invalid/", "img-1", false)
        .expect("public url ok");
    assert_eq!(m, "https://glance.example.invalid/v2/images/img-1");
    assert_eq!(f, "https://glance.example.invalid/v2/images/img-1/file");
    assert!(
        build_glance_download_urls("http://metadata.google.internal.", "img-1", true).is_err()
    );
    assert!(build_glance_download_urls("http://127.0.0.1:9292", "img-1", false).is_err());

    // Static metadata validation checks
    assert!(
        validate_glance_download_meta(
            &GlanceDownloadMeta {
                status: "active".to_string(),
                size: Some(100),
            },
            100
        )
        .is_ok()
    );
    let not_active = validate_glance_download_meta(
        &GlanceDownloadMeta {
            status: "queued".to_string(),
            size: Some(10),
        },
        100,
    )
    .expect_err("queued must fail");
    assert_eq!(not_active.status, StatusCode::CONFLICT);
    let too_big = validate_glance_download_meta(
        &GlanceDownloadMeta {
            status: "active".to_string(),
            size: Some(101),
        },
        100,
    )
    .expect_err("oversized must fail");
    assert_eq!(too_big.status, StatusCode::PAYLOAD_TOO_LARGE);
    // image_size_cap == 0 means unlimited
    assert!(
        validate_glance_download_meta(
            &GlanceDownloadMeta {
                status: "active".to_string(),
                size: Some(u64::MAX),
            },
            0,
        )
        .is_ok()
    );

    // Mock Keystone + mock Glance metadata server
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let base_for_srv = base.clone();

    let server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            let path = first_line.split_whitespace().nth(1).unwrap_or("/");
            let has_auth_hdr = req
                .lines()
                .any(|l| l.to_ascii_lowercase().starts_with("x-auth-token:"));

            let (status, extra_hdr, body) = match path {
                "/v3/auth/tokens" => (
                    "200 OK",
                    String::new(),
                    r#"{"token":{"user":{"id":"u1"},"roles":[{"name":"member"}],"catalog":[{"type":"image","endpoints":[{"interface":"public","region_id":"RegionTwo","url":"http://127.0.0.1:9292"}]}]}}"#.to_string(),
                ),
                "/v2/images/active-ok" => (
                    "200 OK",
                    String::new(),
                    r#"{"id":"active-ok","status":"active","size":512}"#.to_string(),
                ),
                "/v2/images/check-no-token" => {
                    if has_auth_hdr {
                        (
                            "400 Bad Request",
                            String::new(),
                            r#"{"message":"unexpected empty X-Auth-Token header"}"#.to_string(),
                        )
                    } else {
                        (
                            "200 OK",
                            String::new(),
                            r#"{"id":"check-no-token","status":"active","size":12}"#.to_string(),
                        )
                    }
                }
                "/v2/images/check-has-token" => {
                    if req.to_ascii_lowercase().contains("x-auth-token: tok") {
                        (
                            "200 OK",
                            String::new(),
                            r#"{"id":"check-has-token","status":"active","size":12}"#.to_string(),
                        )
                    } else {
                        (
                            "401 Unauthorized",
                            String::new(),
                            r#"{"message":"missing token"}"#.to_string(),
                        )
                    }
                }
                "/v2/images/hop-6" => (
                    "302 Found",
                    format!("Location: {base_for_srv}/v2/images/hop-5\r\n"),
                    String::new(),
                ),
                "/v2/images/hop-5" => (
                    "302 Found",
                    format!("Location: {base_for_srv}/v2/images/hop-4\r\n"),
                    String::new(),
                ),
                "/v2/images/hop-4" => (
                    "302 Found",
                    format!("Location: {base_for_srv}/v2/images/hop-3\r\n"),
                    String::new(),
                ),
                "/v2/images/hop-3" => (
                    "302 Found",
                    format!("Location: {base_for_srv}/v2/images/hop-2\r\n"),
                    String::new(),
                ),
                "/v2/images/hop-2" => (
                    "302 Found",
                    format!("Location: {base_for_srv}/v2/images/hop-1\r\n"),
                    String::new(),
                ),
                "/v2/images/hop-1" => (
                    "302 Found",
                    format!("Location: {base_for_srv}/v2/images/active-ok\r\n"),
                    String::new(),
                ),
                "/v2/images/queued-bad" => (
                    "200 OK",
                    String::new(),
                    r#"{"id":"queued-bad","status":"queued","size":10}"#.to_string(),
                ),
                "/v2/images/huge-bad" => (
                    "200 OK",
                    String::new(),
                    r#"{"id":"huge-bad","status":"active","size":999999}"#.to_string(),
                ),
                "/v2/images/missing" => (
                    "404 Not Found",
                    String::new(),
                    r#"{"message":"not found"}"#.to_string(),
                ),
                "/v2/images/redir-meta" => (
                    "302 Found",
                    "Location: http://metadata.google.internal./secret\r\n".to_string(),
                    String::new(),
                ),
                "/v2/images/redir-ok" => (
                    "302 Found",
                    format!("Location: {base_for_srv}/v2/images/active-ok\r\n"),
                    String::new(),
                ),
                "/v2/images/bad-json" => ("200 OK", String::new(), "not-json".to_string()),
                "/v2/images/unauth" => ("401 Unauthorized", String::new(), String::new()),
                "/v2/images/forbid" => ("403 Forbidden", String::new(), String::new()),
                _ => ("500 Internal Server Error", String::new(), String::new()),
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\n{extra_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    // Dynamic catalog lookup fallback when region not in region_endpoints
    let ks = KeystoneHttpValidator::new(&base, None, 60).unwrap();
    let mut static_map = BTreeMap::new();
    static_map.insert(
        "RegionOne".to_string(),
        "https://static.example.invalid:9292/".to_string(),
    );

    // Static map takes precedence without calling Keystone
    let empty_ks = StaticTokenValidator::new();
    assert_eq!(
        resolve_glance_endpoint(&static_map, "RegionOne", None, "tok", &empty_ks)
            .await
            .unwrap(),
        "https://static.example.invalid:9292"
    );
    // Empty region rejected
    assert!(
        resolve_glance_endpoint(&static_map, "  ", None, "tok", &ks)
            .await
            .is_err()
    );
    // Dynamic lookup resolves RegionTwo
    assert_eq!(
        resolve_glance_endpoint(&static_map, "RegionTwo", Some("public"), "tok", &ks)
            .await
            .unwrap(),
        "http://127.0.0.1:9292"
    );
    // Missing region returns error
    assert!(
        resolve_glance_endpoint(&static_map, "RegionNope", None, "tok", &ks)
            .await
            .is_err()
    );

    // Metadata pre-fetch checks
    let client = glance_api::glance_download::build_no_redirect_client().unwrap();
    let ok_meta = prefetch_glance_download_meta(
        &client,
        &format!("{base}/v2/images/active-ok"),
        "tok",
        true,
        1024,
    )
    .await
    .expect("active metadata ok");
    assert_eq!(ok_meta.status, "active");
    assert_eq!(ok_meta.size, Some(512));

    // Redirect to allowed target succeeds
    let redir_ok = prefetch_glance_download_meta(
        &client,
        &format!("{base}/v2/images/redir-ok"),
        "tok",
        true,
        1024,
    )
    .await
    .expect("redirect to valid target ok");
    assert_eq!(redir_ok.size, Some(512));

    // Empty caller token must NOT send X-Auth-Token header; non-empty MUST send it
    let no_tok = prefetch_glance_download_meta(
        &client,
        &format!("{base}/v2/images/check-no-token"),
        "",
        true,
        1024,
    )
    .await
    .expect("empty token omits header");
    assert_eq!(no_tok.size, Some(12));
    let with_tok = prefetch_glance_download_meta(
        &client,
        &format!("{base}/v2/images/check-has-token"),
        "tok",
        true,
        1024,
    )
    .await
    .expect("non-empty token sends header");
    assert_eq!(with_tok.size, Some(12));

    // Exactly 5 redirects succeeds; 6 redirects fails cleanly
    let hop5 = prefetch_glance_download_meta(
        &client,
        &format!("{base}/v2/images/hop-5"),
        "tok",
        true,
        1024,
    )
    .await
    .expect("5 redirects allowed");
    assert_eq!(hop5.size, Some(512));
    let hop6_err = prefetch_glance_download_meta(
        &client,
        &format!("{base}/v2/images/hop-6"),
        "tok",
        true,
        1024,
    )
    .await
    .expect_err("6 redirects rejected");
    assert!(
        hop6_err.explanation.to_ascii_lowercase().contains("redirect"),
        "unexpected error: {}",
        hop6_err.explanation
    );

    // Redirect to metadata host MUST be blocked by SSRF guard (not followed by reqwest!)
    let redir_meta_err = prefetch_glance_download_meta(
        &client,
        &format!("{base}/v2/images/redir-meta"),
        "tok",
        true,
        1024,
    )
    .await
    .expect_err("redirect to metadata host must be blocked");
    assert_eq!(redir_meta_err.status, StatusCode::BAD_REQUEST);
    assert!(
        redir_meta_err.explanation.contains("SSRF"),
        "must fail in SSRF guard before following redirect, got: {}",
        redir_meta_err.explanation
    );

    // Status & size cap errors
    assert_eq!(
        prefetch_glance_download_meta(
            &client,
            &format!("{base}/v2/images/queued-bad"),
            "tok",
            true,
            1024,
        )
        .await
        .unwrap_err()
        .status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        prefetch_glance_download_meta(
            &client,
            &format!("{base}/v2/images/huge-bad"),
            "tok",
            true,
            1024,
        )
        .await
        .unwrap_err()
        .status,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        prefetch_glance_download_meta(
            &client,
            &format!("{base}/v2/images/missing"),
            "tok",
            true,
            1024,
        )
        .await
        .unwrap_err()
        .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        prefetch_glance_download_meta(
            &client,
            &format!("{base}/v2/images/unauth"),
            "tok",
            true,
            1024,
        )
        .await
        .unwrap_err()
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        prefetch_glance_download_meta(
            &client,
            &format!("{base}/v2/images/forbid"),
            "tok",
            true,
            1024,
        )
        .await
        .unwrap_err()
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        prefetch_glance_download_meta(
            &client,
            &format!("{base}/v2/images/bad-json"),
            "tok",
            true,
            1024,
        )
        .await
        .unwrap_err()
        .status,
        StatusCode::BAD_GATEWAY
    );
    assert_eq!(
        prefetch_glance_download_meta(
            &client,
            &format!("{base}/v2/images/server-err"),
            "tok",
            true,
            1024,
        )
        .await
        .unwrap_err()
        .status,
        StatusCode::BAD_GATEWAY
    );
    // Loopback blocked when allow_private=false
    assert!(
        prefetch_glance_download_meta(
            &client,
            &format!("{base}/v2/images/active-ok"),
            "tok",
            false,
            1024,
        )
        .await
        .is_err()
    );

    server.abort();
}
