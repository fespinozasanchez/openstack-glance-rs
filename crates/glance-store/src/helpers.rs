//! Pure helper functions for S3 SigV4/multipart XML, Swift SLO/Keystone auth,
//! and HTTP URI handling.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::StoreError;

/// Static Large Object (SLO) segment descriptor expected by Swift's
/// `?multipart-manifest=put` endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwiftSloSegment {
    /// Absolute container-prefixed path, e.g. `"/glance_segments/img-1/00000001"`.
    pub path: String,
    /// Hex MD5 ETag of the uploaded segment.
    pub etag: String,
    /// Byte length of the uploaded segment.
    pub size_bytes: u64,
}

/// Percent-encode a string according to RFC 3986 unreserved characters
/// (as required by AWS Signature Version 4 canonical query strings).
pub fn percent_encode_rfc3986(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(hex_upper(byte >> 4));
            out.push(hex_upper(byte & 0x0f));
        }
    }
    out
}

fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => '0',
    }
}

/// Canonicalize an HTTP query string for AWS Signature Version 4 signing.
///
/// Sorts parameters by `(encoded_key, encoded_value)` and emits `key=` for
/// valueless flags (e.g. `uploads` -> `uploads=`).
pub fn canonicalize_s3_query(query: &str) -> String {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = trimmed
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_encode_rfc3986(k), percent_encode_rfc3986(v))
        })
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Extract `<UploadId>...</UploadId>` from an S3 `InitiateMultipartUpload` XML response.
pub fn parse_initiate_multipart_upload_id(xml: &str) -> Result<String, StoreError> {
    let open = "<UploadId>";
    let close = "</UploadId>";
    let start = xml.find(open).ok_or_else(|| {
        StoreError::Io("S3 InitiateMultipartUpload response missing <UploadId>".into())
    })? + open.len();
    let rest = &xml[start..];
    let end = rest.find(close).ok_or_else(|| {
        StoreError::Io("S3 InitiateMultipartUpload response missing </UploadId>".into())
    })?;
    let id = rest[..end].trim();
    if id.is_empty() {
        return Err(StoreError::Io(
            "S3 InitiateMultipartUpload returned empty <UploadId>".into(),
        ));
    }
    Ok(id.to_string())
}

/// Build an S3 `CompleteMultipartUpload` XML document from `(part_number, etag)` pairs.
pub fn build_complete_multipart_xml(parts: &[(u32, String)]) -> String {
    let mut xml = String::from("<CompleteMultipartUpload>");
    for (part_num, etag) in parts {
        let trimmed = etag.trim();
        let quoted = if trimmed.starts_with('"') && trimmed.ends_with('"') {
            trimmed.to_string()
        } else {
            format!("\"{trimmed}\"")
        };
        xml.push_str(&format!(
            "<Part><PartNumber>{part_num}</PartNumber><ETag>{quoted}</ETag></Part>"
        ));
    }
    xml.push_str("</CompleteMultipartUpload>");
    xml
}

/// Serialize a Swift SLO manifest JSON array.
pub fn build_slo_manifest_json(segments: &[SwiftSloSegment]) -> Result<String, StoreError> {
    serde_json::to_string(segments)
        .map_err(|e| StoreError::Io(format!("failed to serialize Swift SLO manifest: {e}")))
}

/// Parse segment object paths from a Swift SLO manifest JSON array.
pub fn parse_slo_manifest_paths(json: &str) -> Result<Vec<String>, StoreError> {
    let segments: Vec<SwiftSloSegment> = serde_json::from_str(json)
        .map_err(|e| StoreError::Io(format!("invalid Swift SLO manifest JSON: {e}")))?;
    Ok(segments.into_iter().map(|s| s.path).collect())
}

/// Check whether an `X-Static-Large-Object` header value indicates a Swift SLO object.
pub fn is_slo_header(value: Option<&str>) -> bool {
    value
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"))
        .unwrap_or(false)
}

/// Parse a Swift credential user string of the form `"project:user"` or `"user"`.
pub fn parse_swift_user(user: &str) -> (Option<String>, String) {
    match user.split_once(':') {
        Some((proj, username)) if !proj.trim().is_empty() && !username.trim().is_empty() => {
            (Some(proj.trim().to_string()), username.trim().to_string())
        }
        _ => (None, user.trim().to_string()),
    }
}

/// Extract an `object-store` service endpoint URL from a Keystone v3 token response body.
pub fn parse_keystone_object_store_endpoint(body: &Value, interface: &str) -> Option<String> {
    let catalog = body
        .get("token")
        .and_then(|t| t.get("catalog"))
        .and_then(Value::as_array)?;
    for service in catalog {
        if service.get("type").and_then(Value::as_str) != Some("object-store") {
            continue;
        }
        let Some(endpoints) = service.get("endpoints").and_then(Value::as_array) else {
            continue;
        };
        if let Some(url) = endpoints.iter().find_map(|ep| {
            if ep.get("interface").and_then(Value::as_str) == Some(interface) {
                ep.get("url")
                    .and_then(Value::as_str)
                    .map(|u| u.trim_end_matches('/').to_string())
            } else {
                None
            }
        }) {
            return Some(url);
        }
        if let Some(url) = endpoints.iter().find_map(|ep| {
            ep.get("url")
                .and_then(Value::as_str)
                .map(|u| u.trim_end_matches('/').to_string())
        }) {
            return Some(url);
        }
    }
    None
}
