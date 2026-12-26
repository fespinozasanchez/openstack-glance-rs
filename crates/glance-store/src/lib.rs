pub mod helpers;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use md5::{Digest as _, Md5};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{RwLock, mpsc};

pub use helpers::{
    SwiftSloSegment, build_complete_multipart_xml, build_slo_manifest_json, canonicalize_s3_query,
    is_slo_header, parse_initiate_multipart_upload_id, parse_keystone_object_store_endpoint,
    parse_slo_manifest_paths, parse_swift_user, percent_encode_rfc3986,
};

/// Bounded chunk size for streaming image reads (1 MiB).
pub const STREAM_CHUNK_SIZE: usize = 1024 * 1024;
/// Bounded channel depth for streaming backpressure (4 MiB in flight max).
pub const STREAM_CHANNEL_CAPACITY: usize = 4;
/// Maximum pre-multipart/pre-SLO buffer when stream length is unknown (64 MiB).
const MAX_SINGLE_PART_BUFFER: u64 = 64 * 1024 * 1024;

/// Number of bytes in 1 GiB (used to convert Cinder volume sizes).
const BYTES_PER_GIB: u64 = 1_073_741_824;
/// Default AWS region for S3 Signature Version 4 signing.
pub const DEFAULT_S3_REGION: &str = "us-east-1";
/// Default S3 multipart threshold (100 MiB).
pub const DEFAULT_S3_LARGE_OBJECT_SIZE: u64 = 100 * 1024 * 1024;
/// Default S3 multipart chunk size (10 MiB).
pub const DEFAULT_S3_LARGE_OBJECT_CHUNK_SIZE: u64 = 10 * 1024 * 1024;
/// Default Swift SLO threshold (5 GiB).
pub const DEFAULT_SWIFT_LARGE_OBJECT_SIZE: u64 = 5 * 1024 * 1024 * 1024;
/// Default Swift SLO segment size (200 MiB).
pub const DEFAULT_SWIFT_LARGE_OBJECT_CHUNK_SIZE: u64 = 200 * 1024 * 1024;

fn build_http_client(ca_file: Option<&str>) -> Result<reqwest::Client, StoreError> {
    let mut builder = reqwest::Client::builder();
    if let Some(path) = ca_file.filter(|s| !s.trim().is_empty()) {
        let pem = std::fs::read(path)
            .map_err(|e| StoreError::Io(format!("failed to read CA file '{path}': {e}")))?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .map_err(|e| StoreError::Invalid(format!("invalid PEM CA file '{path}': {e}")))?;
        builder = builder.add_root_certificate(cert);
    }
    builder
        .build()
        .map_err(|e| StoreError::Io(format!("failed to build HTTP client: {e}")))
}

/// Pure-`sha2` RFC 2104 HMAC-SHA256 implementation.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..digest.len()].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_hash);
    out
}

/// Compute AWS Signature Version 4 (`AWS4-HMAC-SHA256`) headers for an S3 request.
///
/// `amz_date` must be formatted as `YYYYMMDDTHHMMSSZ` (e.g. `20261224T000000Z`).
#[allow(clippy::too_many_arguments)]
pub fn sign_s3_v4_headers(
    method: &str,
    host: &str,
    canonical_uri: &str,
    query: &str,
    payload: &[u8],
    access_key: &str,
    secret_key: &str,
    region: &str,
    amz_date: &str,
) -> Vec<(String, String)> {
    let date_stamp = if amz_date.len() >= 8 {
        &amz_date[..8]
    } else {
        amz_date
    };
    let payload_hash = hex::encode(Sha256::digest(payload));
    let canonical_headers = format!(
        "host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let canonical_request_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));

    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let k_secret = format!("AWS4{secret_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    vec![
        ("host".to_string(), host.to_string()),
        ("x-amz-date".to_string(), amz_date.to_string()),
        ("x-amz-content-sha256".to_string(), payload_hash),
        ("Authorization".to_string(), authorization),
    ]
}

fn split_endpoint_host_path_query(url: &str) -> (String, String, String) {
    let without_scheme = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(url);
    let (host_and_path, raw_query) = match without_scheme.split_once('?') {
        Some((hp, q)) => (hp, q),
        None => (without_scheme, ""),
    };
    let (host, path) = match host_and_path.find('/') {
        Some(idx) => (
            host_and_path[..idx].to_string(),
            host_and_path[idx..].to_string(),
        ),
        None => (host_and_path.to_string(), "/".to_string()),
    };
    (host, path, canonicalize_s3_query(raw_query))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredObject {
    pub uri: String,
    pub size: u64,
    pub checksum_md5: String,
    pub os_hash_algo: String,
    pub os_hash_value: String,
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("object not found: {0}")]
    NotFound(String),
    #[error("operation unsupported: {0}")]
    Unsupported(String),
    #[error("invalid store request: {0}")]
    Invalid(String),
    #[error("store I/O error: {0}")]
    Io(String),
}

#[async_trait]
pub trait ImageStore: Send + Sync {
    fn name(&self) -> &str;
    fn store_type(&self) -> &str;
    async fn put(
        &self,
        image_id: &str,
        data: Bytes,
        hash_algo: &str,
    ) -> Result<StoredObject, StoreError>;
    async fn get(&self, uri: &str) -> Result<Bytes, StoreError>;
    async fn delete(&self, uri: &str) -> Result<(), StoreError>;
    async fn get_size(&self, uri: &str) -> Result<u64, StoreError>;

    /// Stream image bytes into the store with bounded memory.
    ///
    /// Drivers handling multi-GB images (`file`, `rbd`) override this to stream
    /// directly to disk or subprocess stdin while hashing incrementally.
    async fn put_stream(
        &self,
        image_id: &str,
        mut rx: mpsc::Receiver<Result<Bytes, StoreError>>,
        size_hint: Option<u64>,
        max_size: u64,
        hash_algo: &str,
    ) -> Result<StoredObject, StoreError> {
        let mut buf = match size_hint {
            Some(hint) if hint <= max_size && hint <= 64 * 1024 * 1024 => {
                Vec::with_capacity(hint as usize)
            }
            _ => Vec::new(),
        };
        while let Some(chunk) = rx.recv().await {
            let chunk = chunk?;
            let new_len = (buf.len() as u64).saturating_add(chunk.len() as u64);
            if new_len > max_size {
                return Err(StoreError::Invalid(format!(
                    "uploaded image exceeds configured image_size_cap ({max_size} bytes)"
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        self.put(image_id, Bytes::from(buf), hash_algo).await
    }

    /// Stream image bytes out of the store with bounded memory.
    ///
    /// Returns `(chunk_receiver, optional_content_length)`.
    async fn get_stream(
        &self,
        uri: &str,
    ) -> Result<(mpsc::Receiver<Result<Bytes, StoreError>>, Option<u64>), StoreError> {
        let data = self.get(uri).await?;
        let len = data.len() as u64;
        let (tx, rx) = mpsc::channel(1);
        let _ = tx.send(Ok(data)).await;
        Ok((rx, Some(len)))
    }

    /// Stream a byte range `[offset, offset + length)` out of the store.
    ///
    /// Stores supporting random seeks (e.g. `FileStore`) override this to avoid
    /// reading skipped prefix bytes. The default implementation filters `get_stream`.
    async fn get_range_stream(
        &self,
        uri: &str,
        offset: u64,
        length: Option<u64>,
    ) -> Result<(mpsc::Receiver<Result<Bytes, StoreError>>, Option<u64>), StoreError> {
        let (mut src_rx, total_hint) = self.get_stream(uri).await?;
        let range_len = match (total_hint, length) {
            (_, Some(len)) => Some(len),
            (Some(total), None) => Some(total.saturating_sub(offset)),
            (None, None) => None,
        };
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        tokio::spawn(async move {
            let mut to_skip = offset;
            let mut remaining = length;
            while let Some(item) = src_rx.recv().await {
                let mut chunk = match item {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        break;
                    }
                };
                if to_skip > 0 {
                    let len = chunk.len() as u64;
                    if len <= to_skip {
                        to_skip -= len;
                        continue;
                    }
                    chunk = chunk.slice(to_skip as usize..);
                    to_skip = 0;
                }
                if let Some(rem) = remaining.as_mut() {
                    if *rem == 0 {
                        break;
                    }
                    let take = (chunk.len() as u64).min(*rem) as usize;
                    chunk = chunk.slice(..take);
                    *rem -= take as u64;
                }
                if !chunk.is_empty() && tx.send(Ok(chunk)).await.is_err() {
                    break;
                }
                if remaining == Some(0) {
                    break;
                }
            }
        });
        Ok((rx, range_len))
    }
}

/// Incremental single-pass MD5 + multihash hasher for streaming uploads.
pub struct StreamingHasher {
    md5: Md5,
    algo: &'static str,
    sha1: Option<Sha1>,
    sha256: Option<Sha256>,
    sha384: Option<Sha384>,
    sha512: Option<Sha512>,
    size: u64,
}

impl StreamingHasher {
    pub fn new(algo: &str) -> Self {
        let normalized = algo.trim().to_ascii_lowercase();
        let (algo_used, sha1, sha256, sha384, sha512) = match normalized.as_str() {
            "sha1" => ("sha1", Some(Sha1::new()), None, None, None),
            "sha256" => ("sha256", None, Some(Sha256::new()), None, None),
            "sha384" => ("sha384", None, None, Some(Sha384::new()), None),
            "md5" => ("md5", None, None, None, None),
            _ => ("sha512", None, None, None, Some(Sha512::new())),
        };
        Self {
            md5: Md5::new(),
            algo: algo_used,
            sha1,
            sha256,
            sha384,
            sha512,
            size: 0,
        }
    }

    pub fn update(&mut self, chunk: &[u8]) {
        self.md5.update(chunk);
        if let Some(h) = &mut self.sha1 {
            h.update(chunk);
        }
        if let Some(h) = &mut self.sha256 {
            h.update(chunk);
        }
        if let Some(h) = &mut self.sha384 {
            h.update(chunk);
        }
        if let Some(h) = &mut self.sha512 {
            h.update(chunk);
        }
        self.size = self.size.saturating_add(chunk.len() as u64);
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    /// Returns `(size, md5_hex, algo_used, hash_hex)`.
    pub fn finalize(self) -> (u64, String, String, String) {
        let md5_hex = hex::encode(self.md5.finalize());
        let hash_hex = if let Some(h) = self.sha1 {
            hex::encode(h.finalize())
        } else if let Some(h) = self.sha256 {
            hex::encode(h.finalize())
        } else if let Some(h) = self.sha384 {
            hex::encode(h.finalize())
        } else if let Some(h) = self.sha512 {
            hex::encode(h.finalize())
        } else {
            md5_hex.clone()
        };
        (self.size, md5_hex, self.algo.to_string(), hash_hex)
    }
}

/// Computes MD5 and the requested multihash digest for image data.
///
/// Returns `(md5_hex, algo_used, hash_hex)`.
/// Supported `algo` values: `"sha512"`, `"sha384"`, `"sha256"`, `"sha1"`, `"md5"`.
/// Unrecognized algorithms default to `"sha512"`.
pub fn compute_hashes(data: &[u8], algo: &str) -> (String, String, String) {
    let md5_hex = hex::encode(Md5::digest(data));
    let normalized = algo.trim().to_ascii_lowercase();
    let (algo_used, hash_hex) = match normalized.as_str() {
        "sha1" => ("sha1", hex::encode(Sha1::digest(data))),
        "sha256" => ("sha256", hex::encode(Sha256::digest(data))),
        "sha384" => ("sha384", hex::encode(Sha384::digest(data))),
        "md5" => ("md5", md5_hex.clone()),
        _ => ("sha512", hex::encode(Sha512::digest(data))),
    };
    (md5_hex, algo_used.to_string(), hash_hex)
}

/// Validates an image identifier to prevent path traversal and CLI injection.
pub fn validate_image_id(image_id: &str) -> Result<(), StoreError> {
    if image_id.is_empty() {
        return Err(StoreError::Invalid("image_id must not be empty".into()));
    }
    if image_id.contains('/')
        || image_id.contains('\\')
        || image_id.contains("..")
        || image_id.contains('\0')
        || image_id.starts_with('-')
    {
        return Err(StoreError::Invalid(format!(
            "invalid image_id '{image_id}': disallowed path or control characters"
        )));
    }
    if image_id
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(StoreError::Invalid(format!(
            "invalid image_id '{image_id}': whitespace or control characters not allowed"
        )));
    }
    Ok(())
}

/// Local filesystem image store (`file://`).
pub struct FileStore {
    name: String,
    datadir: PathBuf,
}

impl FileStore {
    pub fn new(name: impl Into<String>, datadir: impl Into<PathBuf>) -> Self {
        Self {
            name: name.into(),
            datadir: datadir.into(),
        }
    }

    pub fn datadir(&self) -> &Path {
        &self.datadir
    }

    pub fn uri_for(&self, image_id: &str) -> String {
        format!("file://{}/{}", self.datadir.display(), image_id)
    }

    fn resolve_uri(&self, uri: &str) -> Result<PathBuf, StoreError> {
        let raw_path = uri
            .strip_prefix("file://")
            .ok_or_else(|| StoreError::Invalid(format!("expected file:// URI, got '{uri}'")))?;
        let path = PathBuf::from(raw_path);
        for comp in path.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(StoreError::Invalid(format!(
                    "path traversal rejected in URI '{uri}'"
                )));
            }
        }
        let base = self.datadir.canonicalize().unwrap_or_else(|_| self.datadir.clone());
        let candidate = if path.is_absolute() {
            path
        } else {
            base.join(path)
        };
        let resolved = candidate.canonicalize().unwrap_or(candidate);
        if !resolved.starts_with(&base) {
            return Err(StoreError::Invalid(format!(
                "URI '{uri}' resolves outside store datadir"
            )));
        }
        Ok(resolved)
    }
}

#[async_trait]
impl ImageStore for FileStore {
    fn name(&self) -> &str {
        &self.name
    }

    fn store_type(&self) -> &str {
        "file"
    }

    async fn put(
        &self,
        image_id: &str,
        data: Bytes,
        hash_algo: &str,
    ) -> Result<StoredObject, StoreError> {
        validate_image_id(image_id)?;
        tokio::fs::create_dir_all(&self.datadir)
            .await
            .map_err(|e| StoreError::Io(format!("failed to create datadir: {e}")))?;

        let (checksum_md5, os_hash_algo, os_hash_value) = compute_hashes(&data, hash_algo);
        let size = data.len() as u64;
        let dest = self.datadir.join(image_id);
        let tmp = self.datadir.join(format!(".{image_id}.tmp"));

        tokio::fs::write(&tmp, &data)
            .await
            .map_err(|e| StoreError::Io(format!("failed to write temp image file: {e}")))?;
        tokio::fs::rename(&tmp, &dest)
            .await
            .map_err(|e| StoreError::Io(format!("failed to finalize image file: {e}")))?;

        Ok(StoredObject {
            uri: self.uri_for(image_id),
            size,
            checksum_md5,
            os_hash_algo,
            os_hash_value,
        })
    }

    async fn get(&self, uri: &str) -> Result<Bytes, StoreError> {
        let path = self.resolve_uri(uri)?;
        let data = tokio::fs::read(&path).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                StoreError::NotFound(uri.to_string())
            } else {
                StoreError::Io(format!("failed to read '{uri}': {e}"))
            }
        })?;
        Ok(Bytes::from(data))
    }

    async fn delete(&self, uri: &str) -> Result<(), StoreError> {
        let path = self.resolve_uri(uri)?;
        tokio::fs::remove_file(&path).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                StoreError::NotFound(uri.to_string())
            } else {
                StoreError::Io(format!("failed to delete '{uri}': {e}"))
            }
        })
    }

    async fn get_size(&self, uri: &str) -> Result<u64, StoreError> {
        let path = self.resolve_uri(uri)?;
        let meta = tokio::fs::metadata(&path).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                StoreError::NotFound(uri.to_string())
            } else {
                StoreError::Io(format!("failed to stat '{uri}': {e}"))
            }
        })?;
        Ok(meta.len())
    }

    async fn put_stream(
        &self,
        image_id: &str,
        mut rx: mpsc::Receiver<Result<Bytes, StoreError>>,
        _size_hint: Option<u64>,
        max_size: u64,
        hash_algo: &str,
    ) -> Result<StoredObject, StoreError> {
        validate_image_id(image_id)?;
        tokio::fs::create_dir_all(&self.datadir)
            .await
            .map_err(|e| StoreError::Io(format!("failed to create datadir: {e}")))?;

        let dest = self.datadir.join(image_id);
        let tmp = self.datadir.join(format!(".{image_id}.tmp"));
        let mut file = tokio::fs::File::create(&tmp)
            .await
            .map_err(|e| StoreError::Io(format!("failed to create temp image file: {e}")))?;

        let mut hasher = StreamingHasher::new(hash_algo);
        while let Some(chunk) = rx.recv().await {
            let chunk = match chunk {
                Ok(c) => c,
                Err(e) => {
                    let _ = tokio::fs::remove_file(&tmp).await;
                    return Err(e);
                }
            };
            if hasher.size().saturating_add(chunk.len() as u64) > max_size {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(StoreError::Invalid(format!(
                    "uploaded image exceeds configured image_size_cap ({max_size} bytes)"
                )));
            }
            if let Err(e) = file.write_all(&chunk).await {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(StoreError::Io(format!(
                    "failed to write temp image file: {e}"
                )));
            }
            hasher.update(&chunk);
        }

        if let Err(e) = file.flush().await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(StoreError::Io(format!(
                "failed to flush temp image file: {e}"
            )));
        }
        drop(file);

        tokio::fs::rename(&tmp, &dest)
            .await
            .map_err(|e| StoreError::Io(format!("failed to finalize image file: {e}")))?;

        let (size, checksum_md5, os_hash_algo, os_hash_value) = hasher.finalize();
        Ok(StoredObject {
            uri: self.uri_for(image_id),
            size,
            checksum_md5,
            os_hash_algo,
            os_hash_value,
        })
    }

    async fn get_stream(
        &self,
        uri: &str,
    ) -> Result<(mpsc::Receiver<Result<Bytes, StoreError>>, Option<u64>), StoreError> {
        let path = self.resolve_uri(uri)?;
        let meta = tokio::fs::metadata(&path).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                StoreError::NotFound(uri.to_string())
            } else {
                StoreError::Io(format!("failed to stat '{uri}': {e}"))
            }
        })?;
        let mut file = tokio::fs::File::open(&path).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                StoreError::NotFound(uri.to_string())
            } else {
                StoreError::Io(format!("failed to open '{uri}': {e}"))
            }
        })?;
        let uri_owned = uri.to_string();
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        tokio::spawn(async move {
            let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
            loop {
                match file.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.send(Ok(Bytes::copy_from_slice(&buf[..n]))).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx
                            .send(Err(StoreError::Io(format!(
                                "failed to read '{uri_owned}': {e}"
                            ))))
                            .await;
                        break;
                    }
                }
            }
        });
        Ok((rx, Some(meta.len())))
    }

    async fn get_range_stream(
        &self,
        uri: &str,
        offset: u64,
        length: Option<u64>,
    ) -> Result<(mpsc::Receiver<Result<Bytes, StoreError>>, Option<u64>), StoreError> {
        let path = self.resolve_uri(uri)?;
        let meta = tokio::fs::metadata(&path).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                StoreError::NotFound(uri.to_string())
            } else {
                StoreError::Io(format!("failed to stat '{uri}': {e}"))
            }
        })?;
        let total = meta.len();
        let range_len = match length {
            Some(len) => len.min(total.saturating_sub(offset)),
            None => total.saturating_sub(offset),
        };
        let mut file = tokio::fs::File::open(&path).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                StoreError::NotFound(uri.to_string())
            } else {
                StoreError::Io(format!("failed to open '{uri}': {e}"))
            }
        })?;
        if offset > 0 {
            file.seek(std::io::SeekFrom::Start(offset))
                .await
                .map_err(|e| StoreError::Io(format!("failed to seek '{uri}': {e}")))?;
        }
        let uri_owned = uri.to_string();
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        tokio::spawn(async move {
            let mut remaining = range_len;
            let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
            while remaining > 0 {
                let want = (remaining as usize).min(buf.len());
                match file.read(&mut buf[..want]).await {
                    Ok(0) => break,
                    Ok(n) => {
                        remaining -= n as u64;
                        if tx.send(Ok(Bytes::copy_from_slice(&buf[..n]))).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx
                            .send(Err(StoreError::Io(format!(
                                "failed to read '{uri_owned}': {e}"
                            ))))
                            .await;
                        break;
                    }
                }
            }
        });
        Ok((rx, Some(range_len)))
    }
}

/// Checks whether an IP address is a link-local, metadata, unspecified, loopback, or private address.
fn is_blocked_ip(ip: IpAddr, allow_private: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_metadata = o[0] == 169 && o[1] == 254;
            let is_unspecified = v4.is_unspecified();
            let is_multicast = v4.is_multicast();
            let is_loopback = v4.is_loopback();
            let is_private = v4.is_private() || (o[0] == 100 && (64..=127).contains(&o[1]));
            is_metadata
                || is_unspecified
                || is_multicast
                || (!allow_private && (is_loopback || is_private))
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_ip(IpAddr::V4(mapped), allow_private);
            }
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
            let is_unspecified = v6.is_unspecified();
            let is_multicast = v6.is_multicast();
            let is_loopback = v6.is_loopback();
            is_link_local
                || is_unspecified
                || is_multicast
                || (!allow_private && (is_loopback || is_unique_local))
        }
    }
}

/// Validates an HTTP/HTTPS URI against scheme allowlist and SSRF targets.
pub fn validate_http_uri_ssrf(uri: &str, allow_private: bool) -> Result<reqwest::Url, StoreError> {
    let url = reqwest::Url::parse(uri)
        .map_err(|e| StoreError::Invalid(format!("invalid HTTP URI '{uri}': {e}")))?;
    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(StoreError::Invalid(format!(
                "expected http:// or https:// URI, got scheme '{other}'"
            )));
        }
    }
    let host = url
        .host_str()
        .ok_or_else(|| StoreError::Invalid(format!("HTTP URI '{uri}' is missing host")))?;
    let host_lower = host
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host_lower == "metadata.google.internal" || host_lower == "metadata" {
        return Err(StoreError::Invalid(format!(
            "SSRF guard rejected metadata host '{host}'"
        )));
    }
    if !allow_private && (host_lower == "localhost" || host_lower.ends_with(".localhost")) {
        return Err(StoreError::Invalid(format!(
            "SSRF guard rejected loopback host '{host}'"
        )));
    }
    if let Ok(ip) = host_lower.parse::<IpAddr>() {
        if is_blocked_ip(ip, allow_private) {
            return Err(StoreError::Invalid(format!(
                "SSRF guard rejected disallowed IP '{ip}'"
            )));
        }
    } else if host_lower.parse::<Ipv4Addr>().is_err()
        && let Some(stripped) = host_lower.strip_prefix("0x")
        && let Ok(num) = u32::from_str_radix(stripped, 16)
    {
        let ip = IpAddr::V4(Ipv4Addr::from(num));
        if is_blocked_ip(ip, allow_private) {
            return Err(StoreError::Invalid(format!(
                "SSRF guard rejected obfuscated IP '{host}'"
            )));
        }
    }
    Ok(url)
}

/// Read-only HTTP/HTTPS image store with streaming reads and SSRF guard.
pub struct HttpStore {
    name: String,
    client: reqwest::Client,
    allow_private: bool,
}

impl HttpStore {
    pub fn new(name: impl Into<String>) -> Result<Self, StoreError> {
        Self::new_with_options(name, false)
    }

    pub fn new_with_options(name: impl Into<String>, allow_private: bool) -> Result<Self, StoreError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| StoreError::Io(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            name: name.into(),
            client,
            allow_private,
        })
    }

    pub fn with_client(name: impl Into<String>, client: reqwest::Client) -> Self {
        Self {
            name: name.into(),
            client,
            allow_private: false,
        }
    }

    pub fn validate_http_uri(&self, uri: &str) -> Result<reqwest::Url, StoreError> {
        validate_http_uri_ssrf(uri, self.allow_private)
    }

    /// Stream an HTTP/HTTPS resource with optional extra request headers
    /// while enforcing the SSRF guard on the initial URL and every redirect.
    pub async fn get_stream_with_headers(
        &self,
        uri: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<(mpsc::Receiver<Result<Bytes, StoreError>>, Option<u64>), StoreError> {
        let mut current = self.validate_http_uri(uri)?;
        let mut redirects = 0u8;
        let resp = loop {
            let mut req = self.client.get(current.clone());
            for (k, v) in extra_headers {
                req = req.header(*k, *v);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| StoreError::Io(format!("HTTP GET failed for '{current}': {e}")))?;
            if resp.status().is_redirection() {
                redirects += 1;
                if redirects > 5 {
                    return Err(StoreError::Invalid(format!(
                        "too many redirects fetching '{uri}'"
                    )));
                }
                let loc = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        StoreError::Io(format!("redirect missing Location header for '{current}'"))
                    })?;
                let next_url = current.join(loc).map_err(|e| {
                    StoreError::Invalid(format!("invalid redirect URL '{loc}': {e}"))
                })?;
                current = self.validate_http_uri(next_url.as_str())?;
                continue;
            }
            break resp;
        };

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(StoreError::NotFound(uri.to_string()));
        }
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "HTTP GET returned {} for '{uri}'",
                resp.status()
            )));
        }

        let size_hint = resp
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());

        let uri_owned = uri.to_string();
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        tokio::spawn(async move {
            let mut resp = resp;
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        if !chunk.is_empty() && tx.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        let _ = tx
                            .send(Err(StoreError::Io(format!(
                                "failed reading HTTP stream for '{uri_owned}': {e}"
                            ))))
                            .await;
                        break;
                    }
                }
            }
        });
        Ok((rx, size_hint))
    }
}

#[async_trait]
impl ImageStore for HttpStore {
    fn name(&self) -> &str {
        &self.name
    }

    fn store_type(&self) -> &str {
        "http"
    }

    async fn put(
        &self,
        _image_id: &str,
        _data: Bytes,
        _hash_algo: &str,
    ) -> Result<StoredObject, StoreError> {
        Err(StoreError::Unsupported(
            "http store is read-only and does not support put".into(),
        ))
    }

    async fn get(&self, uri: &str) -> Result<Bytes, StoreError> {
        let (mut rx, _size) = self.get_stream(uri).await?;
        let mut out = Vec::new();
        while let Some(chunk) = rx.recv().await {
            out.extend_from_slice(&chunk?);
        }
        Ok(Bytes::from(out))
    }

    async fn get_stream(
        &self,
        uri: &str,
    ) -> Result<(mpsc::Receiver<Result<Bytes, StoreError>>, Option<u64>), StoreError> {
        self.get_stream_with_headers(uri, &[]).await
    }

    async fn delete(&self, _uri: &str) -> Result<(), StoreError> {
        Err(StoreError::Unsupported(
            "http store is read-only and does not support delete".into(),
        ))
    }

    async fn get_size(&self, uri: &str) -> Result<u64, StoreError> {
        let url = self.validate_http_uri(uri)?;
        let resp = self
            .client
            .head(url)
            .send()
            .await
            .map_err(|e| StoreError::Io(format!("HTTP HEAD failed for '{uri}': {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(StoreError::NotFound(uri.to_string()));
        }
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "HTTP HEAD returned {} for '{uri}'",
                resp.status()
            )));
        }
        resp.headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| StoreError::Invalid(format!("missing Content-Length for '{uri}'")))
    }
}

/// In-memory image store for tests and staging fallback.
pub struct MemoryStore {
    name: String,
    objects: Arc<RwLock<HashMap<String, Bytes>>>,
}

impl MemoryStore {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            objects: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn uri_for(&self, image_id: &str) -> String {
        format!("memory://{}/{}", self.name, image_id)
    }

    pub async fn len(&self) -> usize {
        self.objects.read().await.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.objects.read().await.is_empty()
    }
}

#[async_trait]
impl ImageStore for MemoryStore {
    fn name(&self) -> &str {
        &self.name
    }

    fn store_type(&self) -> &str {
        "memory"
    }

    async fn put(
        &self,
        image_id: &str,
        data: Bytes,
        hash_algo: &str,
    ) -> Result<StoredObject, StoreError> {
        validate_image_id(image_id)?;
        let (checksum_md5, os_hash_algo, os_hash_value) = compute_hashes(&data, hash_algo);
        let size = data.len() as u64;
        let uri = self.uri_for(image_id);
        self.objects.write().await.insert(uri.clone(), data);
        Ok(StoredObject {
            uri,
            size,
            checksum_md5,
            os_hash_algo,
            os_hash_value,
        })
    }

    async fn get(&self, uri: &str) -> Result<Bytes, StoreError> {
        self.objects
            .read()
            .await
            .get(uri)
            .cloned()
            .ok_or_else(|| StoreError::NotFound(uri.to_string()))
    }

    async fn delete(&self, uri: &str) -> Result<(), StoreError> {
        self.objects
            .write()
            .await
            .remove(uri)
            .map(|_| ())
            .ok_or_else(|| StoreError::NotFound(uri.to_string()))
    }

    async fn get_size(&self, uri: &str) -> Result<u64, StoreError> {
        self.objects
            .read()
            .await
            .get(uri)
            .map(|b| b.len() as u64)
            .ok_or_else(|| StoreError::NotFound(uri.to_string()))
    }
}

/// Ceph RBD image store backed by the `rbd` CLI binary.
///
/// Gracefully returns `StoreError::Unsupported` when the `rbd` binary is not installed.
pub struct RbdCliStore {
    name: String,
    pool: String,
    user: Option<String>,
    ceph_conf: Option<PathBuf>,
    rbd_bin: String,
}

impl RbdCliStore {
    pub fn new(
        name: impl Into<String>,
        pool: impl Into<String>,
        user: Option<String>,
        ceph_conf: Option<PathBuf>,
    ) -> Self {
        Self {
            name: name.into(),
            pool: pool.into(),
            user,
            ceph_conf,
            rbd_bin: "rbd".to_string(),
        }
    }

    pub fn with_binary(mut self, rbd_bin: impl Into<String>) -> Self {
        self.rbd_bin = rbd_bin.into();
        self
    }

    fn base_command(&self) -> Command {
        let mut cmd = Command::new(&self.rbd_bin);
        if let Some(conf) = &self.ceph_conf {
            cmd.arg("--conf").arg(conf);
        }
        if let Some(user) = &self.user {
            cmd.arg("--id").arg(user);
        }
        cmd
    }

    fn map_spawn_err(&self, err: std::io::Error) -> StoreError {
        if err.kind() == std::io::ErrorKind::NotFound {
            StoreError::Unsupported(format!(
                "rbd binary '{}' is not available in this environment",
                self.rbd_bin
            ))
        } else {
            StoreError::Io(format!("failed to execute '{}': {err}", self.rbd_bin))
        }
    }

    fn parse_image_spec(&self, uri: &str) -> Result<String, StoreError> {
        let rest = uri
            .strip_prefix("rbd://")
            .ok_or_else(|| StoreError::Invalid(format!("expected rbd:// URI, got '{uri}'")))?;
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        let (pool, image) = match parts.as_slice() {
            [pool, image] => (*pool, *image),
            [_fsid, pool, image] | [_fsid, pool, image, _] => (*pool, *image),
            _ => {
                return Err(StoreError::Invalid(format!(
                    "unrecognized rbd URI format: '{uri}'"
                )));
            }
        };
        validate_image_id(pool)?;
        validate_image_id(image)?;
        Ok(format!("{pool}/{image}"))
    }
}

#[async_trait]
impl ImageStore for RbdCliStore {
    fn name(&self) -> &str {
        &self.name
    }

    fn store_type(&self) -> &str {
        "rbd"
    }

    async fn put(
        &self,
        image_id: &str,
        data: Bytes,
        hash_algo: &str,
    ) -> Result<StoredObject, StoreError> {
        validate_image_id(&self.pool)?;
        validate_image_id(image_id)?;

        let spec = format!("{}/{}", self.pool, image_id);
        let mut child = self
            .base_command()
            .args(["import", "--image-format", "2", "-", &spec])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| self.map_spawn_err(e))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(&data)
                .await
                .map_err(|e| StoreError::Io(format!("failed to stream data to rbd: {e}")))?;
        }

        let output = child
            .wait_with_output()
            .await
            .map_err(|e| StoreError::Io(format!("rbd import failed: {e}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(StoreError::Io(format!("rbd import failed: {stderr}")));
        }

        let (checksum_md5, os_hash_algo, os_hash_value) = compute_hashes(&data, hash_algo);
        Ok(StoredObject {
            uri: format!("rbd://{spec}"),
            size: data.len() as u64,
            checksum_md5,
            os_hash_algo,
            os_hash_value,
        })
    }

    async fn get(&self, uri: &str) -> Result<Bytes, StoreError> {
        let spec = self.parse_image_spec(uri)?;
        let output = self
            .base_command()
            .args(["export", &spec, "-"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .map_err(|e| self.map_spawn_err(e))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("No such file") || stderr.contains("not found") {
                return Err(StoreError::NotFound(uri.to_string()));
            }
            return Err(StoreError::Io(format!("rbd export failed: {stderr}")));
        }
        Ok(Bytes::from(output.stdout))
    }

    async fn delete(&self, uri: &str) -> Result<(), StoreError> {
        let spec = self.parse_image_spec(uri)?;
        let output = self
            .base_command()
            .args(["rm", &spec])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .map_err(|e| self.map_spawn_err(e))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("No such file") || stderr.contains("not found") {
                return Err(StoreError::NotFound(uri.to_string()));
            }
            return Err(StoreError::Io(format!("rbd rm failed: {stderr}")));
        }
        Ok(())
    }

    async fn get_size(&self, uri: &str) -> Result<u64, StoreError> {
        let spec = self.parse_image_spec(uri)?;
        let output = self
            .base_command()
            .args(["info", "--format", "json", &spec])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .map_err(|e| self.map_spawn_err(e))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("No such file") || stderr.contains("not found") {
                return Err(StoreError::NotFound(uri.to_string()));
            }
            return Err(StoreError::Io(format!("rbd info failed: {stderr}")));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        // Lightweight extraction of integer "size" field without adding serde_json dep
        if let Some(pos) = stdout.find("\"size\"") {
            let after = &stdout[pos + 6..];
            if let Some(colon) = after.find(':') {
                let digits: String = after[colon + 1..]
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(size) = digits.parse::<u64>() {
                    return Ok(size);
                }
            }
        }
        Err(StoreError::Io(format!(
            "could not parse size from rbd info output for '{uri}'"
        )))
    }

    async fn put_stream(
        &self,
        image_id: &str,
        mut rx: mpsc::Receiver<Result<Bytes, StoreError>>,
        _size_hint: Option<u64>,
        max_size: u64,
        hash_algo: &str,
    ) -> Result<StoredObject, StoreError> {
        validate_image_id(&self.pool)?;
        validate_image_id(image_id)?;

        let spec = format!("{}/{}", self.pool, image_id);
        let uri = format!("rbd://{spec}");
        let mut child = self
            .base_command()
            .args(["import", "--image-format", "2", "-", &spec])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| self.map_spawn_err(e))?;

        let mut hasher = StreamingHasher::new(hash_algo);
        let mut stream_err: Option<StoreError> = None;

        if let Some(mut stdin) = child.stdin.take() {
            while let Some(chunk) = rx.recv().await {
                let chunk = match chunk {
                    Ok(c) => c,
                    Err(e) => {
                        stream_err = Some(e);
                        break;
                    }
                };
                if hasher.size().saturating_add(chunk.len() as u64) > max_size {
                    stream_err = Some(StoreError::Invalid(format!(
                        "uploaded image exceeds configured image_size_cap ({max_size} bytes)"
                    )));
                    break;
                }
                if let Err(e) = stdin.write_all(&chunk).await {
                    stream_err = Some(StoreError::Io(format!(
                        "failed to stream data to rbd: {e}"
                    )));
                    break;
                }
                hasher.update(&chunk);
            }
            let _ = stdin.shutdown().await;
            drop(stdin);
        }

        if let Some(err) = stream_err {
            let _ = child.kill().await;
            let _ = child.wait().await;
            let _ = self.delete(&uri).await;
            return Err(err);
        }

        let output = child
            .wait_with_output()
            .await
            .map_err(|e| StoreError::Io(format!("rbd import failed: {e}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let _ = self.delete(&uri).await;
            return Err(StoreError::Io(format!("rbd import failed: {stderr}")));
        }

        let (size, checksum_md5, os_hash_algo, os_hash_value) = hasher.finalize();
        Ok(StoredObject {
            uri,
            size,
            checksum_md5,
            os_hash_algo,
            os_hash_value,
        })
    }

    async fn get_stream(
        &self,
        uri: &str,
    ) -> Result<(mpsc::Receiver<Result<Bytes, StoreError>>, Option<u64>), StoreError> {
        let spec = self.parse_image_spec(uri)?;
        let size_hint = self.get_size(uri).await.ok();

        let mut child = self
            .base_command()
            .args(["export", &spec, "-"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| self.map_spawn_err(e))?;

        let Some(mut stdout) = child.stdout.take() else {
            let _ = child.kill().await;
            return Err(StoreError::Io("rbd export stdout pipe unavailable".into()));
        };

        let uri_owned = uri.to_string();
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        tokio::spawn(async move {
            let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
            let mut client_closed = false;
            loop {
                match stdout.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.send(Ok(Bytes::copy_from_slice(&buf[..n]))).await.is_err() {
                            client_closed = true;
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx
                            .send(Err(StoreError::Io(format!(
                                "rbd export read failed for '{uri_owned}': {e}"
                            ))))
                            .await;
                        client_closed = true;
                        break;
                    }
                }
            }
            if client_closed {
                let _ = child.kill().await;
            }
            let _ = child.wait().await;
        });

        Ok((rx, size_hint))
    }
}

/// OpenStack Cinder block-volume image store (`cinder://`).
pub struct CinderStore {
    name: String,
    pub cinder_endpoint: Option<String>,
    pub cinder_volume_type: Option<String>,
    pub cinder_use_multipath: bool,
    pub cinder_catalog_info: Option<String>,
    pub ca_file: Option<String>,
    auth_token: Option<String>,
    client: reqwest::Client,
}

impl CinderStore {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: impl Into<String>,
        cinder_endpoint: Option<String>,
        cinder_volume_type: Option<String>,
        cinder_use_multipath: bool,
        cinder_catalog_info: Option<String>,
        ca_file: Option<String>,
        auth_token: Option<String>,
    ) -> Result<Self, StoreError> {
        let client = build_http_client(ca_file.as_deref())?;
        Ok(Self {
            name: name.into(),
            cinder_endpoint: cinder_endpoint.map(|s| s.trim_end_matches('/').to_string()),
            cinder_volume_type,
            cinder_use_multipath,
            cinder_catalog_info,
            ca_file,
            auth_token,
            client,
        })
    }

    pub fn with_client(mut self, client: reqwest::Client) -> Self {
        self.client = client;
        self
    }

    /// Parse `cinder://<volume_id>` or `cinder://<store_id>/<volume_id>` URIs.
    pub fn parse_uri(uri: &str) -> Result<String, StoreError> {
        let rest = uri
            .strip_prefix("cinder://")
            .ok_or_else(|| StoreError::Invalid(format!("expected cinder:// URI, got '{uri}'")))?;
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        let volume_id = match parts.as_slice() {
            [vol_id] => *vol_id,
            [store_id, vol_id] => {
                validate_image_id(store_id)?;
                *vol_id
            }
            _ => {
                return Err(StoreError::Invalid(format!(
                    "unrecognized cinder URI format: '{uri}'"
                )));
            }
        };
        validate_image_id(volume_id)?;
        Ok(volume_id.to_string())
    }

    fn require_endpoint(&self) -> Result<&str, StoreError> {
        self.cinder_endpoint
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                StoreError::Unsupported(
                    "cinder_endpoint is not configured for cinder store".into(),
                )
            })
    }

    /// Retrieve raw Cinder v3 volume metadata JSON (`GET /volumes/{id}`).
    pub async fn get_volume(&self, uri: &str) -> Result<serde_json::Value, StoreError> {
        let vol_id = Self::parse_uri(uri)?;
        let endpoint = self.require_endpoint()?;
        let url = format!("{endpoint}/volumes/{vol_id}");
        let mut req = self.client.get(&url);
        if let Some(token) = &self.auth_token {
            req = req.header("X-Auth-Token", token);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| StoreError::Io(format!("cinder GET volume failed for '{uri}': {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(StoreError::NotFound(uri.to_string()));
        }
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "cinder GET volume returned {} for '{uri}'",
                resp.status()
            )));
        }
        resp.json()
            .await
            .map_err(|e| StoreError::Io(format!("invalid cinder JSON for '{uri}': {e}")))
    }

    /// Create a Cinder v3 volume via `POST /volumes`, returning its new volume ID.
    pub async fn create_volume(
        &self,
        name: &str,
        size_gib: u64,
        volume_type: Option<&str>,
    ) -> Result<String, StoreError> {
        let endpoint = self.require_endpoint()?;
        let url = format!("{endpoint}/volumes");
        let mut vol = serde_json::json!({
            "name": name,
            "size": size_gib.max(1),
        });
        if let Some(vt) = volume_type.or(self.cinder_volume_type.as_deref()) {
            vol["volume_type"] = serde_json::Value::String(vt.to_string());
        }
        let mut req = self
            .client
            .post(&url)
            .json(&serde_json::json!({ "volume": vol }));
        if let Some(token) = &self.auth_token {
            req = req.header("X-Auth-Token", token);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| StoreError::Io(format!("cinder POST /volumes failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "cinder POST /volumes returned {}",
                resp.status()
            )));
        }
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| StoreError::Io(format!("invalid cinder create JSON: {e}")))?;
        body.get("volume")
            .and_then(|v| v.get("id"))
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| StoreError::Io("missing volume.id in cinder create response".into()))
    }

    /// Extend a Cinder v3 volume (`POST /volumes/{id}/action` `os-extend`).
    pub async fn extend_volume(&self, uri: &str, new_size_gib: u64) -> Result<(), StoreError> {
        let vol_id = Self::parse_uri(uri)?;
        let endpoint = self.require_endpoint()?;
        let url = format!("{endpoint}/volumes/{vol_id}/action");
        let mut req = self
            .client
            .post(&url)
            .json(&serde_json::json!({ "os-extend": { "new_size": new_size_gib.max(1) } }));
        if let Some(token) = &self.auth_token {
            req = req.header("X-Auth-Token", token);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| StoreError::Io(format!("cinder extend failed for '{uri}': {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(StoreError::NotFound(uri.to_string()));
        }
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "cinder extend returned {} for '{uri}'",
                resp.status()
            )));
        }
        Ok(())
    }
}

#[async_trait]
impl ImageStore for CinderStore {
    fn name(&self) -> &str {
        &self.name
    }

    fn store_type(&self) -> &str {
        "cinder"
    }

    async fn put(
        &self,
        image_id: &str,
        _data: Bytes,
        _hash_algo: &str,
    ) -> Result<StoredObject, StoreError> {
        validate_image_id(image_id)?;
        let _ = self.require_endpoint()?;
        // Upstream glance_store attaches the Cinder volume to the host via os-brick
        // (iSCSI/FC/RBD/multipath) and writes raw block data directly to the device node.
        Err(StoreError::Unsupported(
            "cinder store block data-plane put requires host os-brick volume attachment".into(),
        ))
    }

    async fn get(&self, uri: &str) -> Result<Bytes, StoreError> {
        let _vol_id = Self::parse_uri(uri)?;
        let _ = self.require_endpoint()?;
        Err(StoreError::Unsupported(
            "cinder store block data-plane get requires host os-brick volume attachment".into(),
        ))
    }

    async fn delete(&self, uri: &str) -> Result<(), StoreError> {
        let vol_id = Self::parse_uri(uri)?;
        let endpoint = self.require_endpoint()?;
        let url = format!("{endpoint}/volumes/{vol_id}");
        let mut req = self.client.delete(&url);
        if let Some(token) = &self.auth_token {
            req = req.header("X-Auth-Token", token);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| StoreError::Io(format!("cinder DELETE failed for '{uri}': {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(StoreError::NotFound(uri.to_string()));
        }
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "cinder DELETE returned {} for '{uri}'",
                resp.status()
            )));
        }
        Ok(())
    }

    async fn get_size(&self, uri: &str) -> Result<u64, StoreError> {
        let body = self.get_volume(uri).await?;
        let size_gib = body
            .get("volume")
            .and_then(|v| v.get("size"))
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| {
                StoreError::Io(format!("missing volume.size in cinder response for '{uri}'"))
            })?;
        Ok(size_gib.saturating_mul(BYTES_PER_GIB))
    }
}

#[derive(Debug, Clone)]
struct SwiftAuthCache {
    token: String,
    endpoint: Option<String>,
    expires_at: Option<DateTime<Utc>>,
}

/// OpenStack Swift object image store (`swift://`, `swift+http://`, `swift+https://`, `swift+config://`).
pub struct SwiftStore {
    name: String,
    pub endpoint: Option<String>,
    pub container: String,
    pub auth_address: Option<String>,
    pub user: Option<String>,
    pub key: Option<String>,
    pub multi_tenant: bool,
    pub ca_file: Option<String>,
    pub large_object_size: u64,
    pub large_object_chunk_size: u64,
    pub project_name: Option<String>,
    pub project_domain_name: String,
    pub user_domain_name: String,
    auth_token: Option<String>,
    auth_cache: Arc<RwLock<Option<SwiftAuthCache>>>,
    client: reqwest::Client,
}

impl SwiftStore {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: impl Into<String>,
        endpoint: Option<String>,
        container: impl Into<String>,
        auth_address: Option<String>,
        user: Option<String>,
        key: Option<String>,
        multi_tenant: bool,
        ca_file: Option<String>,
        auth_token: Option<String>,
    ) -> Result<Self, StoreError> {
        let client = build_http_client(ca_file.as_deref())?;
        Ok(Self {
            name: name.into(),
            endpoint: endpoint.map(|s| s.trim_end_matches('/').to_string()),
            container: container.into(),
            auth_address: auth_address.map(|s| s.trim_end_matches('/').to_string()),
            user,
            key,
            multi_tenant,
            ca_file,
            large_object_size: DEFAULT_SWIFT_LARGE_OBJECT_SIZE,
            large_object_chunk_size: DEFAULT_SWIFT_LARGE_OBJECT_CHUNK_SIZE,
            project_name: None,
            project_domain_name: "Default".to_string(),
            user_domain_name: "Default".to_string(),
            auth_token,
            auth_cache: Arc::new(RwLock::new(None)),
            client,
        })
    }

    pub fn with_client(mut self, client: reqwest::Client) -> Self {
        self.client = client;
        self
    }

    /// Configure SLO threshold and segment chunk size in bytes.
    pub fn with_large_object_config(mut self, size: u64, chunk_size: u64) -> Self {
        self.large_object_size = size.max(1);
        self.large_object_chunk_size = chunk_size.max(1);
        self
    }

    /// Configure Keystone v3 project/domain scoping for dynamic token acquisition.
    pub fn with_keystone_scope(
        mut self,
        project_name: Option<String>,
        project_domain_name: Option<String>,
        user_domain_name: Option<String>,
    ) -> Self {
        self.project_name = project_name.filter(|s| !s.trim().is_empty());
        if let Some(d) = project_domain_name.filter(|s| !s.trim().is_empty()) {
            self.project_domain_name = d;
        }
        if let Some(d) = user_domain_name.filter(|s| !s.trim().is_empty()) {
            self.user_domain_name = d;
        }
        self
    }

    /// Parse `swift://`, `swift+http://`, `swift+https://`, or `swift+config://` URIs
    /// into `(container, object_id)`.
    pub fn parse_uri(uri: &str) -> Result<(String, String), StoreError> {
        let rest = uri
            .strip_prefix("swift://")
            .or_else(|| uri.strip_prefix("swift+http://"))
            .or_else(|| uri.strip_prefix("swift+https://"))
            .or_else(|| uri.strip_prefix("swift+config://"))
            .ok_or_else(|| {
                StoreError::Invalid(format!(
                    "expected swift/swift+http/swift+https/swift+config URI, got '{uri}'"
                ))
            })?;
        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() < 2 {
            return Err(StoreError::Invalid(format!(
                "unrecognized swift URI format: '{uri}'"
            )));
        }
        if parts.contains(&"..") {
            return Err(StoreError::Invalid(format!(
                "path traversal rejected in swift URI '{uri}'"
            )));
        }
        let container = parts[parts.len() - 2];
        let object_id = parts[parts.len() - 1];
        validate_image_id(container)?;
        validate_image_id(object_id)?;
        Ok((container.to_string(), object_id.to_string()))
    }

    async fn resolve_auth_and_endpoint(&self) -> Result<(Option<String>, String), StoreError> {
        if let Some(token) = &self.auth_token {
            let endpoint = self
                .endpoint
                .clone()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    StoreError::Unsupported("swift endpoint is not configured".into())
                })?;
            return Ok((Some(token.clone()), endpoint));
        }

        // Check cached Keystone v3 token
        {
            let guard = self.auth_cache.read().await;
            if let Some(cached) = guard.as_ref() {
                let fresh = match cached.expires_at {
                    Some(exp) => exp > Utc::now() + chrono::Duration::seconds(30),
                    None => true,
                };
                if fresh {
                    let ep = self
                        .endpoint
                        .clone()
                        .or_else(|| cached.endpoint.clone())
                        .filter(|s| !s.trim().is_empty());
                    if let Some(endpoint) = ep {
                        return Ok((Some(cached.token.clone()), endpoint));
                    }
                }
            }
        }

        // Acquire Keystone v3 token if auth_address + user + key are configured
        if let (Some(auth_addr), Some(user_raw), Some(password)) = (
            self.auth_address.as_deref(),
            self.user.as_deref(),
            self.key.as_deref(),
        ) {
            let token_url = if auth_addr.ends_with("/v3") {
                format!("{auth_addr}/auth/tokens")
            } else {
                format!("{auth_addr}/v3/auth/tokens")
            };
            let (parsed_project, username) = parse_swift_user(user_raw);
            let project = self.project_name.as_deref().or(parsed_project.as_deref());
            let mut auth_body = serde_json::json!({
                "auth": {
                    "identity": {
                        "methods": ["password"],
                        "password": {
                            "user": {
                                "name": username,
                                "domain": { "name": self.user_domain_name },
                                "password": password,
                            }
                        }
                    }
                }
            });
            if let Some(proj) = project {
                auth_body["auth"]["scope"] = serde_json::json!({
                    "project": {
                        "name": proj,
                        "domain": { "name": self.project_domain_name },
                    }
                });
            }
            let resp = self
                .client
                .post(&token_url)
                .json(&auth_body)
                .send()
                .await
                .map_err(|e| {
                    StoreError::Io(format!(
                        "swift keystone auth failed for '{token_url}': {e}"
                    ))
                })?;
            if !resp.status().is_success() {
                return Err(StoreError::Io(format!(
                    "swift keystone auth returned {} for '{token_url}'",
                    resp.status()
                )));
            }
            let token = resp
                .headers()
                .get("x-subject-token")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    StoreError::Io("keystone auth response missing X-Subject-Token header".into())
                })?;
            let body: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
            let expires_at = body
                .get("token")
                .and_then(|t| t.get("expires_at"))
                .and_then(serde_json::Value::as_str)
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc));
            let catalog_ep = parse_keystone_object_store_endpoint(&body, "public");
            let endpoint = self
                .endpoint
                .clone()
                .or_else(|| catalog_ep.clone())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    StoreError::Unsupported(
                        "swift endpoint is not configured and not found in Keystone catalog".into(),
                    )
                })?;
            *self.auth_cache.write().await = Some(SwiftAuthCache {
                token: token.clone(),
                endpoint: catalog_ep,
                expires_at,
            });
            return Ok((Some(token), endpoint));
        }

        let endpoint = self
            .endpoint
            .clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| StoreError::Unsupported("swift endpoint is not configured".into()))?;
        Ok((None, endpoint))
    }

    async fn upload_single(
        &self,
        endpoint: &str,
        token: Option<&str>,
        image_id: &str,
        data: Bytes,
    ) -> Result<(), StoreError> {
        let url = format!("{endpoint}/{}/{image_id}", self.container);
        let mut req = self.client.put(&url).body(data);
        if let Some(t) = token {
            req = req.header("X-Auth-Token", t);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| StoreError::Io(format!("swift PUT failed for '{url}': {e}")))?;
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "swift PUT returned {} for '{url}'",
                resp.status()
            )));
        }
        Ok(())
    }

    async fn upload_slo_segment(
        &self,
        endpoint: &str,
        token: Option<&str>,
        image_id: &str,
        seg_num: u32,
        data: Bytes,
    ) -> Result<SwiftSloSegment, StoreError> {
        let seg_container = format!("{}_segments", self.container);
        let rel_path = format!("{seg_container}/{image_id}/{seg_num:08}");
        let url = format!("{endpoint}/{rel_path}");
        let size_bytes = data.len() as u64;
        let local_md5 = hex::encode(Md5::digest(&data));

        let mut req = self.client.put(&url).body(data);
        if let Some(t) = token {
            req = req.header("X-Auth-Token", t);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| StoreError::Io(format!("swift segment PUT failed for '{url}': {e}")))?;
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "swift segment PUT returned {} for '{url}'",
                resp.status()
            )));
        }
        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().trim_matches('"').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or(local_md5);
        Ok(SwiftSloSegment {
            path: format!("/{rel_path}"),
            etag,
            size_bytes,
        })
    }

    async fn cleanup_slo_segments(
        &self,
        endpoint: &str,
        token: Option<&str>,
        segments: &[SwiftSloSegment],
    ) {
        for seg in segments {
            let trimmed = seg.path.trim_start_matches('/');
            let url = format!("{endpoint}/{trimmed}");
            let mut req = self.client.delete(&url);
            if let Some(t) = token {
                req = req.header("X-Auth-Token", t);
            }
            if let Err(e) = req.send().await {
                tracing::warn!(url = %url, error = %e, "failed to clean up Swift SLO segment");
            }
        }
    }
}

#[async_trait]
impl ImageStore for SwiftStore {
    fn name(&self) -> &str {
        &self.name
    }

    fn store_type(&self) -> &str {
        "swift"
    }

    async fn put(
        &self,
        image_id: &str,
        data: Bytes,
        hash_algo: &str,
    ) -> Result<StoredObject, StoreError> {
        validate_image_id(image_id)?;
        validate_image_id(&self.container)?;
        let (token, endpoint) = self.resolve_auth_and_endpoint().await?;
        let (checksum_md5, os_hash_algo, os_hash_value) = compute_hashes(&data, hash_algo);
        let size = data.len() as u64;
        self.upload_single(&endpoint, token.as_deref(), image_id, data)
            .await?;
        Ok(StoredObject {
            uri: format!("swift://{}/{image_id}", self.container),
            size,
            checksum_md5,
            os_hash_algo,
            os_hash_value,
        })
    }

    async fn put_stream(
        &self,
        image_id: &str,
        mut rx: mpsc::Receiver<Result<Bytes, StoreError>>,
        size_hint: Option<u64>,
        max_size: u64,
        hash_algo: &str,
    ) -> Result<StoredObject, StoreError> {
        validate_image_id(image_id)?;
        validate_image_id(&self.container)?;
        let (token, endpoint) = self.resolve_auth_and_endpoint().await?;

        let threshold = self.large_object_size.max(1);
        let chunk_size = self.large_object_chunk_size.max(1) as usize;
        let pre_slo_cap = threshold.min(MAX_SINGLE_PART_BUFFER) as usize;
        let mut use_slo = size_hint.is_some_and(|h| h > threshold);

        let mut hasher = StreamingHasher::new(hash_algo);
        let mut buf: Vec<u8> = Vec::new();
        let mut segments: Vec<SwiftSloSegment> = Vec::new();
        let mut seg_num: u32 = 1;

        while let Some(item) = rx.recv().await {
            let chunk = match item {
                Ok(c) => c,
                Err(e) => {
                    self.cleanup_slo_segments(&endpoint, token.as_deref(), &segments)
                        .await;
                    return Err(e);
                }
            };
            if hasher.size().saturating_add(chunk.len() as u64) > max_size {
                self.cleanup_slo_segments(&endpoint, token.as_deref(), &segments)
                    .await;
                return Err(StoreError::Invalid(format!(
                    "uploaded image exceeds configured image_size_cap ({max_size} bytes)"
                )));
            }
            hasher.update(&chunk);
            buf.extend_from_slice(&chunk);

            if !use_slo && buf.len() > pre_slo_cap {
                use_slo = true;
            }
            if use_slo {
                while buf.len() >= chunk_size {
                    let seg_bytes: Vec<u8> = buf.drain(..chunk_size).collect();
                    match self
                        .upload_slo_segment(
                            &endpoint,
                            token.as_deref(),
                            image_id,
                            seg_num,
                            Bytes::from(seg_bytes),
                        )
                        .await
                    {
                        Ok(seg) => {
                            segments.push(seg);
                            seg_num += 1;
                        }
                        Err(e) => {
                            self.cleanup_slo_segments(&endpoint, token.as_deref(), &segments)
                                .await;
                            return Err(e);
                        }
                    }
                }
            }
        }

        if !use_slo {
            self.upload_single(&endpoint, token.as_deref(), image_id, Bytes::from(buf))
                .await?;
        } else {
            if !buf.is_empty() {
                match self
                    .upload_slo_segment(
                        &endpoint,
                        token.as_deref(),
                        image_id,
                        seg_num,
                        Bytes::from(buf),
                    )
                    .await
                {
                    Ok(seg) => segments.push(seg),
                    Err(e) => {
                        self.cleanup_slo_segments(&endpoint, token.as_deref(), &segments)
                            .await;
                        return Err(e);
                    }
                }
            }

            let manifest = match build_slo_manifest_json(&segments) {
                Ok(m) => m,
                Err(e) => {
                    self.cleanup_slo_segments(&endpoint, token.as_deref(), &segments)
                        .await;
                    return Err(e);
                }
            };
            let manifest_url = format!(
                "{endpoint}/{}/{image_id}?multipart-manifest=put",
                self.container
            );
            let mut req = self
                .client
                .put(&manifest_url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(manifest);
            if let Some(t) = token.as_deref() {
                req = req.header("X-Auth-Token", t);
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    self.cleanup_slo_segments(&endpoint, token.as_deref(), &segments)
                        .await;
                    return Err(StoreError::Io(format!(
                        "swift SLO manifest PUT failed for '{manifest_url}': {e}"
                    )));
                }
            };
            if !resp.status().is_success() {
                self.cleanup_slo_segments(&endpoint, token.as_deref(), &segments)
                    .await;
                return Err(StoreError::Io(format!(
                    "swift SLO manifest PUT returned {} for '{manifest_url}'",
                    resp.status()
                )));
            }
        }

        let (size, checksum_md5, os_hash_algo, os_hash_value) = hasher.finalize();
        Ok(StoredObject {
            uri: format!("swift://{}/{image_id}", self.container),
            size,
            checksum_md5,
            os_hash_algo,
            os_hash_value,
        })
    }

    async fn get(&self, uri: &str) -> Result<Bytes, StoreError> {
        let (mut rx, _) = self.get_stream(uri).await?;
        let mut out = Vec::new();
        while let Some(chunk) = rx.recv().await {
            out.extend_from_slice(&chunk?);
        }
        Ok(Bytes::from(out))
    }

    async fn get_stream(
        &self,
        uri: &str,
    ) -> Result<(mpsc::Receiver<Result<Bytes, StoreError>>, Option<u64>), StoreError> {
        let (container, object_id) = Self::parse_uri(uri)?;
        let (token, endpoint) = self.resolve_auth_and_endpoint().await?;
        let url = format!("{endpoint}/{container}/{object_id}");
        let mut req = self.client.get(&url);
        if let Some(t) = token.as_deref() {
            req = req.header("X-Auth-Token", t);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| StoreError::Io(format!("swift GET failed for '{uri}': {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(StoreError::NotFound(uri.to_string()));
        }
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "swift GET returned {} for '{uri}'",
                resp.status()
            )));
        }
        let size_hint = resp
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());

        let uri_owned = uri.to_string();
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        tokio::spawn(async move {
            let mut resp = resp;
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        if !chunk.is_empty() && tx.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        let _ = tx
                            .send(Err(StoreError::Io(format!(
                                "failed reading swift stream for '{uri_owned}': {e}"
                            ))))
                            .await;
                        break;
                    }
                }
            }
        });
        Ok((rx, size_hint))
    }

    async fn delete(&self, uri: &str) -> Result<(), StoreError> {
        let (container, object_id) = Self::parse_uri(uri)?;
        let (token, endpoint) = self.resolve_auth_and_endpoint().await?;
        let base_url = format!("{endpoint}/{container}/{object_id}");

        // Check whether the object is an SLO manifest so segments are cleaned up atomically.
        let mut head_req = self.client.head(&base_url);
        if let Some(t) = token.as_deref() {
            head_req = head_req.header("X-Auth-Token", t);
        }
        let is_slo = match head_req.send().await {
            Ok(resp) if resp.status() == reqwest::StatusCode::NOT_FOUND => {
                return Err(StoreError::NotFound(uri.to_string()));
            }
            Ok(resp) if resp.status().is_success() => is_slo_header(
                resp.headers()
                    .get("x-static-large-object")
                    .and_then(|v| v.to_str().ok()),
            ),
            _ => false,
        };

        let delete_url = if is_slo {
            format!("{base_url}?multipart-manifest=delete")
        } else {
            base_url
        };
        let mut req = self.client.delete(&delete_url);
        if let Some(t) = token.as_deref() {
            req = req.header("X-Auth-Token", t);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| StoreError::Io(format!("swift DELETE failed for '{uri}': {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(StoreError::NotFound(uri.to_string()));
        }
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "swift DELETE returned {} for '{uri}'",
                resp.status()
            )));
        }
        Ok(())
    }

    async fn get_size(&self, uri: &str) -> Result<u64, StoreError> {
        let (container, object_id) = Self::parse_uri(uri)?;
        let (token, endpoint) = self.resolve_auth_and_endpoint().await?;
        let url = format!("{endpoint}/{container}/{object_id}");
        let mut req = self.client.head(&url);
        if let Some(t) = token.as_deref() {
            req = req.header("X-Auth-Token", t);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| StoreError::Io(format!("swift HEAD failed for '{uri}': {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(StoreError::NotFound(uri.to_string()));
        }
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "swift HEAD returned {} for '{uri}'",
                resp.status()
            )));
        }
        resp.headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| StoreError::Invalid(format!("missing Content-Length for '{uri}'")))
    }
}

/// S3-compatible object image store (`s3://`, `s3+http://`, `s3+https://`) with AWS SigV4 signing.
pub struct S3Store {
    name: String,
    pub endpoint: Option<String>,
    pub bucket: String,
    pub access_key: Option<String>,
    pub secret_key: Option<String>,
    pub region: String,
    pub large_object_size: u64,
    pub large_object_chunk_size: u64,
    pub ca_file: Option<String>,
    client: reqwest::Client,
}

impl S3Store {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: impl Into<String>,
        endpoint: Option<String>,
        bucket: impl Into<String>,
        access_key: Option<String>,
        secret_key: Option<String>,
        region: Option<String>,
        large_object_size: Option<u64>,
        large_object_chunk_size: Option<u64>,
        ca_file: Option<String>,
    ) -> Result<Self, StoreError> {
        let client = build_http_client(ca_file.as_deref())?;
        Ok(Self {
            name: name.into(),
            endpoint: endpoint.map(|s| s.trim_end_matches('/').to_string()),
            bucket: bucket.into(),
            access_key,
            secret_key,
            region: region
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_S3_REGION.to_string()),
            large_object_size: large_object_size.unwrap_or(DEFAULT_S3_LARGE_OBJECT_SIZE),
            large_object_chunk_size: large_object_chunk_size
                .unwrap_or(DEFAULT_S3_LARGE_OBJECT_CHUNK_SIZE),
            ca_file,
            client,
        })
    }

    pub fn with_client(mut self, client: reqwest::Client) -> Self {
        self.client = client;
        self
    }

    /// Parse `s3://`, `s3+http://`, or `s3+https://` URIs into `(bucket, object_key)`.
    pub fn parse_uri(uri: &str) -> Result<(String, String), StoreError> {
        let (has_host, rest) = if let Some(r) = uri.strip_prefix("s3://") {
            (false, r)
        } else if let Some(r) = uri.strip_prefix("s3+http://") {
            (true, r)
        } else if let Some(r) = uri.strip_prefix("s3+https://") {
            (true, r)
        } else {
            return Err(StoreError::Invalid(format!(
                "expected s3/s3+http/s3+https URI, got '{uri}'"
            )));
        };

        let parts: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if parts.contains(&"..") {
            return Err(StoreError::Invalid(format!(
                "path traversal rejected in s3 URI '{uri}'"
            )));
        }

        let (bucket, key) = if has_host && parts.len() >= 3 {
            (parts[1], parts[2..].join("/"))
        } else if parts.len() >= 2 {
            (parts[0], parts[1..].join("/"))
        } else {
            return Err(StoreError::Invalid(format!(
                "unrecognized s3 URI format: '{uri}'"
            )));
        };

        validate_image_id(bucket)?;
        if key.is_empty() || key.contains('\0') {
            return Err(StoreError::Invalid(format!(
                "invalid object key in s3 URI '{uri}'"
            )));
        }
        Ok((bucket.to_string(), key))
    }

    fn require_endpoint(&self) -> Result<&str, StoreError> {
        self.endpoint
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                StoreError::Unsupported("s3_store_host endpoint is not configured".into())
            })
    }

    fn apply_sigv4(
        &self,
        mut req: reqwest::RequestBuilder,
        method: &str,
        url: &str,
        payload: &[u8],
    ) -> reqwest::RequestBuilder {
        if let (Some(access_key), Some(secret_key)) =
            (self.access_key.as_deref(), self.secret_key.as_deref())
        {
            let (host, canonical_uri, canonical_query) = split_endpoint_host_path_query(url);
            let amz_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
            for (k, v) in sign_s3_v4_headers(
                method,
                &host,
                &canonical_uri,
                &canonical_query,
                payload,
                access_key,
                secret_key,
                &self.region,
                &amz_date,
            ) {
                req = req.header(k, v);
            }
        }
        req
    }

    async fn put_single(&self, endpoint: &str, image_id: &str, data: Bytes) -> Result<(), StoreError> {
        let url = format!("{endpoint}/{}/{image_id}", self.bucket);
        let req = self.apply_sigv4(self.client.put(&url), "PUT", &url, &data);
        let resp = req
            .body(data)
            .send()
            .await
            .map_err(|e| StoreError::Io(format!("s3 PUT failed for '{url}': {e}")))?;
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "s3 PUT returned {} for '{url}'",
                resp.status()
            )));
        }
        Ok(())
    }

    async fn initiate_multipart(&self, endpoint: &str, image_id: &str) -> Result<String, StoreError> {
        let url = format!("{endpoint}/{}/{image_id}?uploads", self.bucket);
        let req = self.apply_sigv4(self.client.post(&url), "POST", &url, &[]);
        let resp = req.send().await.map_err(|e| {
            StoreError::Io(format!("s3 InitiateMultipartUpload failed for '{url}': {e}"))
        })?;
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "s3 InitiateMultipartUpload returned {} for '{url}'",
                resp.status()
            )));
        }
        let xml = resp.text().await.map_err(|e| {
            StoreError::Io(format!("failed reading s3 InitiateMultipartUpload XML: {e}"))
        })?;
        parse_initiate_multipart_upload_id(&xml)
    }

    async fn upload_part(
        &self,
        endpoint: &str,
        image_id: &str,
        upload_id: &str,
        part_number: u32,
        data: Bytes,
    ) -> Result<String, StoreError> {
        let encoded_id = percent_encode_rfc3986(upload_id);
        let url = format!(
            "{endpoint}/{}/{image_id}?partNumber={part_number}&uploadId={encoded_id}",
            self.bucket
        );
        let local_etag = format!("\"{}\"", hex::encode(Md5::digest(&data)));
        let req = self.apply_sigv4(self.client.put(&url), "PUT", &url, &data);
        let resp = req
            .body(data)
            .send()
            .await
            .map_err(|e| StoreError::Io(format!("s3 UploadPart {part_number} failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "s3 UploadPart {part_number} returned {} for '{url}'",
                resp.status()
            )));
        }
        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or(local_etag);
        Ok(etag)
    }

    async fn complete_multipart(
        &self,
        endpoint: &str,
        image_id: &str,
        upload_id: &str,
        parts: &[(u32, String)],
    ) -> Result<(), StoreError> {
        let encoded_id = percent_encode_rfc3986(upload_id);
        let url = format!(
            "{endpoint}/{}/{image_id}?uploadId={encoded_id}",
            self.bucket
        );
        let xml = build_complete_multipart_xml(parts);
        let req = self.apply_sigv4(self.client.post(&url), "POST", &url, xml.as_bytes());
        let resp = req
            .header(reqwest::header::CONTENT_TYPE, "application/xml")
            .body(xml)
            .send()
            .await
            .map_err(|e| {
                StoreError::Io(format!("s3 CompleteMultipartUpload failed for '{url}': {e}"))
            })?;
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "s3 CompleteMultipartUpload returned {} for '{url}'",
                resp.status()
            )));
        }
        Ok(())
    }

    async fn abort_multipart(&self, endpoint: &str, image_id: &str, upload_id: &str) {
        let encoded_id = percent_encode_rfc3986(upload_id);
        let url = format!(
            "{endpoint}/{}/{image_id}?uploadId={encoded_id}",
            self.bucket
        );
        let req = self.apply_sigv4(self.client.delete(&url), "DELETE", &url, &[]);
        if let Err(e) = req.send().await {
            tracing::warn!(url = %url, error = %e, "failed to abort S3 multipart upload");
        }
    }
}

#[async_trait]
impl ImageStore for S3Store {
    fn name(&self) -> &str {
        &self.name
    }

    fn store_type(&self) -> &str {
        "s3"
    }

    async fn put(
        &self,
        image_id: &str,
        data: Bytes,
        hash_algo: &str,
    ) -> Result<StoredObject, StoreError> {
        validate_image_id(image_id)?;
        validate_image_id(&self.bucket)?;
        let endpoint = self.require_endpoint()?;
        let (checksum_md5, os_hash_algo, os_hash_value) = compute_hashes(&data, hash_algo);
        let size = data.len() as u64;
        self.put_single(endpoint, image_id, data).await?;
        Ok(StoredObject {
            uri: format!("s3://{}/{image_id}", self.bucket),
            size,
            checksum_md5,
            os_hash_algo,
            os_hash_value,
        })
    }

    async fn put_stream(
        &self,
        image_id: &str,
        mut rx: mpsc::Receiver<Result<Bytes, StoreError>>,
        size_hint: Option<u64>,
        max_size: u64,
        hash_algo: &str,
    ) -> Result<StoredObject, StoreError> {
        validate_image_id(image_id)?;
        validate_image_id(&self.bucket)?;
        let endpoint = self.require_endpoint()?;

        let threshold = self.large_object_size.max(1);
        let chunk_size = self.large_object_chunk_size.max(1) as usize;
        let pre_mp_cap = threshold.min(MAX_SINGLE_PART_BUFFER) as usize;
        let mut upload_id: Option<String> = if size_hint.is_some_and(|h| h > threshold) {
            Some(self.initiate_multipart(endpoint, image_id).await?)
        } else {
            None
        };

        let mut hasher = StreamingHasher::new(hash_algo);
        let mut buf: Vec<u8> = Vec::new();
        let mut parts: Vec<(u32, String)> = Vec::new();
        let mut part_num: u32 = 1;

        while let Some(item) = rx.recv().await {
            let chunk = match item {
                Ok(c) => c,
                Err(e) => {
                    if let Some(uid) = upload_id.as_deref() {
                        self.abort_multipart(endpoint, image_id, uid).await;
                    }
                    return Err(e);
                }
            };
            if hasher.size().saturating_add(chunk.len() as u64) > max_size {
                if let Some(uid) = upload_id.as_deref() {
                    self.abort_multipart(endpoint, image_id, uid).await;
                }
                return Err(StoreError::Invalid(format!(
                    "uploaded image exceeds configured image_size_cap ({max_size} bytes)"
                )));
            }
            hasher.update(&chunk);
            buf.extend_from_slice(&chunk);

            if upload_id.is_none() && buf.len() > pre_mp_cap {
                upload_id = Some(self.initiate_multipart(endpoint, image_id).await?);
            }
            if let Some(uid) = upload_id.as_deref() {
                while buf.len() >= chunk_size {
                    let part_bytes: Vec<u8> = buf.drain(..chunk_size).collect();
                    match self
                        .upload_part(endpoint, image_id, uid, part_num, Bytes::from(part_bytes))
                        .await
                    {
                        Ok(etag) => {
                            parts.push((part_num, etag));
                            part_num += 1;
                        }
                        Err(e) => {
                            self.abort_multipart(endpoint, image_id, uid).await;
                            return Err(e);
                        }
                    }
                }
            }
        }

        if let Some(uid) = upload_id.as_deref() {
            if !buf.is_empty() {
                match self
                    .upload_part(endpoint, image_id, uid, part_num, Bytes::from(buf))
                    .await
                {
                    Ok(etag) => parts.push((part_num, etag)),
                    Err(e) => {
                        self.abort_multipart(endpoint, image_id, uid).await;
                        return Err(e);
                    }
                }
            }
            if let Err(e) = self
                .complete_multipart(endpoint, image_id, uid, &parts)
                .await
            {
                self.abort_multipart(endpoint, image_id, uid).await;
                return Err(e);
            }
        } else {
            self.put_single(endpoint, image_id, Bytes::from(buf)).await?;
        }

        let (size, checksum_md5, os_hash_algo, os_hash_value) = hasher.finalize();
        Ok(StoredObject {
            uri: format!("s3://{}/{image_id}", self.bucket),
            size,
            checksum_md5,
            os_hash_algo,
            os_hash_value,
        })
    }

    async fn get(&self, uri: &str) -> Result<Bytes, StoreError> {
        let (mut rx, _) = self.get_stream(uri).await?;
        let mut out = Vec::new();
        while let Some(chunk) = rx.recv().await {
            out.extend_from_slice(&chunk?);
        }
        Ok(Bytes::from(out))
    }

    async fn get_stream(
        &self,
        uri: &str,
    ) -> Result<(mpsc::Receiver<Result<Bytes, StoreError>>, Option<u64>), StoreError> {
        let (bucket, key) = Self::parse_uri(uri)?;
        let endpoint = self.require_endpoint()?;
        let url = format!("{endpoint}/{bucket}/{key}");
        let req = self.apply_sigv4(self.client.get(&url), "GET", &url, &[]);
        let resp = req
            .send()
            .await
            .map_err(|e| StoreError::Io(format!("s3 GET failed for '{uri}': {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(StoreError::NotFound(uri.to_string()));
        }
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "s3 GET returned {} for '{uri}'",
                resp.status()
            )));
        }
        let size_hint = resp
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());

        let uri_owned = uri.to_string();
        let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        tokio::spawn(async move {
            let mut resp = resp;
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        if !chunk.is_empty() && tx.send(Ok(chunk)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        let _ = tx
                            .send(Err(StoreError::Io(format!(
                                "failed reading s3 stream for '{uri_owned}': {e}"
                            ))))
                            .await;
                        break;
                    }
                }
            }
        });
        Ok((rx, size_hint))
    }

    async fn delete(&self, uri: &str) -> Result<(), StoreError> {
        let (bucket, key) = Self::parse_uri(uri)?;
        let endpoint = self.require_endpoint()?;
        let url = format!("{endpoint}/{bucket}/{key}");
        let req = self.apply_sigv4(self.client.delete(&url), "DELETE", &url, &[]);
        let resp = req
            .send()
            .await
            .map_err(|e| StoreError::Io(format!("s3 DELETE failed for '{uri}': {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(StoreError::NotFound(uri.to_string()));
        }
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "s3 DELETE returned {} for '{uri}'",
                resp.status()
            )));
        }
        Ok(())
    }

    async fn get_size(&self, uri: &str) -> Result<u64, StoreError> {
        let (bucket, key) = Self::parse_uri(uri)?;
        let endpoint = self.require_endpoint()?;
        let url = format!("{endpoint}/{bucket}/{key}");
        let req = self.apply_sigv4(self.client.head(&url), "HEAD", &url, &[]);
        let resp = req
            .send()
            .await
            .map_err(|e| StoreError::Io(format!("s3 HEAD failed for '{uri}': {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(StoreError::NotFound(uri.to_string()));
        }
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "s3 HEAD returned {} for '{uri}'",
                resp.status()
            )));
        }
        resp.headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| StoreError::Invalid(format!("missing Content-Length for '{uri}'")))
    }
}

/// Registry dispatching image storage operations across configured backends.
pub struct StoreRegistry {
    backends: HashMap<String, Arc<dyn ImageStore>>,
    default_backend: Option<String>,
}

impl Default for StoreRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl StoreRegistry {
    pub fn new() -> Self {
        Self {
            backends: HashMap::new(),
            default_backend: None,
        }
    }

    pub fn register(&mut self, store: Arc<dyn ImageStore>) {
        let name = store.name().to_string();
        if self.default_backend.is_none() {
            self.default_backend = Some(name.clone());
        }
        self.backends.insert(name, store);
    }

    pub fn set_default(&mut self, name: impl Into<String>) -> Result<(), StoreError> {
        let name = name.into();
        if !self.backends.contains_key(&name) {
            return Err(StoreError::NotFound(format!(
                "store backend '{name}' not registered"
            )));
        }
        self.default_backend = Some(name);
        Ok(())
    }

    pub fn default_backend(&self) -> Option<&str> {
        self.default_backend.as_deref()
    }

    pub fn default_store(&self) -> Result<Arc<dyn ImageStore>, StoreError> {
        let name = self
            .default_backend
            .as_deref()
            .ok_or_else(|| StoreError::Unsupported("no default store configured".into()))?;
        self.get(name)
    }

    pub fn get(&self, name: &str) -> Result<Arc<dyn ImageStore>, StoreError> {
        self.backends
            .get(name)
            .cloned()
            .ok_or_else(|| StoreError::NotFound(format!("store backend '{name}' not found")))
    }

    pub fn by_uri(&self, uri: &str) -> Result<Arc<dyn ImageStore>, StoreError> {
        let (scheme, rest) = uri
            .split_once("://")
            .ok_or_else(|| StoreError::Invalid(format!("URI missing scheme: '{uri}'")))?;
        let target_type = match scheme {
            "https" => "http",
            "swift+http" | "swift+https" | "swift+config" => "swift",
            "s3+http" | "s3+https" => "s3",
            other => other,
        };

        if target_type == "memory" {
            if let Some((backend_name, _)) = rest.split_once('/') {
                if let Some(store) = self.backends.get(backend_name) {
                    if store.store_type() == "memory" {
                        return Ok(store.clone());
                    }
                }
            }
        }

        if let Some(default_name) = &self.default_backend {
            if let Some(store) = self.backends.get(default_name) {
                if store.store_type() == target_type {
                    return Ok(store.clone());
                }
            }
        }

        self.backends
            .values()
            .find(|s| s.store_type() == target_type)
            .cloned()
            .ok_or_else(|| {
                StoreError::Unsupported(format!("no store backend registered for URI '{uri}'"))
            })
    }

    pub fn list_stores(&self) -> Vec<(String, String)> {
        let mut list: Vec<(String, String)> = self
            .backends
            .values()
            .map(|s| (s.name().to_string(), s.store_type().to_string()))
            .collect();
        list.sort_by(|a, b| a.0.cmp(&b.0));
        list
    }
}
