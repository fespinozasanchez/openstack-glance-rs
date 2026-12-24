use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use md5::{Digest as _, Md5};
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha384, Sha512};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::RwLock;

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
}

/// Computes MD5 and the requested multihash digest for image data.
///
/// Returns `(md5_hex, algo_used, hash_hex)`.
/// Supported `algo` values: `"sha512"`, `"sha384"`, `"sha256"`, `"md5"`.
/// Unrecognized algorithms default to `"sha512"`.
pub fn compute_hashes(data: &[u8], algo: &str) -> (String, String, String) {
    let md5_hex = hex::encode(Md5::digest(data));
    let normalized = algo.trim().to_ascii_lowercase();
    let (algo_used, hash_hex) = match normalized.as_str() {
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
}

/// Read-only HTTP/HTTPS image store.
pub struct HttpStore {
    name: String,
    client: reqwest::Client,
}

impl HttpStore {
    pub fn new(name: impl Into<String>) -> Result<Self, StoreError> {
        let client = reqwest::Client::builder()
            .build()
            .map_err(|e| StoreError::Io(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            name: name.into(),
            client,
        })
    }

    pub fn with_client(name: impl Into<String>, client: reqwest::Client) -> Self {
        Self {
            name: name.into(),
            client,
        }
    }

    fn validate_http_uri(uri: &str) -> Result<(), StoreError> {
        if uri.starts_with("http://") || uri.starts_with("https://") {
            Ok(())
        } else {
            Err(StoreError::Invalid(format!(
                "expected http:// or https:// URI, got '{uri}'"
            )))
        }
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
        Self::validate_http_uri(uri)?;
        let resp = self
            .client
            .get(uri)
            .send()
            .await
            .map_err(|e| StoreError::Io(format!("HTTP GET failed for '{uri}': {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(StoreError::NotFound(uri.to_string()));
        }
        if !resp.status().is_success() {
            return Err(StoreError::Io(format!(
                "HTTP GET returned {} for '{uri}'",
                resp.status()
            )));
        }
        resp.bytes()
            .await
            .map_err(|e| StoreError::Io(format!("failed to read HTTP body for '{uri}': {e}")))
    }

    async fn delete(&self, _uri: &str) -> Result<(), StoreError> {
        Err(StoreError::Unsupported(
            "http store is read-only and does not support delete".into(),
        ))
    }

    async fn get_size(&self, uri: &str) -> Result<u64, StoreError> {
        Self::validate_http_uri(uri)?;
        let resp = self
            .client
            .head(uri)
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
