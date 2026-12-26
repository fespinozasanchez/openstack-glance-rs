//! `image_decompression` import plugin for `glance-direct`.
//!
//! Detects compressed image payloads by magic bytes and safely decompresses
//! them in-place with a strict output size cap (`<= image_size_cap`) to block
//! zip-bombs:
//! - `gzip` (`1f 8b`): pure-Rust streaming decoder via `flate2`.
//! - `bzip2` (`42 5a 68`): bounded subprocess stream via `bzip2 -dc`.
//! - `xz` (`fd 37 7a 58 5a 00`): bounded subprocess stream via `xz -dc`.

use std::io::{Read, Write};
use std::path::Path;
use std::process::Stdio;

use axum::http::StatusCode;
use flate2::read::MultiGzDecoder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::error::ApiError;

/// Magic header for gzip streams (`1f 8b`).
pub const GZIP_MAGIC: &[u8] = &[0x1f, 0x8b];
/// Magic header for bzip2 streams (`BZh`).
pub const BZIP2_MAGIC: &[u8] = &[0x42, 0x5a, 0x68];
/// Magic header for xz streams (`fd 37 7a 58 5a 00`).
pub const XZ_MAGIC: &[u8] = &[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00];
/// Number of leading bytes needed to detect any supported compression format.
pub const MAX_MAGIC_LEN: usize = 6;
/// Streaming buffer chunk size (64 KiB).
const DECOMPRESS_CHUNK_SIZE: usize = 64 * 1024;

/// Detected compression format based on leading file magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionFormat {
    None,
    Gzip,
    Bzip2,
    Xz,
}

impl CompressionFormat {
    /// Return a lowercase display label for logging and error messages.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Gzip => "gzip",
            Self::Bzip2 => "bzip2",
            Self::Xz => "xz",
        }
    }
}

/// Outcome of running the `image_decompression` plugin on a staged file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecompressionResult {
    pub format: CompressionFormat,
    pub decompressed: bool,
    pub output_size: u64,
}

/// Detect image compression format from leading magic bytes.
pub fn detect_compression_magic(header: &[u8]) -> CompressionFormat {
    if header.starts_with(XZ_MAGIC) {
        CompressionFormat::Xz
    } else if header.starts_with(BZIP2_MAGIC) {
        CompressionFormat::Bzip2
    } else if header.starts_with(GZIP_MAGIC) {
        CompressionFormat::Gzip
    } else {
        CompressionFormat::None
    }
}

/// Return `true` if `bytes_written` exceeds `max_output_size` (0 means unlimited).
pub fn exceeds_size_cap(bytes_written: u64, max_output_size: u64) -> bool {
    max_output_size > 0 && bytes_written > max_output_size
}

fn size_cap_error(format: CompressionFormat, max_output_size: u64) -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        format!(
            "Decompressed {} image exceeds configured image_size_cap ({max_output_size} bytes)",
            format.as_str()
        ),
    )
}

fn temp_output_path(src_path: &Path) -> std::path::PathBuf {
    let mut name = src_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".uc");
    src_path.with_file_name(name)
}

/// Stream-decompress a gzip file to `dest_path` using pure-Rust `flate2` with a strict size cap.
fn decompress_gzip_blocking(
    src_path: &Path,
    dest_path: &Path,
    max_output_size: u64,
) -> Result<u64, ApiError> {
    let src_file = std::fs::File::open(src_path)
        .map_err(|e| ApiError::bad_request(format!("Failed to open gzip image file: {e}")))?;
    let mut decoder = MultiGzDecoder::new(src_file);
    let mut dest_file = std::fs::File::create(dest_path)
        .map_err(|e| ApiError::internal(format!("Failed to create decompression temp file: {e}")))?;

    let mut buf = vec![0u8; DECOMPRESS_CHUNK_SIZE];
    let mut total: u64 = 0;

    loop {
        let read_res = decoder.read(&mut buf);
        match read_res {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if exceeds_size_cap(total, max_output_size) {
                    drop(dest_file);
                    let _ = std::fs::remove_file(dest_path);
                    return Err(size_cap_error(CompressionFormat::Gzip, max_output_size));
                }
                if let Err(e) = dest_file.write_all(&buf[..n]) {
                    drop(dest_file);
                    let _ = std::fs::remove_file(dest_path);
                    return Err(ApiError::internal(format!(
                        "Failed writing decompressed gzip data: {e}"
                    )));
                }
            }
            Err(e) => {
                drop(dest_file);
                let _ = std::fs::remove_file(dest_path);
                return Err(ApiError::bad_request(format!(
                    "Invalid gzip image payload: {e}"
                )));
            }
        }
    }

    if let Err(e) = dest_file.flush() {
        drop(dest_file);
        let _ = std::fs::remove_file(dest_path);
        return Err(ApiError::internal(format!(
            "Failed flushing decompressed gzip file: {e}"
        )));
    }
    Ok(total)
}

/// Stream-decompress a bzip2/xz file via an external CLI binary with a strict output cap.
async fn decompress_subprocess(
    bin: &str,
    format: CompressionFormat,
    src_path: &Path,
    dest_path: &Path,
    max_output_size: u64,
) -> Result<u64, ApiError> {
    let mut child = Command::new(bin)
        .args(["-dc"])
        .arg(src_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ApiError::service_unavailable(format!(
                    "{} decompression binary '{bin}' is not available",
                    format.as_str()
                ))
            } else {
                ApiError::internal(format!("Failed to start '{bin}': {e}"))
            }
        })?;

    let mut stdout = child.stdout.take().ok_or_else(|| {
        ApiError::internal(format!("Failed to capture stdout from '{bin}'"))
    })?;
    let mut dest_file = tokio::fs::File::create(dest_path)
        .await
        .map_err(|e| ApiError::internal(format!("Failed to create decompression temp file: {e}")))?;

    let mut buf = vec![0u8; DECOMPRESS_CHUNK_SIZE];
    let mut total: u64 = 0;

    loop {
        let n = match stdout.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                drop(dest_file);
                let _ = tokio::fs::remove_file(dest_path).await;
                return Err(ApiError::bad_request(format!(
                    "Failed reading {} decompressor output: {e}",
                    format.as_str()
                )));
            }
        };
        total = total.saturating_add(n as u64);
        if exceeds_size_cap(total, max_output_size) {
            let _ = child.kill().await;
            let _ = child.wait().await;
            drop(dest_file);
            let _ = tokio::fs::remove_file(dest_path).await;
            return Err(size_cap_error(format, max_output_size));
        }
        if let Err(e) = dest_file.write_all(&buf[..n]).await {
            let _ = child.kill().await;
            let _ = child.wait().await;
            drop(dest_file);
            let _ = tokio::fs::remove_file(dest_path).await;
            return Err(ApiError::internal(format!(
                "Failed writing decompressed {} data: {e}",
                format.as_str()
            )));
        }
    }

    if let Err(e) = dest_file.flush().await {
        let _ = child.kill().await;
        let _ = child.wait().await;
        drop(dest_file);
        let _ = tokio::fs::remove_file(dest_path).await;
        return Err(ApiError::internal(format!(
            "Failed flushing decompressed {} file: {e}",
            format.as_str()
        )));
    }
    drop(dest_file);

    let output = child.wait_with_output().await.map_err(|e| {
        ApiError::internal(format!("Failed waiting for '{bin}': {e}"))
    })?;
    if !output.status.success() {
        let _ = tokio::fs::remove_file(dest_path).await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(ApiError::bad_request(format!(
            "Invalid {} image payload: {}",
            format.as_str(),
            stderr.trim()
        )));
    }

    Ok(total)
}

/// Detect and decompress `src_path` in-place using default `bzip2`/`xz` binary names.
///
/// Mirrors upstream `glance/async_/flows/plugins/image_decompression.py`:
/// skips decompression when `container_format == "compressed"`.
pub async fn decompress_staged_file(
    src_path: &Path,
    max_output_size: u64,
    container_format: Option<&str>,
) -> Result<DecompressionResult, ApiError> {
    decompress_staged_file_with_bins(src_path, max_output_size, container_format, "bzip2", "xz")
        .await
}

/// Detect and decompress `src_path` in-place with configurable `bzip2`/`xz` binary names.
pub async fn decompress_staged_file_with_bins(
    src_path: &Path,
    max_output_size: u64,
    container_format: Option<&str>,
    bzip2_bin: &str,
    xz_bin: &str,
) -> Result<DecompressionResult, ApiError> {
    if container_format
        .map(|f| f.trim().eq_ignore_ascii_case("compressed"))
        .unwrap_or(false)
    {
        return Ok(DecompressionResult {
            format: CompressionFormat::None,
            decompressed: false,
            output_size: 0,
        });
    }

    let mut file = tokio::fs::File::open(src_path)
        .await
        .map_err(|e| ApiError::bad_request(format!("Failed to open staged image file: {e}")))?;
    let mut header = [0u8; MAX_MAGIC_LEN];
    let mut read_len = 0usize;
    while read_len < MAX_MAGIC_LEN {
        match file.read(&mut header[read_len..]).await {
            Ok(0) => break,
            Ok(n) => read_len += n,
            Err(e) => {
                return Err(ApiError::bad_request(format!(
                    "Failed to read staged image header: {e}"
                )));
            }
        }
    }
    drop(file);

    let format = detect_compression_magic(&header[..read_len]);
    if format == CompressionFormat::None {
        return Ok(DecompressionResult {
            format: CompressionFormat::None,
            decompressed: false,
            output_size: 0,
        });
    }

    let dest_path = temp_output_path(src_path);
    let output_size = match format {
        CompressionFormat::Gzip => {
            let src_owned = src_path.to_path_buf();
            let dst_owned = dest_path.clone();
            tokio::task::spawn_blocking(move || {
                decompress_gzip_blocking(&src_owned, &dst_owned, max_output_size)
            })
            .await
            .map_err(|e| ApiError::internal(format!("gzip decompression task failed: {e}")))??
        }
        CompressionFormat::Bzip2 => {
            decompress_subprocess(bzip2_bin, format, src_path, &dest_path, max_output_size).await?
        }
        CompressionFormat::Xz => {
            decompress_subprocess(xz_bin, format, src_path, &dest_path, max_output_size).await?
        }
        CompressionFormat::None => 0,
    };

    if let Err(e) = tokio::fs::rename(&dest_path, src_path).await {
        let _ = tokio::fs::remove_file(&dest_path).await;
        return Err(ApiError::internal(format!(
            "Failed to replace staged image with decompressed data: {e}"
        )));
    }

    Ok(DecompressionResult {
        format,
        decompressed: true,
        output_size,
    })
}
