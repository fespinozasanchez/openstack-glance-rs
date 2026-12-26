//! `image_conversion` plugin abstraction (`qemu-img info` / `qemu-img convert`).
//!
//! Mirrors the security checks in upstream
//! `glance/async_/flows/plugins/image_conversion.py`:
//! - Verifies reported format matches expected `disk_format`.
//! - Rejects QCOW2 images with `backing-filename` or `data-file`.
//! - Enforces `image_size_cap` on `virtual-size`.
//! - Restricts VMDK `create-type` to the allowed set.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use async_trait::async_trait;
use serde_json::Value;
use tokio::process::Command;

use crate::error::ApiError;

/// Default allowed VMDK create types matching upstream Glance security defaults.
pub const DEFAULT_ALLOWED_VMDK_TYPES: &[&str] = &["streamOptimized", "monolithicSparse"];

/// Validated metadata extracted from `qemu-img info --output=json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QemuImgInfo {
    pub format: String,
    pub virtual_size: u64,
    pub has_backing_file: bool,
    pub has_data_file: bool,
    pub vmdk_create_type: Option<String>,
}

/// Output metadata returned after converting a staged image file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConvertedImage {
    pub output_path: PathBuf,
    pub disk_format: String,
    pub container_format: String,
    pub virtual_size: u64,
}

/// Parse and enforce upstream security invariants on `qemu-img info --output=json` output.
pub fn parse_and_validate_qemu_info(
    json_str: &str,
    expected_format: &str,
    max_virtual_size: u64,
    allowed_vmdk_types: &[&str],
) -> Result<QemuImgInfo, ApiError> {
    let meta: Value = serde_json::from_str(json_str)
        .map_err(|e| ApiError::bad_request(format!("Invalid qemu-img JSON output: {e}")))?;

    let format = meta
        .get("format")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::bad_request("qemu-img info missing 'format'"))?
        .to_string();

    if !format.eq_ignore_ascii_case(expected_format) {
        return Err(ApiError::bad_request(format!(
            "Image claiming to be '{expected_format}' reported as '{format}' by qemu-img"
        )));
    }

    let virtual_size = meta
        .get("virtual-size")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if max_virtual_size > 0 && virtual_size > max_virtual_size {
        return Err(ApiError::new(
            axum::http::StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "Image virtual_size ({virtual_size} bytes) exceeds image_size_cap ({max_virtual_size} bytes)"
            ),
        ));
    }

    let has_backing_file = meta
        .get("backing-filename")
        .is_some_and(|v| !v.is_null());
    if has_backing_file {
        return Err(ApiError::bad_request(
            "QCOW images with backing files are not allowed",
        ));
    }

    let has_data_file = meta
        .get("format-specific")
        .and_then(|fs| fs.get("data"))
        .and_then(|d| d.get("data-file"))
        .is_some_and(|v| !v.is_null());
    if has_data_file {
        return Err(ApiError::bad_request(
            "QCOW images with data-file set are not allowed",
        ));
    }

    let vmdk_create_type = meta
        .get("format-specific")
        .and_then(|fs| fs.get("data"))
        .and_then(|d| d.get("create-type"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    if format.eq_ignore_ascii_case("vmdk") {
        let Some(ref ct) = vmdk_create_type else {
            return Err(ApiError::bad_request("Unable to determine VMDK create-type"));
        };
        if !allowed_vmdk_types.iter().any(|a| *a == ct) {
            return Err(ApiError::bad_request(format!(
                "Disallowed VMDK create-type '{ct}'"
            )));
        }
    }

    Ok(QemuImgInfo {
        format,
        virtual_size,
        has_backing_file,
        has_data_file,
        vmdk_create_type,
    })
}

/// Strategy trait for converting a local staged image file into `target_format`.
#[async_trait]
pub trait ImageConverter: Send + Sync {
    async fn convert(
        &self,
        src_path: &Path,
        source_format: &str,
        target_format: &str,
        max_virtual_size: u64,
    ) -> Result<ConvertedImage, ApiError>;
}

/// `qemu-img` subprocess implementation of [`ImageConverter`].
#[derive(Debug, Clone)]
pub struct QemuImgConverter {
    bin: String,
}

impl Default for QemuImgConverter {
    fn default() -> Self {
        Self::new("qemu-img")
    }
}

impl QemuImgConverter {
    pub fn new(bin: impl Into<String>) -> Self {
        Self { bin: bin.into() }
    }
}

#[async_trait]
impl ImageConverter for QemuImgConverter {
    async fn convert(
        &self,
        src_path: &Path,
        source_format: &str,
        target_format: &str,
        max_virtual_size: u64,
    ) -> Result<ConvertedImage, ApiError> {
        let src_fmt = source_format.trim().to_ascii_lowercase();
        let dst_fmt = target_format.trim().to_ascii_lowercase();
        if !matches!(dst_fmt.as_str(), "raw" | "qcow2" | "vmdk") {
            return Err(ApiError::bad_request(format!(
                "Unsupported conversion target format '{dst_fmt}'"
            )));
        }

        // ISO images are intentionally excluded from conversion (matches upstream).
        if src_fmt == "iso" {
            return Ok(ConvertedImage {
                output_path: src_path.to_path_buf(),
                disk_format: "iso".to_string(),
                container_format: "bare".to_string(),
                virtual_size: 0,
            });
        }

        let info_out = Command::new(&self.bin)
            .args(["info", "-f", &src_fmt, "--output=json"])
            .arg(src_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .map_err(|e| {
                ApiError::service_unavailable(format!(
                    "image conversion binary '{}' unavailable: {e}",
                    self.bin
                ))
            })?;
        if !info_out.status.success() {
            let stderr = String::from_utf8_lossy(&info_out.stderr);
            return Err(ApiError::bad_request(format!(
                "qemu-img info failed: {}",
                stderr.trim()
            )));
        }
        let info_json = String::from_utf8_lossy(&info_out.stdout);
        let info = parse_and_validate_qemu_info(
            &info_json,
            &src_fmt,
            max_virtual_size,
            DEFAULT_ALLOWED_VMDK_TYPES,
        )?;

        if src_fmt == dst_fmt {
            return Ok(ConvertedImage {
                output_path: src_path.to_path_buf(),
                disk_format: dst_fmt,
                container_format: "bare".to_string(),
                virtual_size: info.virtual_size,
            });
        }

        let dest_path = src_path.with_extension(format!("{dst_fmt}.converted"));
        let conv_out = Command::new(&self.bin)
            .args(["convert", "-f", &src_fmt, "-O", &dst_fmt])
            .arg(src_path)
            .arg(&dest_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .map_err(|e| {
                ApiError::internal(format!("failed to execute '{} convert': {e}", self.bin))
            })?;
        if !conv_out.status.success() {
            let _ = tokio::fs::remove_file(&dest_path).await;
            let stderr = String::from_utf8_lossy(&conv_out.stderr);
            return Err(ApiError::internal(format!(
                "qemu-img convert failed: {}",
                stderr.trim()
            )));
        }

        // Re-verify converted image matches target format and has no unsafe features.
        let dest_info_out = Command::new(&self.bin)
            .args(["info", "-f", &dst_fmt, "--output=json"])
            .arg(&dest_path)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .map_err(|e| ApiError::internal(format!("post-convert qemu-img info failed: {e}")))?;
        if !dest_info_out.status.success() {
            let _ = tokio::fs::remove_file(&dest_path).await;
            return Err(ApiError::bad_request(
                "Converted image failed post-conversion validation",
            ));
        }
        let dest_info_json = String::from_utf8_lossy(&dest_info_out.stdout);
        if let Err(err) = parse_and_validate_qemu_info(
            &dest_info_json,
            &dst_fmt,
            max_virtual_size,
            DEFAULT_ALLOWED_VMDK_TYPES,
        ) {
            let _ = tokio::fs::remove_file(&dest_path).await;
            return Err(err);
        }

        Ok(ConvertedImage {
            output_path: dest_path,
            disk_format: dst_fmt,
            container_format: "bare".to_string(),
            virtual_size: info.virtual_size,
        })
    }
}
