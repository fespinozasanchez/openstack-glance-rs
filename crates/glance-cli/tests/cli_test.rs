use std::process::Command;

use serde_json::Value;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_glance-rs-manage")
}

#[test]
fn version_subcommand_outputs_valid_json() {
    let output = Command::new(bin_path())
        .arg("version")
        .output()
        .expect("execute glance-rs-manage version");
    assert!(output.status.success());
    let json: Value = serde_json::from_slice(&output.stdout).expect("valid JSON output");
    assert_eq!(json["name"], "glance-cli");
    assert_eq!(json["edition"], "2024");
    assert!(json["version"].is_string());
}

#[test]
fn doctor_subcommand_reports_checks_json() {
    let output = Command::new(bin_path())
        .arg("doctor")
        .output()
        .expect("execute glance-rs-manage doctor");
    assert!(output.status.success());
    let json: Value = serde_json::from_slice(&output.stdout).expect("valid JSON output");
    assert_eq!(json["ok"], true);
    let checks = json["checks"].as_array().expect("checks array");
    assert!(checks.len() >= 4);
}

#[test]
fn db_check_fails_cleanly_without_database_url() {
    let output = Command::new(bin_path())
        .arg("db-check")
        .env_remove("GLANCE_DATABASE_URL")
        .output()
        .expect("execute glance-rs-manage db-check");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("database_url"));
}
