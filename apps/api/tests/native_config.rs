//! The desktop must not depend on an HTTP listener environment variable.
//! Run environment-sensitive assertions in a separate test process so other
//! concurrently executing Rust tests cannot observe changed process globals.

use std::{env, process::Command};

use postmortem_api::Config;

#[test]
fn native_config_ignores_invalid_http_bind_without_losing_coordinator_settings() {
    let workspace = tempfile::tempdir().expect("disposable workspace");
    let output = Command::new(env::current_exe().expect("current test executable"))
        .arg("--exact")
        .arg("native_config_isolated_child")
        .env("POSTMORTEM_NATIVE_CONFIG_PROBE", "1")
        .env("POSTMORTEM_DATA_DIR", workspace.path())
        .env("POSTMORTEM_BIND", "not-a-socket")
        .env("POSTMORTEM_MAX_CONTENT_BYTES", "8192")
        .output()
        .expect("launch isolated configuration check");
    assert!(
        output.status.success(),
        "isolated native config check failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[test]
fn native_config_isolated_child() {
    if env::var_os("POSTMORTEM_NATIVE_CONFIG_PROBE").is_none() {
        return;
    }
    assert!(Config::from_env().is_err(), "HTTP still validates its bind");
    let native = Config::from_native_env().expect("native has no HTTP bind");
    assert_eq!(native.bind.to_string(), "127.0.0.1:0");
    assert_eq!(
        native.data_dir,
        std::path::PathBuf::from(env::var_os("POSTMORTEM_DATA_DIR").unwrap())
    );
    assert_eq!(native.max_content_bytes, 8192);
    assert_eq!(native.control_db, native.data_dir.join("control.sqlite"));
    assert_eq!(
        native.analytics_db,
        native.data_dir.join("analytics.duckdb")
    );
}
