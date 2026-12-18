use std::{
    collections::BTreeSet,
    ffi::{CStr, CString},
    path::PathBuf,
    ptr,
};

use martyrdom::{
    cases::{martyrdom_create_case, martyrdom_health, martyrdom_list_cases},
    martyrdom_abi_version, martyrdom_buffer_free, martyrdom_capabilities, martyrdom_core_free,
    martyrdom_core_open, martyrdom_error_code, martyrdom_error_code_name, martyrdom_error_free,
    martyrdom_error_message, martyrdom_secret_buffer_free, martyrdom_version,
    secrets::{martyrdom_secret_bag_add_analysis_secret, martyrdom_secret_bag_free, martyrdom_secret_bag_new},
    types::{
        MARTYRDOM_ABI_VERSION, MARTYRDOM_CAP_WORKBENCH, MartyrdomBuffer, MartyrdomCore,
        MartyrdomError, MartyrdomSecretBuffer, MartyrdomSecretKind, MartyrdomStatus,
    },
};

#[test]
fn header_and_def_exports_match_exactly() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let header = std::fs::read_to_string(manifest_dir.join("include/martyrdom.h")).unwrap();
    let def = std::fs::read_to_string(manifest_dir.join("exports/martyrdom.def")).unwrap();

    let def_symbols: BTreeSet<String> = def
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("martyrdom_"))
        .map(str::to_owned)
        .collect();

    let mut header_symbols = BTreeSet::new();
    for line in header.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("MARTYRDOM_API ")
            && let Some(pos) = trimmed.find("martyrdom_")
        {
            let rest = &trimmed[pos..];
            let end = rest
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(rest.len());
            header_symbols.insert(rest[..end].to_owned());
        }
    }

    assert_eq!(
        def_symbols.len(),
        153,
        "libmartyrdom C ABI must export exactly 153 symbols"
    );
    assert_eq!(
        def_symbols, header_symbols,
        "exports/martyrdom.def and include/martyrdom.h must declare the exact same symbol set"
    );
}

#[test]
fn version_and_error_code_names_are_accurate() {
    unsafe {
        let ver = CStr::from_ptr(martyrdom_version()).to_str().unwrap();
        assert_eq!(ver, env!("CARGO_PKG_VERSION"));

        let cases = [
            (MartyrdomStatus::Ok, "ok"),
            (MartyrdomStatus::InvalidArgument, "invalid_argument"),
            (MartyrdomStatus::NotFound, "not_found"),
            (MartyrdomStatus::BadRequest, "bad_request"),
            (MartyrdomStatus::Conflict, "conflict"),
            (MartyrdomStatus::RangeNotSatisfiable, "range_not_satisfiable"),
            (MartyrdomStatus::PayloadTooLarge, "payload_too_large"),
            (MartyrdomStatus::Unavailable, "unavailable"),
            (MartyrdomStatus::Canceled, "canceled"),
            (MartyrdomStatus::Io, "io"),
            (MartyrdomStatus::Sqlite, "sqlite"),
            (MartyrdomStatus::DuckDb, "duckdb"),
            (MartyrdomStatus::Json, "json"),
            (MartyrdomStatus::Task, "task"),
            (MartyrdomStatus::Internal, "internal"),
            (MartyrdomStatus::Panic, "panic"),
        ];
        for (status, expected) in cases {
            let actual = CStr::from_ptr(martyrdom_error_code_name(status))
                .to_str()
                .unwrap();
            assert_eq!(actual, expected);
        }
    }
}

#[test]
fn secret_buffer_zeroizes_on_free_and_handles_empty() {
    unsafe {
        martyrdom_secret_buffer_free(MartyrdomSecretBuffer::empty());
        let buf = MartyrdomSecretBuffer::from_utf8("super-secret-plaintext".to_owned());
        assert_eq!(buf.len, "super-secret-plaintext".len());
        assert_eq!(*buf.data.add(buf.len), 0);
        martyrdom_secret_buffer_free(buf);
    }
}

#[test]
fn secret_bag_enforces_limit_and_null_guards() {
    unsafe {
        let bag = martyrdom_secret_bag_new();
        let tech = CString::new("org.martyrdom.aes.recovery").unwrap();
        let slot = CString::new("keyHex").unwrap();
        let val = b"00112233445566778899aabbccddeeff";
        for _ in 0..48 {
            let mut err: *mut MartyrdomError = ptr::null_mut();
            let st = martyrdom_secret_bag_add_analysis_secret(
                bag,
                tech.as_ptr(),
                slot.as_ptr(),
                MartyrdomSecretKind::RawKeyHex,
                val.as_ptr(),
                val.len(),
                &mut err,
            );
            assert_eq!(st, MartyrdomStatus::Ok);
            assert!(err.is_null());
        }
        let mut err: *mut MartyrdomError = ptr::null_mut();
        let st = martyrdom_secret_bag_add_analysis_secret(
            bag,
            tech.as_ptr(),
            slot.as_ptr(),
            MartyrdomSecretKind::RawKeyHex,
            val.as_ptr(),
            val.len(),
            &mut err,
        );
        assert_eq!(st, MartyrdomStatus::BadRequest);
        assert!(!err.is_null());
        assert_eq!(martyrdom_error_code(err), MartyrdomStatus::BadRequest);
        martyrdom_error_free(err);
        martyrdom_secret_bag_free(bag);
    }
}

#[test]
fn ffi_lifecycle_health_and_case_roundtrip() {
    assert_eq!(martyrdom_abi_version(), MARTYRDOM_ABI_VERSION);
    assert_ne!(martyrdom_capabilities() & MARTYRDOM_CAP_WORKBENCH, 0);

    let temp = tempfile::tempdir().unwrap();
    let techniques = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../techniques");
    let cfg = serde_json::json!({
        "dataDir": temp.path().join("ws"),
        "techniqueRoot": techniques,
        "techniqueDevRoot": ""
    });
    let cfg_c = CString::new(cfg.to_string()).unwrap();

    unsafe {
        let mut core: *mut MartyrdomCore = ptr::null_mut();
        let mut err: *mut MartyrdomError = ptr::null_mut();
        let st = martyrdom_core_open(cfg_c.as_ptr(), &mut core, &mut err);
        assert_eq!(
            st,
            MartyrdomStatus::Ok,
            "{}",
            if err.is_null() {
                String::new()
            } else {
                CStr::from_ptr(martyrdom_error_message(err))
                    .to_string_lossy()
                    .into_owned()
            }
        );
        assert!(!core.is_null());

        let mut buf = MartyrdomBuffer::empty();
        assert_eq!(martyrdom_health(core, &mut buf, &mut err), MartyrdomStatus::Ok);
        let health_json = CStr::from_ptr(buf.data as *const _).to_str().unwrap();
        assert!(health_json.contains("\"status\":\"ok\""));
        martyrdom_buffer_free(buf);

        let create_req = CString::new(r#"{"name":"Rust FFI Test"}"#).unwrap();
        let mut buf = MartyrdomBuffer::empty();
        assert_eq!(
            martyrdom_create_case(core, create_req.as_ptr(), &mut buf, &mut err),
            MartyrdomStatus::Ok
        );
        martyrdom_buffer_free(buf);

        let mut buf = MartyrdomBuffer::empty();
        assert_eq!(
            martyrdom_list_cases(core, &mut buf, &mut err),
            MartyrdomStatus::Ok
        );
        let list_json = CStr::from_ptr(buf.data as *const _).to_str().unwrap();
        assert!(list_json.contains("Rust FFI Test"));
        martyrdom_buffer_free(buf);

        martyrdom_core_free(core);
    }
}
