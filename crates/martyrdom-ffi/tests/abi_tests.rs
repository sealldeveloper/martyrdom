use std::{
    collections::BTreeSet,
    ffi::{CStr, CString},
    path::PathBuf,
    ptr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use martyrdom::{
    cases::{martyrdom_create_case, martyrdom_health, martyrdom_list_cases},
    martyrdom_abi_version, martyrdom_buffer_free, martyrdom_capabilities, martyrdom_core_free,
    martyrdom_core_open, martyrdom_error_code, martyrdom_error_code_name, martyrdom_error_free,
    martyrdom_error_message, martyrdom_secret_buffer_free, martyrdom_version,
    secrets::{
        martyrdom_secret_bag_add_analysis_secret, martyrdom_secret_bag_free,
        martyrdom_secret_bag_new,
    },
    session::{
        martyrdom_session_call, martyrdom_session_call_binary, martyrdom_session_call_secret,
        martyrdom_session_connect, martyrdom_session_connect_env, martyrdom_session_free,
        martyrdom_ui_get_state, martyrdom_ui_navigate, martyrdom_ui_open_tool,
        martyrdom_ui_refresh, martyrdom_ui_select_artifact, martyrdom_ui_select_case,
        martyrdom_ui_select_file, martyrdom_ui_select_source,
    },
    types::{
        MARTYRDOM_ABI_VERSION, MARTYRDOM_CAP_LIVE_SESSION, MARTYRDOM_CAP_WORKBENCH,
        MartyrdomBuffer, MartyrdomCore, MartyrdomError, MartyrdomSecretBuffer, MartyrdomSecretKind,
        MartyrdomSession, MartyrdomStatus,
    },
};
use martyrdom_api::{Config, NativeCore};
use martyrdom_workbench::session_ipc::{SessionServer, UiAction, UiStateSnapshot};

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
        167,
        "libmartyrdom C ABI must export exactly 167 symbols"
    );
    assert_eq!(
        def_symbols, header_symbols,
        "exports/martyrdom.def and include/martyrdom.h must declare the exact same symbol set"
    );
    assert_ne!(martyrdom_capabilities() & MARTYRDOM_CAP_LIVE_SESSION, 0);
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
            (MartyrdomStatus::Forbidden, "forbidden"),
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

#[test]
fn live_session_ffi_roundtrip_and_secret_gating() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = Config::for_data_dir(temp.path().join("workspace"));
    config.technique_root = Some(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../techniques"));
    let native_core = NativeCore::bootstrap(config).unwrap();

    let evidence_dir = temp.path().join("evidence");
    std::fs::create_dir_all(&evidence_dir).unwrap();
    let payload_bytes = b"Martyrdom FFI live session payload 0123456789!";
    std::fs::write(evidence_dir.join("sample.txt"), payload_bytes).unwrap();

    let core_slot = Arc::new(Mutex::new(Some(native_core)));
    let allow_secrets = Arc::new(AtomicBool::new(false));
    let wakes = Arc::new(AtomicUsize::new(0));
    let wake_counter = Arc::clone(&wakes);
    let server = SessionServer::start(core_slot, allow_secrets, move || {
        wake_counter.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();

    server.update_ui_state(UiStateSnapshot {
        online: true,
        case_open: false,
        view: "files".to_owned(),
        available_views: vec!["files".to_owned(), "artifacts".to_owned()],
        ..UiStateSnapshot::default()
    });

    unsafe fn take_buf_string(buf: MartyrdomBuffer) -> String {
        assert!(!buf.data.is_null());
        let s = unsafe { CStr::from_ptr(buf.data as *const _) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { martyrdom_buffer_free(buf) };
        s
    }

    unsafe {
        // Freeing NULL is a safe no-op.
        martyrdom_session_free(ptr::null_mut());

        // Validation errors on connect.
        let mut session: *mut MartyrdomSession = ptr::null_mut();
        let mut err: *mut MartyrdomError = ptr::null_mut();
        let bad_token = CString::new("not-hex").unwrap();
        assert_eq!(
            martyrdom_session_connect(0, bad_token.as_ptr(), &mut session, &mut err),
            MartyrdomStatus::InvalidArgument
        );
        assert!(session.is_null() && !err.is_null());
        martyrdom_error_free(err);
        err = ptr::null_mut();

        assert_eq!(
            martyrdom_session_connect(server.port(), bad_token.as_ptr(), &mut session, &mut err),
            MartyrdomStatus::InvalidArgument
        );
        assert!(session.is_null() && !err.is_null());
        martyrdom_error_free(err);
        err = ptr::null_mut();

        // Connect via env vars.
        std::env::set_var("MARTYRDOM_SESSION_PORT", server.port().to_string());
        std::env::set_var("MARTYRDOM_SESSION_TOKEN", server.token());
        let mut env_session: *mut MartyrdomSession = ptr::null_mut();
        assert_eq!(
            martyrdom_session_connect_env(&mut env_session, &mut err),
            MartyrdomStatus::Ok
        );
        assert!(!env_session.is_null() && err.is_null());
        martyrdom_session_free(env_session);
        std::env::remove_var("MARTYRDOM_SESSION_PORT");
        std::env::remove_var("MARTYRDOM_SESSION_TOKEN");

        // Connect directly with port + token.
        let token_c = CString::new(server.token()).unwrap();
        assert_eq!(
            martyrdom_session_connect(server.port(), token_c.as_ptr(), &mut session, &mut err),
            MartyrdomStatus::Ok
        );
        assert!(!session.is_null() && err.is_null());

        // 1. martyrdom_ui_get_state
        let mut buf = MartyrdomBuffer::empty();
        assert_eq!(
            martyrdom_ui_get_state(session, &mut buf, &mut err),
            MartyrdomStatus::Ok
        );
        let state_json: serde_json::Value = serde_json::from_str(&take_buf_string(buf)).unwrap();
        assert_eq!(state_json["online"], true);
        assert_eq!(state_json["view"], "files");
        assert_eq!(state_json["secretsAllowed"], false);

        // 2. core.create_case via martyrdom_session_call
        let op_create_case = CString::new("core.create_case").unwrap();
        let params_create_case = CString::new(
            serde_json::json!({
                "name": "FFI Session Case",
                "number": "SESS-01",
                "examiner": "ABI",
                "description": "Disposable FFI session test"
            })
            .to_string(),
        )
        .unwrap();
        let mut buf = MartyrdomBuffer::empty();
        assert_eq!(
            martyrdom_session_call(
                session,
                op_create_case.as_ptr(),
                params_create_case.as_ptr(),
                ptr::null(),
                &mut buf,
                &mut err,
            ),
            MartyrdomStatus::Ok
        );
        let case_val: serde_json::Value = serde_json::from_str(&take_buf_string(buf)).unwrap();
        let case_id = case_val["id"].as_str().unwrap().to_owned();
        let _ = server.drain_ui_actions();

        // 3. core.create_source via martyrdom_session_call
        let op_create_source = CString::new("core.create_source").unwrap();
        let params_create_source = CString::new(
            serde_json::json!({
                "caseId": &case_id,
                "name": "Session Evidence",
                "kind": "directory",
                "path": evidence_dir.to_string_lossy(),
                "techniqueIds": []
            })
            .to_string(),
        )
        .unwrap();
        let mut buf = MartyrdomBuffer::empty();
        assert_eq!(
            martyrdom_session_call(
                session,
                op_create_source.as_ptr(),
                params_create_source.as_ptr(),
                ptr::null(),
                &mut buf,
                &mut err,
            ),
            MartyrdomStatus::Ok
        );
        let src_val: serde_json::Value = serde_json::from_str(&take_buf_string(buf)).unwrap();
        let source_id = src_val["id"].as_str().unwrap().to_owned();
        let _ = server.drain_ui_actions();

        // 4. core.list_files via martyrdom_session_call (wait for sample.txt)
        let op_list_files = CString::new("core.list_files").unwrap();
        let params_list_files =
            CString::new(serde_json::json!({ "caseId": &case_id }).to_string()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        let file_id = loop {
            let mut buf = MartyrdomBuffer::empty();
            assert_eq!(
                martyrdom_session_call(
                    session,
                    op_list_files.as_ptr(),
                    params_list_files.as_ptr(),
                    ptr::null(),
                    &mut buf,
                    &mut err,
                ),
                MartyrdomStatus::Ok
            );
            let page: serde_json::Value = serde_json::from_str(&take_buf_string(buf)).unwrap();
            if let Some(found) = page["items"]
                .as_array()
                .and_then(|arr| arr.iter().find(|it| it["name"].as_str() == Some("sample.txt")))
                .and_then(|it| it["id"].as_str())
            {
                break found.to_owned();
            }
            assert!(Instant::now() < deadline, "timed out waiting for sample.txt");
            thread::sleep(Duration::from_millis(50));
        };

        // 5. core.read_file_range via martyrdom_session_call_binary
        let op_read_range = CString::new("core.read_file_range").unwrap();
        let params_read_range = CString::new(
            serde_json::json!({
                "caseId": &case_id,
                "fileId": &file_id,
                "offset": 0,
                "length": 1024
            })
            .to_string(),
        )
        .unwrap();
        let mut meta_buf = MartyrdomBuffer::empty();
        let mut bytes_buf = MartyrdomBuffer::empty();
        assert_eq!(
            martyrdom_session_call_binary(
                session,
                op_read_range.as_ptr(),
                params_read_range.as_ptr(),
                ptr::null(),
                &mut meta_buf,
                &mut bytes_buf,
                &mut err,
            ),
            MartyrdomStatus::Ok
        );
        let meta: serde_json::Value = serde_json::from_str(&take_buf_string(meta_buf)).unwrap();
        assert_eq!(meta["offset"], 0);
        assert_eq!(meta["total"], payload_bytes.len() as u64);
        assert_eq!(bytes_buf.len, payload_bytes.len());
        let received = std::slice::from_raw_parts(bytes_buf.data, bytes_buf.len);
        assert_eq!(received, payload_bytes);
        martyrdom_buffer_free(bytes_buf);

        // 6. All typed UI wrappers + action queue verification
        let bad_view = CString::new("nonexistent").unwrap();
        let mut buf = MartyrdomBuffer::empty();
        assert_eq!(
            martyrdom_ui_navigate(session, bad_view.as_ptr(), &mut buf, &mut err),
            MartyrdomStatus::InvalidArgument
        );
        assert!(buf.data.is_null() && !err.is_null());
        martyrdom_error_free(err);
        err = ptr::null_mut();

        let view_artifacts = CString::new("artifacts").unwrap();
        assert_eq!(
            martyrdom_ui_navigate(session, view_artifacts.as_ptr(), &mut buf, &mut err),
            MartyrdomStatus::Ok
        );
        assert!(take_buf_string(buf).contains("artifacts"));

        let missing_case = CString::new("missing-case").unwrap();
        let mut buf = MartyrdomBuffer::empty();
        assert_eq!(
            martyrdom_ui_select_case(session, missing_case.as_ptr(), &mut buf, &mut err),
            MartyrdomStatus::NotFound
        );
        assert!(!err.is_null());
        martyrdom_error_free(err);
        err = ptr::null_mut();

        let case_id_c = CString::new(case_id.as_str()).unwrap();
        assert_eq!(
            martyrdom_ui_select_case(session, case_id_c.as_ptr(), &mut buf, &mut err),
            MartyrdomStatus::Ok
        );
        let _ = take_buf_string(buf);

        let source_id_c = CString::new(source_id.as_str()).unwrap();
        let mut buf = MartyrdomBuffer::empty();
        assert_eq!(
            martyrdom_ui_select_source(session, source_id_c.as_ptr(), &mut buf, &mut err),
            MartyrdomStatus::Ok
        );
        let _ = take_buf_string(buf);

        // NULL source_id clears filter
        let mut buf = MartyrdomBuffer::empty();
        assert_eq!(
            martyrdom_ui_select_source(session, ptr::null(), &mut buf, &mut err),
            MartyrdomStatus::Ok
        );
        let _ = take_buf_string(buf);

        let file_id_c = CString::new(file_id.as_str()).unwrap();
        let mut buf = MartyrdomBuffer::empty();
        assert_eq!(
            martyrdom_ui_select_file(session, file_id_c.as_ptr(), &mut buf, &mut err),
            MartyrdomStatus::Ok
        );
        let _ = take_buf_string(buf);

        let art_id_c = CString::new("art-7").unwrap();
        let mut buf = MartyrdomBuffer::empty();
        assert_eq!(
            martyrdom_ui_select_artifact(session, art_id_c.as_ptr(), &mut buf, &mut err),
            MartyrdomStatus::Ok
        );
        let _ = take_buf_string(buf);

        let tool_c = CString::new("investigation").unwrap();
        let mut buf = MartyrdomBuffer::empty();
        assert_eq!(
            martyrdom_ui_open_tool(session, tool_c.as_ptr(), true, &mut buf, &mut err),
            MartyrdomStatus::Ok
        );
        let _ = take_buf_string(buf);

        // Test NULL optional out_json_or_null on refresh
        assert_eq!(
            martyrdom_ui_refresh(session, ptr::null_mut(), &mut err),
            MartyrdomStatus::Ok
        );
        assert!(err.is_null());

        let actions = server.drain_ui_actions();
        assert_eq!(
            actions,
            vec![
                UiAction::Navigate {
                    view: "artifacts".to_owned(),
                },
                UiAction::SelectCase {
                    case_id: case_id.clone(),
                },
                UiAction::SelectSource {
                    source_id: Some(source_id.clone()),
                },
                UiAction::SelectSource { source_id: None },
                UiAction::SelectFile {
                    file_id: file_id.clone(),
                },
                UiAction::SelectArtifact {
                    artifact_id: "art-7".to_owned(),
                },
                UiAction::OpenTool {
                    tool: "investigation".to_owned(),
                    open: true,
                },
                UiAction::Refresh,
            ]
        );

        // 7. Fail-closed allow_secrets gating + secret-response enforcement
        let op_get_cred = CString::new("core.get_account_credential").unwrap();
        let params_get_cred = CString::new(
            serde_json::json!({
                "caseId": &case_id,
                "sourceId": &source_id,
                "accountId": "missing-acct",
                "credentialId": "missing-cred"
            })
            .to_string(),
        )
        .unwrap();

        // While allow_secrets == false, call_secret must be blocked fail-closed.
        let mut sec_buf = MartyrdomSecretBuffer::empty();
        assert_eq!(
            martyrdom_session_call_secret(
                session,
                op_get_cred.as_ptr(),
                params_get_cred.as_ptr(),
                ptr::null(),
                &mut sec_buf,
                &mut err,
            ),
            MartyrdomStatus::Unavailable
        );
        assert!(sec_buf.data.is_null() && !err.is_null());
        let msg = CStr::from_ptr(martyrdom_error_message(err))
            .to_str()
            .unwrap()
            .to_owned();
        assert!(msg.contains("Secrets access is disabled"));
        martyrdom_error_free(err);
        err = ptr::null_mut();

        // Secrets-bearing request is also blocked while allow_secrets == false.
        let op_start_analysis = CString::new("core.start_analysis").unwrap();
        let params_start_analysis = CString::new(
            serde_json::json!({
                "caseId": &case_id,
                "sourceId": &source_id,
                "techniqueIds": []
            })
            .to_string(),
        )
        .unwrap();
        let secrets_json = CString::new(
            serde_json::json!({
                "firefoxPrimaryPassword": "ephemeral-secret-pw"
            })
            .to_string(),
        )
        .unwrap();
        let mut buf = MartyrdomBuffer::empty();
        assert_eq!(
            martyrdom_session_call(
                session,
                op_start_analysis.as_ptr(),
                params_start_analysis.as_ptr(),
                secrets_json.as_ptr(),
                &mut buf,
                &mut err,
            ),
            MartyrdomStatus::Unavailable
        );
        assert!(buf.data.is_null() && !err.is_null());
        martyrdom_error_free(err);
        err = ptr::null_mut();

        // Enable secrets on the live session server.
        server.set_allow_secrets(true);

        // Security invariant: martyrdom_session_call MUST reject is_secret responses with Forbidden
        // and leave out_json empty.
        let mut buf = MartyrdomBuffer::empty();
        assert_eq!(
            martyrdom_session_call(
                session,
                op_get_cred.as_ptr(),
                params_get_cred.as_ptr(),
                ptr::null(),
                &mut buf,
                &mut err,
            ),
            MartyrdomStatus::Forbidden
        );
        assert!(buf.data.is_null() && buf.len == 0 && !err.is_null());
        let forbid_msg = CStr::from_ptr(martyrdom_error_message(err))
            .to_str()
            .unwrap()
            .to_owned();
        assert!(forbid_msg.contains("martyrdom_session_call_secret"));
        martyrdom_error_free(err);
        err = ptr::null_mut();

        // martyrdom_session_call_binary MUST also reject is_secret responses with Forbidden.
        let mut meta_buf = MartyrdomBuffer::empty();
        let mut bytes_buf = MartyrdomBuffer::empty();
        assert_eq!(
            martyrdom_session_call_binary(
                session,
                op_get_cred.as_ptr(),
                params_get_cred.as_ptr(),
                ptr::null(),
                &mut meta_buf,
                &mut bytes_buf,
                &mut err,
            ),
            MartyrdomStatus::Forbidden
        );
        assert!(meta_buf.data.is_null() && bytes_buf.data.is_null() && !err.is_null());
        martyrdom_error_free(err);
        err = ptr::null_mut();

        // martyrdom_session_call_secret succeeds and returns zeroizable MartyrdomSecretBuffer.
        let mut sec_buf = MartyrdomSecretBuffer::empty();
        assert_eq!(
            martyrdom_session_call_secret(
                session,
                op_get_cred.as_ptr(),
                params_get_cred.as_ptr(),
                ptr::null(),
                &mut sec_buf,
                &mut err,
            ),
            MartyrdomStatus::Ok
        );
        assert!(err.is_null() && !sec_buf.data.is_null());
        assert_eq!(
            CStr::from_ptr(sec_buf.data as *const _).to_str().unwrap(),
            "null"
        );
        assert_eq!(*sec_buf.data.add(sec_buf.len), 0);
        martyrdom_secret_buffer_free(sec_buf);

        // Secrets-bearing request now passes the gate and reaches NativeCore validation (BadRequest).
        let mut buf = MartyrdomBuffer::empty();
        assert_eq!(
            martyrdom_session_call(
                session,
                op_start_analysis.as_ptr(),
                params_start_analysis.as_ptr(),
                secrets_json.as_ptr(),
                &mut buf,
                &mut err,
            ),
            MartyrdomStatus::BadRequest
        );
        assert!(buf.data.is_null() && !err.is_null());
        martyrdom_error_free(err);

        martyrdom_session_free(session);
    }
}
