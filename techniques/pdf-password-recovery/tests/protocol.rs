use lopdf::{
    Document, EncryptionState, EncryptionVersion, Object, Permissions, Stream, dictionary,
    encryption::crypt_filters::{Aes128CryptFilter, Aes256CryptFilter, CryptFilter},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
};

fn build_pdf(texts: &[&str]) -> Document {
    let mut doc = Document::with_version("1.5");
    doc.trailer.set(
        "ID",
        Object::Array(vec![
            Object::string_literal(b"1122334455667788"),
            Object::string_literal(b"8877665544332211"),
        ]),
    );

    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });

    let kids: Vec<Object> = texts
        .iter()
        .map(|text| {
            let content = format!("BT\n/F1 12 Tf\n72 720 Td\n({text}) Tj\nET\n");
            let contents_id = doc.add_object(Stream::new(dictionary! {}, content.into_bytes()));
            Object::Reference(doc.add_object(dictionary! {
                "Type" => "Page",
                "Parent" => pages_id,
                "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
                "Resources" => dictionary! { "Font" => dictionary! { "F1" => font_id } },
                "Contents" => contents_id,
            }))
        })
        .collect();

    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => kids,
            "Count" => texts.len() as i64,
        }),
    );
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);
    doc
}

fn save_pdf(doc: &mut Document) -> Vec<u8> {
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();
    bytes
}

fn build_encrypted_r2(owner: &str, user: &str, texts: &[&str]) -> Vec<u8> {
    let mut doc = build_pdf(texts);
    let state = EncryptionState::try_from(EncryptionVersion::V1 {
        document: &doc,
        owner_password: owner,
        user_password: user,
        permissions: Permissions::PRINTABLE,
    })
    .unwrap();
    doc.encrypt(&state).unwrap();
    save_pdf(&mut doc)
}

fn build_encrypted_r3(owner: &str, user: &str, texts: &[&str]) -> Vec<u8> {
    let mut doc = build_pdf(texts);
    let state = EncryptionState::try_from(EncryptionVersion::V2 {
        document: &doc,
        owner_password: owner,
        user_password: user,
        key_length: 128,
        permissions: Permissions::all(),
    })
    .unwrap();
    doc.encrypt(&state).unwrap();
    save_pdf(&mut doc)
}

fn build_encrypted_r4(owner: &str, user: &str, texts: &[&str]) -> Vec<u8> {
    let mut doc = build_pdf(texts);
    let filter: Arc<dyn CryptFilter> = Arc::new(Aes128CryptFilter);
    let state = EncryptionState::try_from(EncryptionVersion::V4 {
        document: &doc,
        encrypt_metadata: true,
        crypt_filters: BTreeMap::from([(b"StdCF".to_vec(), filter)]),
        stream_filter: b"StdCF".to_vec(),
        string_filter: b"StdCF".to_vec(),
        owner_password: owner,
        user_password: user,
        permissions: Permissions::all(),
    })
    .unwrap();
    doc.encrypt(&state).unwrap();
    save_pdf(&mut doc)
}

#[allow(deprecated)]
fn build_encrypted_r5(owner: &str, user: &str, texts: &[&str]) -> Vec<u8> {
    let mut doc = build_pdf(texts);
    let filter: Arc<dyn CryptFilter> = Arc::new(Aes256CryptFilter);
    let state = EncryptionState::try_from(EncryptionVersion::R5 {
        encrypt_metadata: true,
        crypt_filters: BTreeMap::from([(b"StdCF".to_vec(), filter)]),
        file_encryption_key: &[0x19u8; 32],
        stream_filter: b"StdCF".to_vec(),
        string_filter: b"StdCF".to_vec(),
        owner_password: owner,
        user_password: user,
        permissions: Permissions::all(),
    })
    .unwrap();
    doc.encrypt(&state).unwrap();
    save_pdf(&mut doc)
}

fn build_encrypted_r6(owner: &str, user: &str, texts: &[&str]) -> Vec<u8> {
    let mut doc = build_pdf(texts);
    let filter: Arc<dyn CryptFilter> = Arc::new(Aes256CryptFilter);
    let state = EncryptionState::try_from(EncryptionVersion::V5 {
        encrypt_metadata: true,
        crypt_filters: BTreeMap::from([(b"StdCF".to_vec(), filter)]),
        file_encryption_key: &[0x91u8; 32],
        stream_filter: b"StdCF".to_vec(),
        string_filter: b"StdCF".to_vec(),
        owner_password: owner,
        user_password: user,
        permissions: Permissions::all(),
    })
    .unwrap();
    doc.encrypt(&state).unwrap();
    save_pdf(&mut doc)
}

fn run_frames(commands: &[Value], forbidden_secret: Option<&str>) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-pdf-password-recovery"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for cmd in commands {
        writeln!(stdin, "{cmd}").unwrap();
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "exit: {:?}, stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if let Some(secret) = forbidden_secret {
        assert!(!stdout.contains(secret), "secret leaked to stdout");
        assert!(!stderr.contains(secret), "secret leaked to stderr");
    }
    stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn start_and_input(config: Value, staged: &Path, input_id: &str, source_path: &str) -> Vec<Value> {
    vec![
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "pdf-protocol-test",
            "config": config
        }),
        json!({
            "type": "input",
            "input_id": input_id,
            "staged_path": staged,
            "metadata": {"source_path": source_path}
        }),
        json!({"type": "finish"}),
    ]
}

#[test]
fn protocol_decrypts_all_standard_revisions_without_leaking_password() {
    let cases: Vec<(&str, i64, i64, Vec<u8>, &str)> = vec![
        (
            "r2",
            1,
            2,
            build_encrypted_r2("OWNER_R2_SECRET", "USER_R2_SECRET_99", &["Evidence R2 Page 1"]),
            "USER_R2_SECRET_99",
        ),
        (
            "r3",
            2,
            3,
            build_encrypted_r3("OWNER_R3_SECRET", "USER_R3_SECRET_99", &["Evidence R3 Page 1", "Evidence R3 Page 2"]),
            "USER_R3_SECRET_99",
        ),
        (
            "r4",
            4,
            4,
            build_encrypted_r4("OWNER_R4_SECRET", "USER_R4_SECRET_99", &["Evidence R4 AES128"]),
            "USER_R4_SECRET_99",
        ),
        (
            "r5",
            5,
            5,
            build_encrypted_r5("OWNER_R5_SECRET", "USER_R5_SECRET_99", &["Evidence R5 AES256"]),
            "USER_R5_SECRET_99",
        ),
        (
            "r6",
            5,
            6,
            build_encrypted_r6("OWNER_R6_SECRET", "USER_R6_SECRET_99", &["Evidence R6 AES256"]),
            "USER_R6_SECRET_99",
        ),
    ];

    for (label, expected_v, expected_r, bytes, secret) in cases {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join(format!("{label}.pdf"));
        let out = dir.path().join("output");
        fs::create_dir(&out).unwrap();
        fs::write(&staged, &bytes).unwrap();

        let frames = run_frames(
            &start_and_input(
                json!({"password": secret, "outputDirectory": out}),
                &staged,
                &format!("pdf-{label}"),
                &format!("evidence/case-{label}.pdf"),
            ),
            Some(secret),
        );

        assert_eq!(frames[0]["type"], "ready");
        assert_eq!(frames[0]["capabilities"]["pdf"], true);

        let artifact = frames.iter().find(|f| f["type"] == "artifact").unwrap();
        let derived = frames.iter().find(|f| f["type"] == "derived_file").unwrap();
        let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();

        assert_eq!(artifact["artifact"]["type"], "file.decrypted");
        assert_eq!(artifact["artifact"]["sensitivity"], "restricted");
        let attrs = &artifact["artifact"]["attributes"];
        assert_eq!(attrs["decryption_state"], "decrypted");
        assert_eq!(attrs["decryption_authenticated"], true);
        assert_eq!(attrs["pdf_encryption_version"], expected_v);
        assert_eq!(attrs["pdf_encryption_revision"], expected_r);
        assert_eq!(attrs["materialized"], true);

        assert_eq!(derived["relationship"], "decrypted_copy");
        assert_eq!(derived["mime_type"], "application/pdf");
        assert_eq!(derived["name"], "recovered.pdf");

        let saved_bytes = fs::read(derived["path"].as_str().unwrap()).unwrap();
        assert!(saved_bytes.starts_with(b"%PDF-"));
        assert_eq!(
            hex::encode(Sha256::digest(&saved_bytes)),
            derived["sha256"].as_str().unwrap()
        );
        let reloaded = Document::load_mem(&saved_bytes).unwrap();
        assert!(!reloaded.is_encrypted());
        assert_eq!(
            reloaded.get_pages().len() as u64,
            attrs["page_count"].as_u64().unwrap()
        );

        assert_eq!(complete["stats"]["artifacts"], 1);
        assert_eq!(complete["stats"]["derived_files"], 1);
        assert_eq!(complete["stats"]["output_bytes"], saved_bytes.len() as u64);
        assert_eq!(complete["stats"]["cancelled"], false);
    }
}

#[test]
fn protocol_handles_permissions_only_auto_unlock_and_secret_required() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Permissions-only PDF (empty user password) unlocked automatically when password omitted.
    let perm_pdf = dir.path().join("permissions_only.pdf");
    fs::write(&perm_pdf, build_encrypted_r4("OWNER_LOCK", "", &["Unlocked Automatically"])).unwrap();
    let out_perm = dir.path().join("out-perm");
    fs::create_dir(&out_perm).unwrap();

    let frames = run_frames(
        &start_and_input(
            json!({"outputDirectory": out_perm}),
            &perm_pdf,
            "perm-1",
            "evidence/permissions.pdf",
        ),
        Some("OWNER_LOCK"),
    );
    let artifact = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    let derived = frames.iter().find(|f| f["type"] == "derived_file").unwrap();
    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(artifact["artifact"]["attributes"]["decryption_state"], "decrypted");
    assert_eq!(artifact["artifact"]["attributes"]["materialized"], true);
    assert_eq!(derived["mime_type"], "application/pdf");
    assert_eq!(complete["stats"]["derived_files"], 1);

    // 2. Password-protected PDF with omitted password emits state-only secret_required.
    let locked_pdf = dir.path().join("locked.pdf");
    fs::write(&locked_pdf, build_encrypted_r6("OWNER_PASS", "USER_PASS", &["Protected"])).unwrap();
    let out_locked = dir.path().join("out-locked");
    fs::create_dir(&out_locked).unwrap();

    let frames = run_frames(
        &start_and_input(
            json!({"outputDirectory": out_locked}),
            &locked_pdf,
            "locked-1",
            "evidence/locked.pdf",
        ),
        None,
    );
    let artifact = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert!(!frames.iter().any(|f| f["type"] == "derived_file"));
    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(artifact["artifact"]["sensitivity"], "restricted");
    assert_eq!(artifact["artifact"]["attributes"]["decryption_state"], "secret_required");
    assert_eq!(artifact["artifact"]["attributes"]["pdf_encryption_version"], 5);
    assert_eq!(artifact["artifact"]["attributes"]["pdf_encryption_revision"], 6);
    assert_eq!(artifact["artifact"]["attributes"]["materialized"], false);
    assert_eq!(complete["stats"]["artifacts"], 1);
    assert_eq!(complete["stats"]["derived_files"], 0);
    assert_eq!(fs::read_dir(&out_locked).unwrap().count(), 0);
}

#[test]
fn protocol_wrong_password_unencrypted_symlink_and_unsupported_handler() {
    let dir = tempfile::tempdir().unwrap();

    // Wrong password -> AUTHENTICATION_FAILED, no secret reflected, no output left.
    let locked = dir.path().join("locked.pdf");
    fs::write(&locked, build_encrypted_r6("REAL_OWNER", "REAL_USER", &["Secret"])).unwrap();
    let out_wrong = dir.path().join("out-wrong");
    fs::create_dir(&out_wrong).unwrap();
    let wrong_secret = "WRONG_SECRET_DO_NOT_REFLECT_42";
    let frames = run_frames(
        &start_and_input(
            json!({"password": wrong_secret, "outputDirectory": out_wrong}),
            &locked,
            "wrong-1",
            "evidence/locked.pdf",
        ),
        Some(wrong_secret),
    );
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "AUTHENTICATION_FAILED"));
    assert!(!frames.iter().any(|f| f["type"] == "artifact" || f["type"] == "derived_file"));
    assert_eq!(fs::read_dir(&out_wrong).unwrap().count(), 0);

    // Unencrypted PDF -> not_encrypted, 0 derived files.
    let plain = dir.path().join("plain.pdf");
    let mut plain_doc = build_pdf(&["Plain Page"]);
    fs::write(&plain, save_pdf(&mut plain_doc)).unwrap();
    let out_plain = dir.path().join("out-plain");
    fs::create_dir(&out_plain).unwrap();
    let frames = run_frames(
        &start_and_input(
            json!({"outputDirectory": out_plain}),
            &plain,
            "plain-1",
            "evidence/plain.pdf",
        ),
        None,
    );
    let artifact = frames.iter().find(|f| f["type"] == "artifact").unwrap();
    assert_eq!(artifact["artifact"]["attributes"]["decryption_state"], "not_encrypted");
    assert_eq!(artifact["artifact"]["attributes"]["materialized"], false);
    assert!(!frames.iter().any(|f| f["type"] == "derived_file"));
    assert_eq!(fs::read_dir(&out_plain).unwrap().count(), 0);

    // Unsupported non-Standard security handler -> UNSUPPORTED_ENCRYPTION.
    let mut pubsec_doc = build_pdf(&["PubSec"]);
    let enc_id = pubsec_doc.add_object(dictionary! {
        "Filter" => "Adobe.PubSec",
        "V" => 4,
        "R" => 4,
    });
    pubsec_doc.trailer.set("Encrypt", Object::Reference(enc_id));
    let pubsec = dir.path().join("pubsec.pdf");
    fs::write(&pubsec, save_pdf(&mut pubsec_doc)).unwrap();
    let out_pubsec = dir.path().join("out-pubsec");
    fs::create_dir(&out_pubsec).unwrap();
    let frames = run_frames(
        &start_and_input(
            json!({"password": "some-password", "outputDirectory": out_pubsec}),
            &pubsec,
            "pubsec-1",
            "evidence/pubsec.pdf",
        ),
        Some("some-password"),
    );
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "UNSUPPORTED_ENCRYPTION"));
    assert_eq!(fs::read_dir(&out_pubsec).unwrap().count(), 0);

    // Symlink staged input -> INVALID_INPUT.
    #[cfg(unix)]
    {
        let link = dir.path().join("symlink.pdf");
        std::os::unix::fs::symlink(&locked, &link).unwrap();
        let out_sym = dir.path().join("out-sym");
        fs::create_dir(&out_sym).unwrap();
        let frames = run_frames(
            &start_and_input(
                json!({"password": "REAL_USER", "outputDirectory": out_sym}),
                &link,
                "sym-1",
                "evidence/symlink.pdf",
            ),
            Some("REAL_USER"),
        );
        assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "INVALID_INPUT"));
        assert_eq!(fs::read_dir(&out_sym).unwrap().count(), 0);
    }
}

#[test]
fn protocol_invalid_config_and_cancellation() {
    let dir = tempfile::tempdir().unwrap();

    // Invalid start config never reflects secret.
    let secret = "CONFIG_SECRET_NEVER_ECHO";
    let frames = run_frames(
        &[
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "bad-cfg",
                "config": {"password": secret, "outputDirectory": "relative/not-abs"}
            }),
            json!({"type": "finish"}),
        ],
        Some(secret),
    );
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");

    // Cancel before input prevents recovery and leaves output directory clean.
    let staged = dir.path().join("cancel.pdf");
    fs::write(&staged, build_encrypted_r3("o", "u", &["Cancel Me"])).unwrap();
    let out = dir.path().join("out-cancel");
    fs::create_dir(&out).unwrap();
    let frames = run_frames(
        &[
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "cancel-run",
                "config": {"password": "u", "outputDirectory": out}
            }),
            json!({"type": "cancel"}),
            json!({
                "type": "input",
                "input_id": "cancel-1",
                "staged_path": staged,
                "metadata": {"source_path": "evidence/cancel.pdf"}
            }),
            json!({"type": "finish"}),
        ],
        None,
    );
    assert!(frames.iter().any(|f| f["type"] == "error" && f["code"] == "CANCELLED"));
    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["cancelled"], true);
    assert_eq!(complete["stats"]["derived_files"], 0);
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
}
