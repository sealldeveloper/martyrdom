use std::sync::{Arc, atomic::AtomicBool};

use aes::Aes128;
use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use martyrdom_browser_chromium::{
    ChromiumDecryptConfig, ChromiumPlatform, CollectingSink, InputMessage, ParseConfig,
    parse_input, parse_input_with_decryption,
};
use pbkdf2::pbkdf2_hmac;
use serde_json::{Map, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn input(fixture_name: &str, basename: &str, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("basename".into(), Value::String(basename.into()));
    metadata.insert("source_path".into(), Value::String(source_path.into()));
    InputMessage {
        input_id: format!("test-{basename}"),
        object_id: Some(500.into()),
        staged_path: fixture(fixture_name),
        companions: Vec::new(),
        metadata,
    }
}

fn parse(input: &InputMessage) -> CollectingSink {
    let mut sink = CollectingSink::default();
    parse_input(
        input,
        ParseConfig {
            progress_interval: 1,
            ..ParseConfig::default()
        },
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    sink
}

fn parse_with_decryption(
    input: &InputMessage,
    decrypt: ChromiumDecryptConfig<'_>,
) -> CollectingSink {
    let mut sink = CollectingSink::default();
    parse_input_with_decryption(
        input,
        ParseConfig::default(),
        decrypt,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    sink
}

fn linux_ciphertext(version: &[u8; 3], password: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut key = [0_u8; 16];
    pbkdf2_hmac::<Sha1>(password, b"saltysalt", 1, &mut key);
    let encrypted = cbc::Encryptor::<Aes128>::new_from_slices(&key, &[b' '; 16])
        .unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext);
    let mut value = version.to_vec();
    value.extend(encrypted);
    value
}

#[test]
fn manifest_declares_every_dedicated_profile_output_and_selector() {
    let manifest: Value = serde_json::from_slice(
        &std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("technique.json"))
            .unwrap(),
    )
    .unwrap();
    let outputs = manifest["outputs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>();
    for output in [
        "web.cookie",
        "web.login",
        "web.autofill",
        "web.session",
        "web.preference",
        "web.top_site",
        "web.shortcut",
        "web.media_history",
    ] {
        assert!(outputs.contains(&output), "missing output {output}");
    }
    let selectors = manifest["selectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|selector| selector["basename"].as_str())
        .collect::<Vec<_>>();
    for basename in [
        "Bookmarks.bak",
        "Cookies",
        "Network Cookies",
        "Extension Cookies",
        "Safe Browsing Cookies",
        "Login Data",
        "Login Data For Account",
        "Web Data",
        "Account Web Data",
        "Preferences",
        "Secure Preferences",
        "Local State",
        "Session",
        "Tabs",
        "Top Sites",
        "Shortcuts",
        "Media History",
    ] {
        assert!(selectors.contains(&basename), "missing selector {basename}");
    }
}

#[test]
fn cookie_artifact_exposes_exact_plaintext_but_never_encrypted_value() {
    let sink = parse(&input(
        "Cookies-modern.sqlite",
        "Cookies",
        "/evidence/Google/Chrome/User Data/Default/Network/Cookies",
    ));
    assert_eq!(sink.artifacts.len(), 1);
    let cookie = &sink.artifacts[0];
    assert_eq!(cookie.artifact_type, "web.cookie");
    assert_eq!(cookie.attributes["host"], ".example.test");
    assert_eq!(cookie.attributes["name"], "sid");
    assert_eq!(cookie.attributes["cookie_store"], "network");
    assert_eq!(cookie.attributes["plaintext_value_present"], true);
    assert!(cookie.attributes["plaintext_value_bytes"].as_i64().unwrap() > 0);
    assert_eq!(cookie.attributes["encrypted_value_present"], true);
    assert!(cookie.attributes["encrypted_value_bytes"].as_i64().unwrap() > 0);
    assert_eq!(cookie.sensitivity, "secret");
    assert_eq!(cookie.provenance.table.as_deref(), Some("cookies"));
    assert_eq!(
        cookie.attributes["value"],
        "PLAINTEXT_COOKIE_SHOULD_NOT_LEAK"
    );
    assert_eq!(
        cookie.attributes["secret_fields"],
        serde_json::json!(["value"])
    );
    let encoded = serde_json::to_string(cookie).unwrap();
    assert!(encoded.contains("PLAINTEXT_COOKIE_SHOULD_NOT_LEAK"));
    assert!(!encoded.contains("ENCRYPTED_COOKIE_SHOULD_NOT_LEAK"));
    assert!(!cookie.attributes.contains_key("encrypted_value"));
}

#[test]
fn cookie_values_preserve_empty_text_and_omit_oversized_or_invalid_text() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("Cookies");
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE cookies(host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB);",
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO cookies(host_key,name,value) VALUES (?1,?2,?3)",
            (".empty.test", "empty", ""),
        )
        .unwrap();
    let oversized = "x".repeat(1024 * 1024 + 1);
    connection
        .execute(
            "INSERT INTO cookies(host_key,name,value) VALUES (?1,?2,?3)",
            (".oversized.test", "oversized", oversized),
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO cookies(host_key,name,value) VALUES (?1,?2,?3)",
            rusqlite::params![".invalid.test", "invalid", vec![0xff_u8, 0xfe]],
        )
        .unwrap();
    drop(connection);

    let mut staged = input(
        "Cookies-modern.sqlite",
        "Cookies",
        "/evidence/Chromium/Default/Cookies",
    );
    staged.staged_path = database;
    let sink = parse(&staged);
    assert_eq!(sink.artifacts.len(), 3);

    let empty = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["name"] == "empty")
        .unwrap();
    assert_eq!(empty.attributes["plaintext_value_present"], true);
    assert_eq!(empty.attributes["plaintext_value_bytes"], 0);
    assert_eq!(empty.attributes["value"], "");
    assert_eq!(empty.sensitivity, "secret");

    let oversized = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["name"] == "oversized")
        .unwrap();
    assert_eq!(oversized.attributes["plaintext_value_present"], true);
    assert_eq!(
        oversized.attributes["plaintext_value_bytes"],
        1024 * 1024 + 1
    );
    assert_eq!(oversized.attributes["plaintext_value_omitted"], true);
    assert_eq!(
        oversized.attributes["plaintext_value_omission_reason"],
        "exceeds_safe_limit"
    );
    assert!(!oversized.attributes.contains_key("value"));

    let invalid = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["name"] == "invalid")
        .unwrap();
    assert_eq!(invalid.attributes["plaintext_value_present"], true);
    assert_eq!(invalid.attributes["plaintext_value_bytes"], 2);
    assert_eq!(invalid.attributes["plaintext_value_omitted"], true);
    assert_eq!(
        invalid.attributes["plaintext_value_omission_reason"],
        "invalid_utf8"
    );
    assert!(!invalid.attributes.contains_key("value"));
}

#[test]
fn decrypted_cookie_flags_require_a_bounded_utf8_value() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("Cookies");
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE meta(key TEXT PRIMARY KEY,value INTEGER);\
             INSERT INTO meta VALUES('version',23);\
             CREATE TABLE cookies(host_key TEXT,name TEXT,value TEXT,encrypted_value BLOB);",
        )
        .unwrap();
    let invalid = linux_ciphertext(b"v10", b"peanuts", &[0xff, 0xfe]);
    let oversized_plaintext = vec![b'x'; 1024 * 1024 + 1];
    let oversized = linux_ciphertext(b"v10", b"peanuts", &oversized_plaintext);
    connection
        .execute(
            "INSERT INTO cookies VALUES('.invalid.test','invalid','',?1)",
            [invalid],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO cookies VALUES('.oversized.test','oversized','',?1)",
            [oversized],
        )
        .unwrap();
    drop(connection);
    let mut evidence = input(
        "Cookies-modern.sqlite",
        "Cookies",
        "/home/alice/.config/chromium/Default/Cookies",
    );
    evidence.staged_path = database;
    let sink = parse_with_decryption(
        &evidence,
        ChromiumDecryptConfig {
            enabled: true,
            platform: ChromiumPlatform::Linux,
            ..Default::default()
        },
    );
    for cookie in &sink.artifacts {
        assert_eq!(
            cookie.attributes["decryption_state"],
            "decrypted_value_omitted"
        );
        assert_eq!(cookie.attributes["decrypted_value_omitted"], true);
        assert!(!cookie.attributes.contains_key("value_decrypted"));
        assert!(!cookie.attributes.contains_key("value"));
    }
    assert_eq!(
        sink.artifacts
            .iter()
            .find(|artifact| artifact.attributes["name"] == "invalid")
            .unwrap()
            .attributes["decrypted_value_omission_reason"],
        "invalid_utf8"
    );
    assert_eq!(
        sink.artifacts
            .iter()
            .find(|artifact| artifact.attributes["name"] == "oversized")
            .unwrap()
            .attributes["decrypted_value_omission_reason"],
        "exceeds_safe_limit"
    );
}

#[test]
fn partial_cookie_schema_still_emits_metadata_with_warnings() {
    let sink = parse(&input(
        "Cookies-partial.sqlite",
        "Cookies",
        "/evidence/Chromium/Default/Cookies",
    ));
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(sink.artifacts[0].attributes["host"], ".legacy.test");
    assert!(
        !sink.artifacts[0]
            .attributes
            .contains_key("encrypted_value_present")
    );
    assert!(sink.warnings.iter().any(|warning| {
        warning.code == "PARTIAL_SCHEMA" && warning.message.contains("creation_utc")
    }));
}

#[test]
fn login_parser_surfaces_usage_but_never_password_bytes() {
    let sink = parse(&input(
        "LoginData-modern.sqlite",
        "Login Data",
        "/evidence/Microsoft/Edge/User Data/Profile 2/Login Data",
    ));
    assert_eq!(sink.artifacts.len(), 1);
    let login = &sink.artifacts[0];
    assert_eq!(login.artifact_type, "web.login");
    assert_eq!(login.attributes["origin_url"], "https://login.example");
    assert_eq!(login.attributes["username"], "user@example.test");
    assert_eq!(login.attributes["times_used"], 7);
    assert_eq!(login.attributes["password_value_present"], true);
    assert!(login.attributes["password_value_bytes"].as_i64().unwrap() > 0);
    assert_eq!(login.attributes["browser"], "Microsoft Edge");
    assert_eq!(login.attributes["profile"], "Profile 2");
    let encoded = serde_json::to_string(login).unwrap();
    assert!(!encoded.contains("PASSWORD_BLOB_SHOULD_NOT_LEAK"));
    assert!(!login.attributes.contains_key("password_value"));
}

#[test]
fn web_data_emits_form_address_and_payment_metadata_without_card_secret() {
    let sink = parse(&input(
        "WebData-modern.sqlite",
        "Web Data",
        "/evidence/BraveSoftware/Brave-Browser/User Data/Default/Web Data",
    ));
    assert_eq!(sink.artifacts.len(), 9);
    assert!(
        sink.artifacts
            .iter()
            .all(|artifact| artifact.artifact_type == "web.autofill")
    );
    let kinds = sink
        .artifacts
        .iter()
        .filter_map(|artifact| artifact.attributes["record_kind"].as_str())
        .collect::<Vec<_>>();
    for expected in [
        "form_value",
        "local_card",
        "masked_server_card",
        "legacy_address",
        "address_name",
        "address_email",
        "address_phone",
        "address",
        "address_token",
    ] {
        assert!(kinds.contains(&expected), "missing {expected}");
    }
    let card = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["record_kind"] == "local_card")
        .unwrap();
    assert_eq!(card.attributes["name_on_card"], "Example Person");
    assert_eq!(card.attributes["card_number_encrypted_present"], true);
    assert!(
        card.attributes["card_number_encrypted_bytes"]
            .as_i64()
            .unwrap()
            > 0
    );
    let encoded = serde_json::to_string(&sink.artifacts).unwrap();
    assert!(!encoded.contains("CARD_SECRET_SHOULD_NOT_LEAK"));
    assert!(!encoded.contains("card_number_encrypted\":"));
}

#[test]
fn preferences_and_local_state_are_curated_and_omit_protected_keys() {
    let preferences = parse(&input(
        "Preferences-modern.json",
        "Preferences",
        "/evidence/Google/Chrome/User Data/Default/Preferences",
    ));
    assert!(preferences.artifacts.len() >= 10);
    assert!(
        preferences
            .artifacts
            .iter()
            .all(|artifact| artifact.artifact_type == "web.preference")
    );
    assert!(preferences.artifacts.iter().any(|artifact| {
        artifact.attributes["name"] == "browser.last_clear_browsing_data_time"
            && artifact.timestamp.as_deref() == Some("2023-01-02T03:04:01.123456Z")
    }));
    assert!(preferences.artifacts.iter().any(|artifact| {
        artifact.attributes["record_kind"] == "account"
            && artifact.attributes["email"] == "account@example.test"
    }));
    let preferences_json = serde_json::to_string(&preferences.artifacts).unwrap();
    assert!(!preferences_json.contains("PREFERENCE_SECRET_SHOULD_NOT_LEAK"));

    let local_state = parse(&input(
        "LocalState-modern.json",
        "Local State",
        "/evidence/Google/Chrome/User Data/Local State",
    ));
    assert_eq!(local_state.artifacts.len(), 2);
    assert!(local_state.artifacts.iter().any(|artifact| {
        artifact.attributes["profile"] == "Default"
            && artifact.attributes["profile_dir"] == "Default"
            && artifact.attributes["profile_name"] == "Person 1"
            && artifact.attributes["profile_path"] == "/evidence/Google/Chrome/User Data/Default"
    }));
    assert!(local_state.artifacts.iter().any(|artifact| {
        artifact.attributes["profile"] == "Profile 1"
            && artifact.attributes["profile_dir"] == "Profile 1"
            && artifact.attributes["profile_path"] == "/evidence/Google/Chrome/User Data/Profile 1"
            && artifact.timestamp.as_deref() == Some("2023-11-14T22:13:21.000000Z")
    }));
    assert!(local_state.artifacts.iter().all(|artifact| {
        artifact.attributes["profile"] != "Local State"
            && !artifact.attributes["profile_path"]
                .as_str()
                .unwrap()
                .contains("/Local State/")
            && artifact.provenance.source == "/evidence/Google/Chrome/User Data/Local State"
    }));
    let local_state_json = serde_json::to_string(&local_state.artifacts).unwrap();
    assert!(!local_state_json.contains("LOCAL_STATE_SECRET_SHOULD_NOT_LEAK"));
    assert!(!local_state_json.contains("encrypted_key"));
}

#[test]
fn opera_gx_local_state_does_not_invent_child_profile_paths() {
    for source in [
        "/Users/u/AppData/Roaming/Opera Software/Opera GX Stable/Local State",
        "/Users/u/Library/Application Support/com.operasoftware.OperaGX/Local State",
    ] {
        let parsed = parse(&input("LocalState-modern.json", "Local State", source));
        assert_eq!(parsed.artifacts.len(), 2);
        assert!(parsed.artifacts.iter().all(|artifact| {
            artifact.attributes["browser"] == "Opera GX"
                && artifact.attributes["profile_path"] == source.trim_end_matches("/Local State")
                && artifact.provenance.source == source
        }));
    }
}

#[test]
fn top_sites_shortcuts_and_media_history_have_dedicated_outputs() {
    let top_sites = parse(&input(
        "TopSites-modern.sqlite",
        "Top Sites",
        "/evidence/Google/Chrome/User Data/Default/Top Sites",
    ));
    assert_eq!(top_sites.artifacts.len(), 1);
    assert_eq!(top_sites.artifacts[0].artifact_type, "web.top_site");
    assert_eq!(top_sites.artifacts[0].attributes["url_rank"], 0);

    let shortcuts = parse(&input(
        "Shortcuts-modern.sqlite",
        "Shortcuts",
        "/evidence/Google/Chrome/User Data/Default/Shortcuts",
    ));
    assert_eq!(shortcuts.artifacts.len(), 1);
    assert_eq!(shortcuts.artifacts[0].artifact_type, "web.shortcut");
    assert_eq!(
        shortcuts.artifacts[0].attributes["typed_text"],
        "example query"
    );
    assert_eq!(shortcuts.artifacts[0].attributes["number_of_hits"], 12);

    let media = parse(&input(
        "MediaHistory-modern.sqlite",
        "Media History",
        "/evidence/Google/Chrome/User Data/Default/Media History",
    ));
    assert_eq!(media.artifacts.len(), 3);
    assert!(
        media
            .artifacts
            .iter()
            .all(|artifact| artifact.artifact_type == "web.media_history")
    );
    assert!(media.artifacts.iter().any(|artifact| {
        artifact.attributes["record_kind"] == "session"
            && artifact.attributes["position_ms"] == 595_280
    }));
}

#[test]
fn decrypts_linux_profile_cookies_with_host_binding() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("Cookies");
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE meta(key TEXT PRIMARY KEY,value INTEGER);\
             INSERT INTO meta VALUES('version',24);\
             CREATE TABLE cookies(host_key TEXT,name TEXT,value TEXT,encrypted_value BLOB);",
        )
        .unwrap();
    let host = ".decrypted.example";
    let mut plaintext = Sha256::digest(host.as_bytes()).to_vec();
    plaintext.extend_from_slice(b"cookie-secret");
    let encrypted = linux_ciphertext(b"v10", b"peanuts", &plaintext);
    connection
        .execute(
            "INSERT INTO cookies VALUES(?1,'sid','',?2)",
            rusqlite::params![host, encrypted],
        )
        .unwrap();
    drop(connection);
    let mut evidence = input(
        "Cookies-modern.sqlite",
        "Cookies",
        "/home/alice/.config/chromium/Default/Cookies",
    );
    evidence.staged_path = database;
    let sink = parse_with_decryption(
        &evidence,
        ChromiumDecryptConfig {
            enabled: true,
            ..Default::default()
        },
    );
    let cookie = &sink.artifacts[0];
    assert_eq!(cookie.attributes["value"], "cookie-secret");
    assert_eq!(
        cookie.attributes["secret_fields"],
        serde_json::json!(["value"])
    );
    assert_eq!(cookie.attributes["value_decrypted"], true);
    assert_eq!(cookie.attributes["decryption_state"], "decrypted");
    assert_eq!(
        cookie.attributes["decryption_method"],
        "linux_v10_basic_store_aes128_cbc"
    );
    assert_eq!(cookie.attributes["decryption_authenticated"], false);
    assert!(!cookie.attributes.contains_key("encrypted_value"));
}

#[test]
fn unknown_cookie_schema_requires_a_host_binding_digest() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("Cookies");
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE cookies(host_key TEXT,name TEXT,value TEXT,encrypted_value BLOB);",
        )
        .unwrap();
    let host = ".unknown-version.example";
    let unbound = linux_ciphertext(b"v10", b"peanuts", b"must-not-emit");
    let mut bound_plaintext = Sha256::digest(host.as_bytes()).to_vec();
    bound_plaintext.extend_from_slice(b"bound-cookie");
    let bound = linux_ciphertext(b"v10", b"peanuts", &bound_plaintext);
    connection
        .execute(
            "INSERT INTO cookies VALUES(?1,'unbound','',?2),(?1,'bound','',?3)",
            rusqlite::params![host, unbound, bound],
        )
        .unwrap();
    drop(connection);
    let mut evidence = input(
        "Cookies-modern.sqlite",
        "Cookies",
        "/home/alice/.config/chromium/Default/Cookies",
    );
    evidence.staged_path = database;
    let sink = parse_with_decryption(
        &evidence,
        ChromiumDecryptConfig {
            enabled: true,
            ..Default::default()
        },
    );
    let unbound = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["name"] == "unbound")
        .unwrap();
    assert_eq!(
        unbound.attributes["decryption_state"],
        "schema_version_unknown"
    );
    assert!(!unbound.attributes.contains_key("value"));
    let bound = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["name"] == "bound")
        .unwrap();
    assert_eq!(bound.attributes["value"], "bound-cookie");
    assert_eq!(
        bound.attributes["secret_fields"],
        serde_json::json!(["value"])
    );
}

#[test]
fn decrypts_linux_profile_login_with_ephemeral_keyring_secret() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("Login Data");
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE logins(origin_url TEXT,username_value TEXT,password_value BLOB);",
        )
        .unwrap();
    // ICC validation recovered a raw 24-byte GNOME keyring secret. This synthetic
    // value exercises the same PBKDF2 input shape without embedding evidence.
    let raw_keyring_secret = "raw-keyring-secret-12345";
    assert_eq!(raw_keyring_secret.len(), 24);
    let encrypted = linux_ciphertext(b"v11", raw_keyring_secret.as_bytes(), b"login-secret");
    connection
        .execute(
            "INSERT INTO logins VALUES('https://login.example','alice',?1)",
            [encrypted],
        )
        .unwrap();
    drop(connection);
    let mut evidence = input(
        "LoginData-modern.sqlite",
        "Login Data",
        "/home/alice/.config/google-chrome/Default/Login Data",
    );
    evidence.staged_path = database;
    let sink = parse_with_decryption(
        &evidence,
        ChromiumDecryptConfig {
            enabled: true,
            platform: martyrdom_browser_chromium::ChromiumPlatform::Linux,
            safe_storage_password: Some(raw_keyring_secret),
            master_key: None,
            dpapi: Default::default(),
            linux_keyring: Default::default(),
        },
    );
    let login = &sink.artifacts[0];
    assert_eq!(login.attributes["password"], "login-secret");
    assert_eq!(login.attributes["credentials_decrypted"], true);
    assert_eq!(
        login.attributes["secret_fields"],
        serde_json::json!(["password"])
    );
    assert_eq!(login.sensitivity, "highly_sensitive");
    assert!(
        !serde_json::to_string(login)
            .unwrap()
            .contains(raw_keyring_secret)
    );
}

#[test]
fn alternate_store_basenames_route_to_the_expected_parsers() {
    let directory = tempfile::tempdir().unwrap();

    let cookies_path = directory.path().join("Extension Cookies");
    let connection = rusqlite::Connection::open(&cookies_path).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE cookies(host_key TEXT,name TEXT,value TEXT,encrypted_value BLOB);\
             INSERT INTO cookies VALUES('.extension.test','sid','extension-value',NULL);",
        )
        .unwrap();
    drop(connection);
    for (basename, expected_store) in [
        ("Extension Cookies", "extension"),
        ("Safe Browsing Cookies", "safe_browsing"),
    ] {
        let mut evidence = input(
            "Cookies-modern.sqlite",
            basename,
            &format!("/home/alice/.config/google-chrome/Default/{basename}"),
        );
        evidence.staged_path = cookies_path.clone();
        let sink = parse(&evidence);
        assert_eq!(sink.artifacts[0].artifact_type, "web.cookie");
        assert_eq!(sink.artifacts[0].attributes["cookie_store"], expected_store);
    }

    let logins_path = directory.path().join("Login Data For Account");
    let connection = rusqlite::Connection::open(&logins_path).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE logins(origin_url TEXT);\
             INSERT INTO logins VALUES('https://account-login.test');",
        )
        .unwrap();
    drop(connection);
    let mut login_evidence = input(
        "LoginData-modern.sqlite",
        "Login Data For Account",
        "/home/alice/.config/google-chrome/Default/Login Data For Account",
    );
    login_evidence.staged_path = logins_path;
    let logins = parse(&login_evidence);
    assert_eq!(logins.artifacts[0].artifact_type, "web.login");

    let web_data_path = directory.path().join("Account Web Data");
    let connection = rusqlite::Connection::open(&web_data_path).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE autofill(name TEXT,value TEXT);\
             INSERT INTO autofill VALUES('account-field','account-value');",
        )
        .unwrap();
    drop(connection);
    let mut web_data_evidence = input(
        "WebData-modern.sqlite",
        "Account Web Data",
        "/home/alice/.config/google-chrome/Default/Account Web Data",
    );
    web_data_evidence.staged_path = web_data_path;
    let web_data = parse(&web_data_evidence);
    assert_eq!(web_data.artifacts[0].artifact_type, "web.autofill");
    assert_eq!(web_data.artifacts[0].attributes["name"], "account-field");
}

#[test]
fn password_notes_decrypt_with_parent_association_and_fail_closed() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("Login Data");
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE logins(\
                id INTEGER PRIMARY KEY,origin_url TEXT,username_value TEXT,password_value BLOB\
             );\
             CREATE TABLE password_notes(\
                id INTEGER PRIMARY KEY,parent_id INTEGER,key TEXT,value BLOB,\
                date_created INTEGER,confidential INTEGER\
             );\
             INSERT INTO logins VALUES(7,'https://notes.test','alice',X'');",
        )
        .unwrap();
    let secret = "raw-keyring-secret-12345";
    let good = linux_ciphertext(b"v11", secret.as_bytes(), b"note-secret");
    let orphan = linux_ciphertext(b"v11", secret.as_bytes(), b"orphan-secret");
    let wrong = linux_ciphertext(b"v11", b"different-keyring-secret", b"wrong-key-secret");
    connection
        .execute(
            "INSERT INTO password_notes VALUES(1,7,'good',?1,13217451500000000,1)",
            [good],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO password_notes VALUES(2,999,'orphan',?1,0,0)",
            [orphan],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO password_notes VALUES(3,7,'wrong',?1,0,1)",
            [wrong],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO password_notes VALUES(4,7,'corrupt',?1,0,1)",
            [b"v11broken".as_slice()],
        )
        .unwrap();
    let oversized = vec![b'x'; 1024 * 1024 + 65];
    connection
        .execute(
            "INSERT INTO password_notes VALUES(5,7,'oversized',?1,0,1)",
            [oversized],
        )
        .unwrap();
    drop(connection);

    let mut evidence = input(
        "LoginData-modern.sqlite",
        "Login Data",
        "/home/alice/.config/google-chrome/Default/Login Data",
    );
    evidence.staged_path = database;
    let sink = parse_with_decryption(
        &evidence,
        ChromiumDecryptConfig {
            enabled: true,
            platform: ChromiumPlatform::Linux,
            safe_storage_password: Some(secret),
            master_key: None,
            dpapi: Default::default(),
            linux_keyring: Default::default(),
        },
    );
    let notes = sink
        .artifacts
        .iter()
        .filter(|artifact| artifact.attributes["record_kind"] == "password_note")
        .collect::<Vec<_>>();
    assert_eq!(notes.len(), 5);
    let by_key = |key: &str| {
        notes
            .iter()
            .copied()
            .find(|artifact| artifact.attributes["key"] == key)
            .unwrap()
    };
    let good = by_key("good");
    assert_eq!(good.attributes["password_note"], "note-secret");
    assert_eq!(good.attributes["password_note_decrypted"], true);
    assert_eq!(
        good.attributes["secret_fields"],
        serde_json::json!(["password_note"])
    );
    assert_eq!(good.attributes["parent_login_found"], true);
    assert_eq!(good.attributes["origin_url"], "https://notes.test");
    assert_eq!(good.attributes["confidential"], true);
    assert_eq!(good.sensitivity, "highly_sensitive");
    let orphan = by_key("orphan");
    assert_eq!(orphan.attributes["password_note"], "orphan-secret");
    assert_eq!(orphan.attributes["parent_login_found"], false);
    assert!(!orphan.attributes.contains_key("origin_url"));
    assert_eq!(
        by_key("wrong").attributes["decryption_state"],
        "decryption_failed"
    );
    assert_eq!(
        by_key("corrupt").attributes["decryption_state"],
        "invalid_ciphertext"
    );
    assert_eq!(
        by_key("oversized").attributes["decryption_state"],
        "encrypted_value_exceeds_safe_limit"
    );
    assert!(!by_key("wrong").attributes.contains_key("password_note"));
    assert!(!by_key("corrupt").attributes.contains_key("password_note"));
    assert!(!by_key("oversized").attributes.contains_key("password_note"));
    let serialized = serde_json::to_string(&sink.artifacts).unwrap();
    assert!(!serialized.contains(secret));
    assert!(!serialized.contains("wrong-key-secret"));
}

#[test]
fn legacy_ibans_table_supports_plaintext_and_encrypted_values() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("Web Data");
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE ibans(\
                guid TEXT,use_count INTEGER,use_date INTEGER,value TEXT,value_encrypted BLOB,nickname TEXT\
             );",
        )
        .unwrap();
    let secret = "raw-keyring-secret-12345";
    connection
        .execute(
            "INSERT INTO ibans VALUES('plain',1,0,'PLAIN-IBAN',NULL,'Plain'),\
             ('encrypted',2,0,NULL,?1,'Encrypted')",
            [linux_ciphertext(
                b"v11",
                secret.as_bytes(),
                b"ENCRYPTED-IBAN",
            )],
        )
        .unwrap();
    drop(connection);
    let mut evidence = input(
        "WebData-modern.sqlite",
        "Web Data",
        "/home/alice/.config/google-chrome/Default/Web Data",
    );
    evidence.staged_path = database;
    let sink = parse_with_decryption(
        &evidence,
        ChromiumDecryptConfig {
            enabled: true,
            platform: ChromiumPlatform::Linux,
            safe_storage_password: Some(secret),
            master_key: None,
            dpapi: Default::default(),
            linux_keyring: Default::default(),
        },
    );
    let plain = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["guid"] == "plain")
        .unwrap();
    assert_eq!(plain.attributes["iban"], "PLAIN-IBAN");
    assert_eq!(
        plain.attributes["secret_fields"],
        serde_json::json!(["iban"])
    );
    let encrypted = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["guid"] == "encrypted")
        .unwrap();
    assert_eq!(encrypted.attributes["iban"], "ENCRYPTED-IBAN");
    assert_eq!(encrypted.attributes["decryption_state"], "decrypted");
}

#[test]
fn legacy_credit_cards_support_bounded_plaintext_numbers() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("Web Data");
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE credit_cards(\
                guid TEXT,name_on_card TEXT,expiration_month INTEGER,expiration_year INTEGER,\
                card_number TEXT,date_modified INTEGER,origin TEXT,use_count INTEGER,\
                use_date INTEGER,billing_address_id TEXT,nickname TEXT\
             );\
             INSERT INTO credit_cards VALUES(\
                'legacy-card','Legacy User',1,2030,'4111111111111111',0,'',0,0,'','Legacy'\
             );",
        )
        .unwrap();
    drop(connection);
    let mut evidence = input(
        "WebData-legacy-card.sqlite",
        "Web Data",
        "/home/alice/.config/google-chrome/Default/Web Data",
    );
    evidence.staged_path = database;
    let sink = parse(&evidence);
    let card = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes["guid"] == "legacy-card")
        .unwrap();
    assert_eq!(card.attributes["card_number"], "4111111111111111");
    assert_eq!(
        card.attributes["secret_fields"],
        serde_json::json!(["card_number"])
    );
    assert_eq!(card.attributes["decryption_state"], "stored_plaintext");
}

#[test]
fn web_data_decrypts_scalar_secrets_and_hashes_opaque_values_only() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("Web Data");
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE credit_cards(\
                guid TEXT,name_on_card TEXT,expiration_month INTEGER,expiration_year INTEGER,\
                card_number_encrypted BLOB,date_modified INTEGER,origin TEXT,use_count INTEGER,\
                use_date INTEGER,billing_address_id TEXT,nickname TEXT\
             );\
             CREATE TABLE local_ibans(\
                guid TEXT,use_count INTEGER,use_date INTEGER,value_encrypted BLOB,nickname TEXT\
             );\
             CREATE TABLE local_stored_cvc(\
                guid TEXT,value_encrypted BLOB,last_updated_timestamp INTEGER\
             );\
             CREATE TABLE server_stored_cvc(\
                instrument_id INTEGER,value_encrypted BLOB,last_updated_timestamp INTEGER\
             );\
             CREATE TABLE token_service(\
                service TEXT,encrypted_token BLOB,binding_key BLOB\
             );\
             CREATE TABLE autofill_ai_attributes(\
                entity_guid TEXT,attribute_type TEXT,field_type INTEGER,value_encrypted BLOB,\
                verification_status INTEGER\
             );\
             CREATE TABLE generic_payment_instruments(\
                instrument_id INTEGER,serialized_value_encrypted BLOB\
             );\
             CREATE TABLE payment_instrument_creation_options(\
                id TEXT,serialized_value_encrypted BLOB\
             );",
        )
        .unwrap();
    let secret = "raw-keyring-secret-12345";
    let encrypt = |plaintext: &[u8]| linux_ciphertext(b"v11", secret.as_bytes(), plaintext);
    connection
        .execute(
            "INSERT INTO credit_cards VALUES('card-1','Alice',12,2035,?1,0,'',1,0,'','Primary')",
            [encrypt(b"4111111111111111")],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO local_ibans VALUES('iban-1',2,0,?1,'Savings')",
            [encrypt(b"DE89370400440532013000")],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO local_stored_cvc VALUES('cvc-good',?1,0)",
            [encrypt(b"123")],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO local_stored_cvc VALUES('cvc-wrong',?1,0)",
            [linux_ciphertext(b"v11", b"wrong-keyring", b"999")],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO server_stored_cvc VALUES(42,?1,0)",
            [encrypt(b"456")],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO token_service VALUES('good',?1,?2)",
            rusqlite::params![
                encrypt(b"token-secret"),
                b"BINDING_KEY_MUST_NOT_LEAK".as_slice()
            ],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO token_service VALUES('malformed',?1,NULL)",
            [b"v11bad".as_slice()],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO autofill_ai_attributes VALUES('entity-1','passport',1,?1,2)",
            [encrypt(b"AI-ATTRIBUTE-SECRET")],
        )
        .unwrap();
    let oversized = vec![b'x'; 1024 * 1024 + 65];
    connection
        .execute(
            "INSERT INTO autofill_ai_attributes VALUES('entity-2','oversized',2,?1,0)",
            [oversized],
        )
        .unwrap();
    let opaque_one = b"OPAQUE_PAYMENT_CANARY\x00\xff";
    let opaque_two = b"OPAQUE_CREATION_CANARY\x00\xfe";
    connection
        .execute(
            "INSERT INTO generic_payment_instruments VALUES(77,?1)",
            [encrypt(opaque_one)],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO payment_instrument_creation_options VALUES('create-1',?1)",
            [encrypt(opaque_two)],
        )
        .unwrap();
    drop(connection);

    let mut evidence = input(
        "WebData-modern.sqlite",
        "Web Data",
        "/home/alice/.config/google-chrome/Default/Web Data",
    );
    evidence.staged_path = database;
    let sink = parse_with_decryption(
        &evidence,
        ChromiumDecryptConfig {
            enabled: true,
            platform: ChromiumPlatform::Linux,
            safe_storage_password: Some(secret),
            master_key: None,
            dpapi: Default::default(),
            linux_keyring: Default::default(),
        },
    );
    let kind = |record_kind: &str| {
        sink.artifacts
            .iter()
            .find(|artifact| artifact.attributes["record_kind"] == record_kind)
            .unwrap()
    };
    assert_eq!(
        kind("local_card").attributes["card_number"],
        "4111111111111111"
    );
    assert_eq!(
        kind("local_card").attributes["secret_fields"],
        serde_json::json!(["card_number"])
    );
    assert_eq!(
        kind("local_iban").attributes["iban"],
        "DE89370400440532013000"
    );
    assert_eq!(
        sink.artifacts
            .iter()
            .find(|artifact| artifact.attributes.get("guid")
                == Some(&Value::String("cvc-good".into())))
            .unwrap()
            .attributes["cvc"],
        "123"
    );
    assert_eq!(kind("server_cvc").attributes["cvc"], "456");
    assert_eq!(
        sink.artifacts
            .iter()
            .find(|artifact| {
                artifact.attributes.get("service") == Some(&Value::String("good".into()))
            })
            .unwrap()
            .attributes["token"],
        "token-secret"
    );
    assert_eq!(
        kind("autofill_ai_attribute").attributes["ai_value"],
        "AI-ATTRIBUTE-SECRET"
    );
    let wrong = sink
        .artifacts
        .iter()
        .find(|artifact| {
            artifact.attributes.get("guid") == Some(&Value::String("cvc-wrong".into()))
        })
        .unwrap();
    assert_eq!(wrong.attributes["decryption_state"], "decryption_failed");
    assert!(!wrong.attributes.contains_key("cvc"));
    let malformed = sink
        .artifacts
        .iter()
        .find(|artifact| {
            artifact.attributes.get("service") == Some(&Value::String("malformed".into()))
        })
        .unwrap();
    assert_eq!(
        malformed.attributes["decryption_state"],
        "invalid_ciphertext"
    );
    let oversized = sink
        .artifacts
        .iter()
        .find(|artifact| {
            artifact.attributes.get("entity_guid") == Some(&Value::String("entity-2".into()))
        })
        .unwrap();
    assert_eq!(
        oversized.attributes["decryption_state"],
        "encrypted_value_exceeds_safe_limit"
    );
    let opaque = kind("generic_payment_instrument");
    assert_eq!(
        opaque.attributes["decryption_state"],
        "decrypted_metadata_only"
    );
    assert_eq!(opaque.attributes["decrypted_value_bytes"], opaque_one.len());
    assert_eq!(
        opaque.attributes["decrypted_value_sha256"],
        format!("{:x}", Sha256::digest(opaque_one))
    );
    let opaque_creation = kind("payment_instrument_creation_option");
    assert_eq!(
        opaque_creation.attributes["decryption_state"],
        "decrypted_metadata_only"
    );
    let good_token = sink
        .artifacts
        .iter()
        .find(|artifact| artifact.attributes.get("service") == Some(&Value::String("good".into())))
        .unwrap();
    assert_eq!(good_token.attributes["binding_key_present"], true);
    assert_eq!(
        good_token.attributes["binding_key_decryption_attempted"],
        false
    );
    let serialized = serde_json::to_string(&sink.artifacts).unwrap();
    assert!(!serialized.contains("BINDING_KEY_MUST_NOT_LEAK"));
    assert!(!serialized.contains("OPAQUE_PAYMENT_CANARY"));
    assert!(!serialized.contains("OPAQUE_CREATION_CANARY"));
    assert!(!serialized.contains(secret));
}

#[test]
fn supported_snss_emits_sessions_and_unknown_versions_warn() {
    let supported = parse(&input(
        "Session-supported.snss",
        "Session",
        "/evidence/Google/Chrome/User Data/Default/Sessions/Session_100",
    ));
    assert_eq!(supported.artifacts.len(), 1);
    let session = &supported.artifacts[0];
    assert_eq!(session.artifact_type, "web.session");
    assert_eq!(session.attributes["url"], "https://session.example/");
    assert_eq!(session.attributes["title"], "Session Example");
    assert_eq!(session.attributes["tab_id"], 10);
    assert_eq!(session.provenance.schema_version, Some(3));

    let unsupported = parse(&input(
        "Session-unsupported.snss",
        "Tabs",
        "/evidence/Google/Chrome/User Data/Default/Sessions/Tabs_200",
    ));
    assert!(unsupported.artifacts.is_empty());
    assert!(unsupported.warnings.iter().any(|warning| {
        warning.code == "UNSUPPORTED_SESSION_VERSION" && warning.message.contains("99")
    }));
}
