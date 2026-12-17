//! Opt-in end-to-end acceptance of real offline workers through Martyrdom.
//! The parent runner must build/copy all six executables into a private bin
//! directory. No worker substitutes, listeners, live APIs, or existing evidence
//! are used. All writes and automatic cleanup are confined to this test's tempdir.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use martyrdom_api::{AppState, Config, router};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::time::{Instant, timeout};
use tower::ServiceExt;

const BIN_ENV: &str = "MARTYRDOM_OFFLINE_MODULE_BIN_DIR";
const FORBIDDEN: [&str; 5] = [
    "FAKE_TOKEN_SENTINEL",
    "FAKE_PASSWORD_SENTINEL",
    "FAKE_KEY_SENTINEL",
    "FAKE_AUTH_SENTINEL",
    "FAKE_HASH_SENTINEL",
];
const SLACK_BODY: &str = "Synthetic Slack message <b>not active</b>";
const SIGNAL_BODY: &str = "Synthetic Signal message <b>inert text</b>";
const TELEGRAM_BODY: &str = "Synthetic Telegram message <b>inert text</b>";
const DISCORD_BODY: &str = "Synthetic comma, quote \"and\" multiline\nmessage";
const TEAMS_BODY: &str = "<p>Synthetic Teams text</p><img src=x onerror=alert('not-executed')>";

struct Module {
    service: &'static str,
    id: &'static str,
    package: &'static str,
    binary: &'static str,
    inputs: u64,
    messages: usize,
    stores: usize,
    body: Option<&'static str>,
}

const MODULES: [Module; 6] = [
    Module {
        service: "slack",
        id: "org.martyrdom.chat.slack",
        package: "slack-artifacts",
        binary: "martyrdom-slack-artifacts",
        inputs: 17,
        messages: 18, // One ordinary post + one deleted previous version, then 16 singles.
        stores: 17,
        body: Some(SLACK_BODY),
    },
    Module {
        service: "signal",
        id: "org.martyrdom.chat.signal",
        package: "signal-artifacts",
        binary: "martyrdom-signal-artifacts",
        inputs: 1,
        messages: 1,
        stores: 1,
        body: Some(SIGNAL_BODY),
    },
    Module {
        service: "telegram",
        id: "org.martyrdom.chat.telegram",
        package: "telegram-artifacts",
        binary: "martyrdom-telegram-artifacts",
        inputs: 1,
        messages: 1,
        stores: 1,
        body: Some(TELEGRAM_BODY),
    },
    Module {
        service: "discord",
        id: "org.martyrdom.chat.discord",
        package: "discord-artifacts",
        binary: "martyrdom-discord-artifacts",
        inputs: 2,
        messages: 1,
        stores: 2,
        body: Some(DISCORD_BODY),
    },
    Module {
        service: "teams",
        id: "org.martyrdom.chat.teams",
        package: "teams-artifacts",
        binary: "martyrdom-teams-artifacts",
        inputs: 1,
        messages: 1,
        stores: 1,
        body: Some(TEAMS_BODY),
    },
    Module {
        service: "passwordvault",
        id: "org.martyrdom.password.vault-inventory",
        package: "password-vault-inventory",
        binary: "martyrdom-password-vault-inventory",
        inputs: 1,
        messages: 0,
        stores: 0,
        body: None,
    },
];

struct Fixture {
    directory: PathBuf,
    originals: Vec<(PathBuf, Vec<u8>)>,
}

struct Admission {
    case_id: String,
    source_id: String,
}

// Deliberately never dump response bodies, artifact payloads, or raw worker
// frames on failure. Only bounded, control-free job/run diagnostics are shown.
fn diagnostic(value: &Value) -> String {
    let mut text = value.as_str().unwrap_or("").to_owned();
    for sentinel in FORBIDDEN {
        text = text.replace(sentinel, "[redacted synthetic sentinel]");
    }
    text.chars()
        .take(320)
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

fn job_messages(jobs: &[Value], runs: &[Value]) -> String {
    jobs.iter()
        .chain(runs)
        .take(6)
        .map(|job| {
            format!(
                "id={} status={} phase={} message={} error={}",
                diagnostic(&job["id"]),
                diagnostic(&job["status"]),
                diagnostic(&job["phase"]),
                diagnostic(&job["message"]),
                diagnostic(&job["error"]),
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

async fn request(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
    expected: StatusCode,
) -> Value {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
        .unwrap();
    let (status, value) = timeout(Duration::from_secs(10), async {
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert!(
            bytes.len() <= 2 * 1024 * 1024,
            "bounded fixture response exceeded 2 MiB"
        );
        let value: Value = serde_json::from_slice(&bytes).expect("JSON API response");
        (status, value)
    })
    .await
    .expect("in-process API request exceeded its 10-second deadline");
    assert!(
        status == expected,
        "{uri}: HTTP {status}, expected {expected}; error={}",
        diagnostic(&value["error"]),
    );
    value
}

async fn get(app: &Router, uri: &str) -> Value {
    request(app, Method::GET, uri, None, StatusCode::OK).await
}

async fn wait_complete(app: &Router, admission: &Admission) -> (Value, Value) {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let sources = get(app, &format!("/cases/{}/data-sources", admission.case_id)).await;
        let source = sources
            .as_array()
            .unwrap()
            .iter()
            .find(|source| source["id"] == admission.source_id)
            .expect("admitted source remains present");
        let jobs = get(app, &format!("/cases/{}/jobs", admission.case_id)).await;
        let runs = get(
            app,
            &format!(
                "/cases/{}/data-sources/{}/technique-runs",
                admission.case_id, admission.source_id,
            ),
        )
        .await;
        let job_rows = jobs.as_array().unwrap();
        let run_rows = runs.as_array().unwrap();
        let unsuccessful = |row: &Value| {
            matches!(
                row["status"].as_str(),
                Some("failed" | "cancelled" | "skipped" | "interrupted")
            )
        };
        assert!(
            !unsuccessful(source)
                && !job_rows.iter().any(unsuccessful)
                && !run_rows.iter().any(unsuccessful),
            "case={} source={} did not complete: source_status={} source_error={}; {}",
            admission.case_id,
            admission.source_id,
            diagnostic(&source["status"]),
            diagnostic(&source["error"]),
            job_messages(job_rows, run_rows),
        );
        if source["status"] == "ready"
            && job_rows.len() == 2
            && job_rows.iter().all(|job| job["status"] == "complete")
            && run_rows.len() == 1
            && run_rows[0]["status"] == "complete"
        {
            return (source.clone(), runs);
        }
        assert!(
            Instant::now() < deadline,
            "case={} source={} exceeded completion deadline; source_status={}; {}",
            admission.case_id,
            admission.source_id,
            diagnostic(&source["status"]),
            job_messages(job_rows, run_rows),
        );
        tokio::time::sleep_until((Instant::now() + Duration::from_millis(25)).min(deadline)).await;
    }
}

fn write_fixture(fixture: &mut Fixture, relative: &str, bytes: &[u8]) {
    let path = fixture.directory.join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, bytes).unwrap();
    fixture.originals.push((path, bytes.to_vec()));
}

fn write_json(fixture: &mut Fixture, relative: &str, value: Value) {
    write_fixture(fixture, relative, &serde_json::to_vec(&value).unwrap());
}

fn signal_fixture(path: &Path) {
    let db = rusqlite::Connection::open(path).unwrap();
    db.execute_batch(
        "CREATE TABLE messages(id TEXT,conversationId TEXT,sent_at INTEGER,received_at INTEGER,type TEXT,body TEXT,json TEXT);
         CREATE TABLE conversations(id TEXT,json TEXT);",
    ).unwrap();
    let conversation = json!({
        "name": "Synthetic Signal person", "type": "private", "e164": "+15550001111",
        "token": FORBIDDEN[0], "password": FORBIDDEN[1], "key": FORBIDDEN[2],
    })
    .to_string();
    db.execute(
        "INSERT INTO conversations VALUES (?1,?2)",
        rusqlite::params!["fixture-conversation", conversation],
    )
    .unwrap();
    let message = json!({
        "sourceServiceId": "fixture-sender", "quote": {"id": "fixture-previous"},
        "attachments": [{"path": "attachments/fake.txt", "fileName": "fake.txt",
            "contentType": "text/plain", "key": FORBIDDEN[2], "digest": FORBIDDEN[4]}],
        "token": FORBIDDEN[0], "password": FORBIDDEN[1], "auth": FORBIDDEN[3],
    })
    .to_string();
    db.execute(
        "INSERT INTO messages VALUES (?1,?2,?3,?4,?5,?6,?7)",
        rusqlite::params![
            "9007199254740993",
            "fixture-conversation",
            1700000000123_i64,
            1700000000456_i64,
            "incoming",
            SIGNAL_BODY,
            message
        ],
    )
    .unwrap();
    db.close().unwrap();
}

fn synthetic_kdbx_outer_header() -> Vec<u8> {
    // Adapted from password-vault-inventory/tests/support::kdbx, version 3.1.
    // Framing-valid OUTER HEADER ONLY: not a complete encrypted database, not
    // evidence of database integrity, credential recovery, or usable keys.
    let mut bytes = b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5".to_vec();
    bytes.extend_from_slice(&0x0003_0001_u32.to_le_bytes());
    let mut field = |id: u8, payload: &[u8]| {
        bytes.push(id);
        bytes.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        bytes.extend_from_slice(payload);
    };
    field(
        2,
        &[
            0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc,
            0x5a, 0xff,
        ],
    );
    field(3, &0_u32.to_le_bytes());
    let opaque = |sentinel: &str| {
        let mut payload = [0_u8; 32];
        payload[..sentinel.len()].copy_from_slice(sentinel.as_bytes());
        payload
    };
    field(4, &opaque(FORBIDDEN[0]));
    field(5, &opaque(FORBIDDEN[1]));
    field(6, &100_u64.to_le_bytes());
    field(7, &[0xa5; 16]);
    field(8, &opaque(FORBIDDEN[2]));
    field(9, &opaque(FORBIDDEN[4]));
    field(10, &2_u32.to_le_bytes());
    field(0, b"\r\n\r\n");
    bytes
}

fn make_fixture(root: &Path, module: &Module) -> Fixture {
    let mut fixture = Fixture {
        directory: root.join(module.service),
        originals: Vec::new(),
    };
    std::fs::create_dir_all(&fixture.directory).unwrap();
    match module.service {
        "slack" => {
            write_fixture(
                &mut fixture,
                "general/2023-11-14.json",
                include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../crates/martyrdom-chat-forensics/tests/fixtures/slack-messages.json"
                )),
            );
            for day in 15..=30 {
                write_json(
                    &mut fixture,
                    &format!("general/2023-11-{day:02}.json"),
                    json!([{
                        "type": "message", "user": "fixture-user",
                        "ts": format!("17000000{day:02}.000001"),
                        "text": format!("Synthetic Slack daily message {day}"),
                        "token": FORBIDDEN[0], "password": FORBIDDEN[1], "key": FORBIDDEN[2],
                    }]),
                );
            }
        }
        "signal" => {
            let path = fixture.directory.join("db.sqlite");
            signal_fixture(&path);
            let bytes = std::fs::read(&path).unwrap();
            fixture.originals.push((path, bytes));
        }
        "telegram" => write_json(
            &mut fixture,
            "result.json",
            json!({
                "name": "Synthetic Telegram chat", "type": "private_group", "id": 9007199254740993_u64,
                "token": FORBIDDEN[0], "password": FORBIDDEN[1], "key": FORBIDDEN[2],
                "messages": [{"id": 9007199254740995_u64, "type": "message",
                    "date": "2023-11-14T22:13:20", "date_unixtime": "1700000000",
                    "from": "Synthetic person", "from_id": "user7",
                    "text": ["Synthetic Telegram message ", {"type": "bold", "text": "<b>inert text</b>",
                        "token": FORBIDDEN[0]}],
                    "file": "attachments/fake.txt", "photo": "../outside.jpg",
                    "token": FORBIDDEN[0], "password": FORBIDDEN[1], "key": FORBIDDEN[2]}],
            }),
        ),
        "discord" => {
            write_fixture(
                &mut fixture,
                "messages/c9007199254740991/messages.csv",
                include_bytes!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../crates/martyrdom-chat-forensics/tests/fixtures/discord-messages.csv"
                )),
            );
            write_json(
                &mut fixture,
                "messages/c9007199254740991/channel.json",
                json!({
                    "id": "9007199254740991", "type": "DM", "name": "Synthetic DM",
                    "recipients": [{"id": "9007199254740990", "username": "synthetic",
                        "global_name": "Synthetic Person", "token": FORBIDDEN[0]}],
                    "token": FORBIDDEN[0], "password": FORBIDDEN[1], "key": FORBIDDEN[2],
                }),
            );
        }
        "teams" => write_json(
            &mut fixture,
            "teams/messages.json",
            json!({
                "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#chats('fixture')/messages",
                "@odata.nextLink": "https://example.test/never-follow?token=FAKE_TOKEN_SENTINEL",
                "value": [{"@odata.type": "#microsoft.graph.chatMessage", "id": "9007199254740993",
                    "chatId": "fixture", "messageType": "message", "createdDateTime": "2023-11-14T22:13:20Z",
                    "lastEditedDateTime": "2023-11-14T22:13:21Z",
                    "from": {"user": {"id": "fixture-user", "displayName": "Synthetic Person",
                        "token": FORBIDDEN[0]}},
                    "body": {"contentType": "html", "content": TEAMS_BODY, "password": FORBIDDEN[1]},
                    "attachments": [{"name": "fake.txt", "contentType": "text/plain",
                        "contentUrl": "https://synthetic:FAKE_PASSWORD_SENTINEL@example.test/fake.txt?sig=FAKE_TOKEN_SENTINEL#FAKE_AUTH_SENTINEL",
                        "content": FORBIDDEN[2], "hash": FORBIDDEN[4]}],
                    "token": FORBIDDEN[0], "password": FORBIDDEN[1], "key": FORBIDDEN[2]}],
            }),
        ),
        "passwordvault" => write_fixture(
            &mut fixture,
            "synthetic-outer-header-only.kdbx",
            &synthetic_kdbx_outer_header(),
        ),
        _ => unreachable!(),
    }
    assert_eq!(fixture.originals.len() as u64, module.inputs);
    fixture
}

fn attributes(artifact: &Value) -> &Value {
    &artifact["details"]["attributes"]
}

fn of_type<'a>(artifacts: &'a [Value], kind: &str) -> Vec<&'a Value> {
    artifacts
        .iter()
        .filter(|artifact| artifact["type"] == kind)
        .collect()
}

fn assert_artifacts(
    module: &Module,
    admission: &Admission,
    fixture: &Fixture,
    artifacts: &[Value],
) {
    let serialized = serde_json::to_string(artifacts).unwrap();
    for sentinel in FORBIDDEN {
        assert!(
            !serialized.contains(sentinel),
            "{}: forbidden synthetic field leaked",
            module.service
        );
    }
    for artifact in artifacts {
        assert!(
            artifact["dataSourceId"] == admission.source_id,
            "artifact source isolation"
        );
        assert!(
            artifact["parserId"] == module.id,
            "selected parser must own every artifact"
        );
        assert!(
            artifact["provenance"]["parser"] == module.id,
            "real worker parser identity"
        );
        assert!(
            artifact["provenance"]["techniqueId"] == module.id,
            "coordinator parser identity"
        );
        assert!(
            artifact["fileId"].as_str().is_some_and(|id| !id.is_empty()),
            "source file linkage"
        );
        assert!(
            artifact["parserVersion"] == "0.1.0",
            "worker manifest version"
        );
    }
    if module.service == "passwordvault" {
        assert_eq!(artifacts.len(), 1, "one header inventory, not credentials");
        assert!(
            artifacts[0]["type"] == "security.password_store",
            "vault artifact type"
        );
        let attrs = attributes(&artifacts[0]);
        for (key, expected) in [
            ("service_family", "keepass"),
            ("format", "kdbx"),
            ("detected_version", "3.1"),
            ("detection_state", "SIGNATURE_IDENTIFIED"),
            ("header_state", "FRAMING_VALID"),
            ("header_reason", "none"),
        ] {
            assert!(
                attrs[key] == expected,
                "vault outer-header observation: {key}"
            );
        }
        assert!(
            attrs["signature_valid"] == true,
            "vault offset-zero signature"
        );
        for key in [
            "credentials_extracted",
            "decryption_attempted",
            "entry_count_known",
            "database_integrity_assessed",
            "partial_input",
            "prefix_limited",
        ] {
            assert!(attrs[key] == false, "vault must not overclaim: {key}");
        }
        assert!(
            attrs["body"].is_null(),
            "vault inventory must not expose content"
        );
        assert!(
            attrs["file_name"] == "synthetic-outer-header-only.kdbx",
            "honest fixture label"
        );
        return;
    }
    let expected_sources: BTreeSet<String> = fixture
        .originals
        .iter()
        .map(|(path, _)| {
            path.strip_prefix(&fixture.directory)
                .unwrap()
                .to_str()
                .unwrap()
                .replace('\\', "/")
        })
        .collect();
    let mut observed_sources = BTreeSet::new();
    for artifact in artifacts {
        assert!(
            matches!(
                artifact["type"].as_str(),
                Some(
                    "chat.message"
                        | "chat.store"
                        | "chat.conversation"
                        | "chat.contact"
                        | "chat.attachment"
                )
            ),
            "only declared chat types"
        );
        let attrs = attributes(artifact);
        let provenance = &artifact["provenance"];
        assert!(attrs["service"] == module.service, "chat service identity");
        assert!(attrs["schema_version"] == "1", "chat schema identity");
        assert!(
            artifact["details"]["sensitivity"] == "private",
            "chat sensitivity"
        );
        assert!(
            attrs["source_kind"] == "coordinator_source_path",
            "ordinary host source-kind branch"
        );
        assert!(
            provenance["sourceKind"] == attrs["source_kind"],
            "attribute/provenance source-kind agreement"
        );
        let original = attrs["source_file"].as_str().expect("text source identity");
        assert!(
            expected_sources.contains(original),
            "source must be an exact relative original, not staging or a guessed path"
        );
        observed_sources.insert(original.to_owned());
        assert!(
            artifact["source"] == original,
            "coordinator display source preserves original identity"
        );
        for key in ["source", "sourcePath", "inputSourcePath"] {
            assert!(
                provenance[key] == original,
                "worker/coordinator relative original source identity: {key}"
            );
        }
        assert!(
            provenance["sourceFileId"] == artifact["fileId"],
            "original file linkage survives normalization"
        );
        assert!(
            provenance["locator"] == attrs["record_locator"],
            "worker locator survives normalization"
        );
    }
    assert!(
        observed_sources == expected_sources,
        "all admitted original source identities remain represented"
    );
    let messages = of_type(artifacts, "chat.message");
    let stores = of_type(artifacts, "chat.store");
    assert_eq!(
        messages.len(),
        module.messages,
        "{} message observations",
        module.service
    );
    assert_eq!(
        stores.len(),
        module.stores,
        "{} per-input stores",
        module.service
    );
    assert!(
        messages
            .iter()
            .any(|artifact| attributes(artifact)["body"] == module.body.unwrap()),
        "{}: expected fake body survived the full coordinator path",
        module.service
    );
    for message in &messages {
        let expected = if module.service == "teams" {
            "untrusted_html_text"
        } else {
            "plain_text"
        };
        assert!(
            attributes(message)["content_format"] == expected,
            "explicit inert body representation"
        );
    }
    for store in &stores {
        assert!(
            attributes(store)["state"] == "parsed",
            "supported input must actually parse"
        );
        assert!(
            attributes(store)["message_count"].is_u64(),
            "parsed store message count"
        );
    }
    let expected_attachments = if module.service == "telegram" { 2 } else { 1 };
    let attachments = of_type(artifacts, "chat.attachment");
    assert_eq!(attachments.len(), expected_attachments);
    for artifact in &attachments {
        assert!(
            attributes(artifact)["recovered"] == false,
            "reference is not recovered content"
        );
    }
    if matches!(module.service, "slack" | "discord" | "teams") {
        assert!(
            attachments.iter().all(|artifact| {
                attributes(artifact)["reference"] == "https://example.test/fake.txt"
                    && attributes(artifact)["reference_kind"] == "remote_link"
            }),
            "URL userinfo, query and fragment must be removed before persistence"
        );
    } else {
        assert!(
            attachments.iter().any(|artifact| {
                attributes(artifact)["reference"] == "attachments/fake.txt"
                    && attributes(artifact)["reference_kind"] == "relative_path"
            }),
            "clean relative attachment reference"
        );
    }
    if module.service == "slack" {
        assert_eq!(
            of_type(artifacts, "chat.conversation").len(),
            0,
            "directory label is not a platform conversation"
        );
        assert_eq!(of_type(artifacts, "chat.contact").len(), 0);
        for observation in messages.iter().chain(&attachments) {
            let attrs = attributes(observation);
            assert!(
                attrs.get("conversation_id").is_none(),
                "Slack directory name must not become a platform ID"
            );
            assert!(
                attrs["conversation_key"] == "general"
                    && attrs["conversation_key_kind"] == "export_directory"
                    && attrs["source_directory"] == "general"
                    && attrs["conversation_name"] == "general",
                "explicitly directory-derived Slack grouping"
            );
        }
        let expected: BTreeSet<_> = (14..=30)
            .map(|day| format!("general/2023-11-{day:02}.json"))
            .collect();
        let files: BTreeSet<_> = stores
            .iter()
            .map(|store| {
                attributes(store)["source_file"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert_eq!(
            files, expected,
            "all 17 daily inputs must survive selection/batching"
        );
        let mut batches = BTreeMap::new();
        for store in &stores {
            let worker = store["provenance"]["workerRunId"]
                .as_str()
                .expect("real worker run identity");
            *batches.entry(worker).or_insert(0_usize) += 1;
            let file = attributes(store)["source_file"].as_str().unwrap();
            let expected_count = if file.ends_with("14.json") { 2 } else { 1 };
            assert!(
                attributes(store)["message_count"] == expected_count,
                "per-file Slack observation count"
            );
        }
        let mut sizes = batches.into_values().collect::<Vec<_>>();
        sizes.sort_unstable();
        assert_eq!(
            sizes,
            [1, 16],
            "ordinary coordinator must split exact chat batches at 16"
        );
        let locators: BTreeSet<_> = messages
            .iter()
            .map(|message| {
                (
                    attributes(message)["source_file"].as_str().unwrap(),
                    attributes(message)["record_locator"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            locators.len(),
            18,
            "no duplicated/dropped actual Slack observations across batches"
        );
        assert!(
            locators.contains(&("general/2023-11-14.json", "$[0]"))
                && locators.contains(&("general/2023-11-14.json", "$[1].previous_message")),
            "base fixture emits the post and actual previous version, not an envelope post"
        );
        let previous = messages
            .iter()
            .copied()
            .find(|message| {
                attributes(message)["source_file"] == "general/2023-11-14.json"
                    && attributes(message)["record_locator"] == "$[1].previous_message"
            })
            .expect("one actual deleted previous-version observation");
        let previous_attrs = attributes(previous);
        assert!(
            previous_attrs["message_type"] == "export_deleted_previous_version"
                && previous_attrs["body"] == "Synthetic exported previous message"
                && previous_attrs["message_id"] == "1700000000.000099"
                && previous_attrs["timestamp_raw"] == "1700000000.000099"
                && previous_attrs["timestamp_format"] == "unix_decimal_seconds",
            "deleted previous version retains original identity, body and post time"
        );
        assert!(
            previous_attrs["event_type"] == "message_deleted"
                && previous_attrs["deleted"] == true
                && previous_attrs["event_timestamp_raw"] == "1700000002.000004"
                && previous_attrs["deletion_timestamp_raw"] == "1700000002.000004"
                && previous_attrs["event_timestamp_format"] == "unix_decimal_seconds"
                && previous_attrs["deletion_timestamp_format"] == "unix_decimal_seconds",
            "envelope event/deletion time is separate from the original post timestamp"
        );
        assert!(
            previous["timestamp"] == "2023-11-14T22:13:20.000099Z",
            "normalized time uses original post time"
        );
        assert!(
            messages.iter().all(
                |message| attributes(message)["message_id"] != "1700000002.000004"
                    && attributes(message)["message_type"] != "deletion_reference"
            ),
            "deletion envelope with a supplied previous message must not invent another observation"
        );
        for day in 15..=30 {
            let file = format!("general/2023-11-{day:02}.json");
            assert!(
                locators
                    .iter()
                    .any(|(source, locator)| *source == file && *locator == "$[0]"),
                "each small daily input has its exact locator"
            );
            let id = format!("17000000{day:02}.000001");
            assert_eq!(
                messages
                    .iter()
                    .filter(|message| attributes(message)["message_id"] == id)
                    .count(),
                1,
                "each extra daily message ID must appear exactly once"
            );
        }
    } else {
        assert_eq!(of_type(artifacts, "chat.conversation").len(), 1);
        let expected_contacts = usize::from(module.service != "telegram");
        assert_eq!(of_type(artifacts, "chat.contact").len(), expected_contacts);
        let message = attributes(messages[0]);
        let expected_id = if module.service == "telegram" {
            "9007199254740995"
        } else {
            "9007199254740993"
        };
        assert!(
            message["message_id"] == expected_id,
            "lossless string message ID beyond 2^53"
        );
        let format = if module.service == "teams" {
            "untrusted_html_text"
        } else {
            "plain_text"
        };
        assert!(
            message["content_format"] == format,
            "body must remain explicitly inert text"
        );
        // JSON preserves untrusted text; UI escaping/rendering is a separate
        // acceptance surface. This test deliberately does not claim UI safety.
        if module.service == "telegram" {
            assert!(
                attachments
                    .iter()
                    .any(
                        |artifact| attributes(artifact)["reference_kind"] == "omitted_unsafe"
                            && attributes(artifact)["reference"].is_null()
                    ),
                "parent traversal reference omitted"
            );
        }
        if module.service == "discord" {
            assert!(
                message["scope"] == "account_owner_sent_messages_only",
                "honest Discord export scope"
            );
            for observation in messages.iter().chain(&attachments) {
                let attrs = attributes(observation);
                assert!(
                    attrs["conversation_id"] == "9007199254740991",
                    "conventional numeric c<ID> channel identity"
                );
                assert!(
                    attrs["conversation_key"] == "messages/c9007199254740991"
                        && attrs["conversation_key_kind"] == "export_directory"
                        && attrs["source_directory"] == "messages/c9007199254740991"
                        && attrs["conversation_name"] == "c9007199254740991",
                    "directory-derived grouping remains distinct from the numeric channel ID"
                );
            }
        }
        if module.service == "teams" {
            let conversations = of_type(artifacts, "chat.conversation");
            assert!(
                attributes(conversations[0])["record_locator"] == "$.value[0].chatId"
                    && attributes(conversations[0])["conversation_id"] == "fixture",
                "actual Graph conversation field locator"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires all six real executables in MARTYRDOM_OFFLINE_MODULE_BIN_DIR; synthetic offline acceptance only"]
async fn offline_modules_run_through_coordinator() {
    // Explicit invocation MUST fail, rather than quietly skipping, if setup is
    // incomplete. Never mutate PATH or any process-global environment variable.
    let supplied = std::env::var_os(BIN_ENV).filter(|value| !value.is_empty())
        .expect("set MARTYRDOM_OFFLINE_MODULE_BIN_DIR to a private directory containing all six built executables");
    let binary_dir = PathBuf::from(supplied)
        .canonicalize()
        .expect("MARTYRDOM_OFFLINE_MODULE_BIN_DIR must exist");
    assert!(
        binary_dir.is_dir(),
        "offline worker binary directory is required"
    );
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    for module in &MODULES {
        let binary = binary_dir.join(format!("{}{}", module.binary, std::env::consts::EXE_SUFFIX));
        let metadata = std::fs::symlink_metadata(&binary)
            .unwrap_or_else(|_| panic!("missing required real executable: {}", binary.display()));
        assert!(
            metadata.is_file() && !metadata.file_type().is_symlink(),
            "required executable must be a regular private copy: {}",
            binary.display()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert!(
                metadata.permissions().mode() & 0o111 != 0,
                "worker is not executable: {}",
                binary.display()
            );
        }
        let manifest: Value = serde_json::from_slice(
            &std::fs::read(
                repo.join("techniques")
                    .join(module.package)
                    .join("technique.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(
            manifest["id"] == module.id && manifest["executable"] == json!([module.binary]),
            "use the real unmodified service manifest"
        );
        assert!(manifest["network"] == false, "offline worker manifest");
        let maximum = manifest["selectors"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|selector| selector["maximumBytes"].as_u64())
            .max()
            .unwrap();
        assert_eq!(
            maximum,
            if module.service == "passwordvault" {
                17_179_869_184
            } else {
                33_554_432
            }
        );
        // The ordinary host derives start.config.maxInputBytes from this actual
        // manifest. Do not bypass start/config or lower the vault limit here.
    }
    let temporary = tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    let fixtures: Vec<_> = MODULES
        .iter()
        .map(|module| make_fixture(&root.join("fixtures"), module))
        .collect();
    let mut config = Config::for_data_dir(root.join("state"));
    config.technique_bin_dir = Some(binary_dir);
    config.technique_dev_root = Some(repo.join("techniques"));
    let app = router(AppState::bootstrap(config).unwrap());
    let catalog = get(&app, "/techniques").await;
    for module in &MODULES {
        assert!(
            catalog["techniques"]
                .as_array()
                .unwrap()
                .iter()
                .any(|technique| technique["id"] == module.id
                    && technique["enabledByDefault"] == false
                    && technique["supportedSourceKinds"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|kind| kind == "directory")),
            "{} must be available as an opt-in directory technique",
            module.id
        );
    }
    // Admit all six before waiting, retaining every disposable case/source ID.
    // No DELETE requests, evidence writes after fixture construction, or manual
    // analytics/control-store inserts are part of this acceptance path.
    let mut admissions = Vec::new();
    for (module, fixture) in MODULES.iter().zip(&fixtures) {
        let case = request(
            &app,
            Method::POST,
            "/cases",
            Some(json!({
                "name": format!("Synthetic offline {} acceptance", module.service),
            })),
            StatusCode::CREATED,
        )
        .await;
        let case_id = case["id"].as_str().unwrap().to_owned();
        let source = request(
            &app,
            Method::POST,
            &format!("/cases/{case_id}/data-sources"),
            Some(json!({
                "name": format!("Synthetic {} fixture", module.service),
                "kind": "directory", "path": fixture.directory, "techniqueIds": [module.id],
            })),
            StatusCode::ACCEPTED,
        )
        .await;
        assert!(
            source["techniqueIds"] == json!([module.id]),
            "no implicit analysis IDs"
        );
        let source_id = source["id"].as_str().unwrap().to_owned();
        eprintln!(
            "offline acceptance {}: case={} source={}",
            module.service, case_id, source_id
        );
        admissions.push(Admission { case_id, source_id });
    }
    for ((module, fixture), admission) in MODULES.iter().zip(&fixtures).zip(&admissions) {
        let (source, runs) = wait_complete(&app, admission).await;
        let run = &runs[0];
        let jobs = get(&app, &format!("/cases/{}/jobs", admission.case_id)).await;
        let rows = jobs.as_array().unwrap();
        // Captured by the test harness on assertion failure; diagnostics remain
        // bounded and exclude evidence/artifact payloads and synthetic secrets.
        eprintln!(
            "offline completion {}: {}",
            module.service,
            job_messages(rows, runs.as_array().unwrap())
        );
        assert!(run["techniqueId"] == module.id, "exact selected module run");
        assert!(
            run["processed"] == module.inputs,
            "{}: every selected input completed",
            module.service
        );
        let root_jobs: Vec<_> = rows
            .iter()
            .filter(|job| job["techniqueId"].is_null())
            .collect();
        assert_eq!(root_jobs.len(), 1);
        let worker_jobs: Vec<_> = rows
            .iter()
            .filter(|job| !job["techniqueId"].is_null())
            .collect();
        assert_eq!(worker_jobs.len(), 1, "no unrelated automatic analysis");
        assert!(
            worker_jobs[0]["techniqueId"] == module.id
                && worker_jobs[0]["processed"] == module.inputs,
            "selected worker job completed every input"
        );
        assert!(
            run["jobId"] == worker_jobs[0]["id"]
                && worker_jobs[0]["parentJobId"] == root_jobs[0]["id"],
            "normal source/worker job lineage"
        );
        assert!(
            source["fileCount"] == root_jobs[0]["processed"],
            "normal catalog source/job counts agree"
        );
        let files = get(
            &app,
            &format!(
                "/cases/{}/files?data_source_id={}&kind=file&limit=500",
                admission.case_id, admission.source_id
            ),
        )
        .await;
        assert!(
            files["total"] == module.inputs && files["nextCursor"].is_null(),
            "every synthetic regular file was catalogued, with no unrelated files"
        );
        let page = get(
            &app,
            &format!(
                "/cases/{}/artifacts?data_source_id={}&limit=500",
                admission.case_id, admission.source_id
            ),
        )
        .await;
        let artifacts = page["items"].as_array().unwrap();
        assert!(
            page["nextCursor"].is_null(),
            "fixture artifacts must fit one bounded current-results page"
        );
        assert!(
            page["total"] == artifacts.len() as u64,
            "complete current artifact result set"
        );
        assert!(
            !artifacts.is_empty(),
            "real worker must emit persisted artifacts"
        );
        assert!(
            artifacts
                .iter()
                .all(|artifact| artifact["provenance"]["moduleRunId"] == run["id"]),
            "current artifacts belong to the completed normal module run"
        );
        assert!(
            run["artifactCount"] == artifacts.len() as u64
                && source["artifactCount"] == artifacts.len() as u64,
            "promoted artifact counts must agree with normal source/run projections"
        );
        assert_artifacts(module, admission, fixture, artifacts);
        for (path, before) in &fixture.originals {
            assert!(
                std::fs::read(path).unwrap() == *before,
                "{}: synthetic original bytes changed",
                module.service
            );
        }
    }
    let cases = get(&app, "/cases").await;
    assert_eq!(
        cases.as_array().unwrap().len(),
        6,
        "all six cases retained until test teardown"
    );
    for admission in &admissions {
        assert!(
            cases
                .as_array()
                .unwrap()
                .iter()
                .any(|case| case["id"] == admission.case_id),
            "case ID retained"
        );
        let sources = get(&app, &format!("/cases/{}/data-sources", admission.case_id)).await;
        assert_eq!(sources.as_array().unwrap().len(), 1);
        assert!(
            sources[0]["id"] == admission.source_id && sources[0]["status"] == "ready",
            "source ID retained and ready"
        );
    }
}
