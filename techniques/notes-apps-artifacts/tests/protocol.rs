use martyrdom_notes_apps_artifacts::{
    CollectingSink, InputMessage, MAX_BODY_BYTES, ParserConfig, PluginError, parse_input,
};
use rusqlite::Connection;
use serde_json::{Map, Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::TempDir;

fn make_input(input_id: &str, staged_path: PathBuf, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    InputMessage {
        input_id: input_id.into(),
        object_id: None,
        staged_path,
        companions: Vec::new(),
        metadata,
    }
}

fn build_synthetic_notion_db_with_wal(dir: &Path) -> PathBuf {
    let db_path = dir.join("notion.db");
    let conn = Connection::open(&db_path).expect("open notion.db");
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA wal_autocheckpoint = 0;
         CREATE TABLE space (
             id TEXT PRIMARY KEY,
             name TEXT,
             domain TEXT,
             plan_type TEXT,
             created_time INTEGER,
             last_edited_time INTEGER
         );
         CREATE TABLE notion_user (
             id TEXT PRIMARY KEY,
             email TEXT,
             given_name TEXT,
             family_name TEXT
         );
         CREATE TABLE collection (
             id TEXT PRIMARY KEY,
             name TEXT,
             space_id TEXT
         );
         CREATE TABLE block (
             id TEXT PRIMARY KEY,
             type TEXT,
             properties TEXT,
             content TEXT,
             parent_id TEXT,
             parent_table TEXT,
             space_id TEXT,
             alive INTEGER,
             created_time INTEGER,
             last_edited_time INTEGER,
             created_by_id TEXT,
             last_edited_by_id TEXT,
             format TEXT
         );",
    )
    .expect("create notion schema");

    conn.execute(
        "INSERT INTO space (id, name, domain, plan_type, created_time, last_edited_time)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![
            "space-1",
            "Acme Security",
            "acme-sec",
            "enterprise",
            1_700_000_000_000_i64,
            1_700_100_000_000_i64
        ],
    )
    .unwrap();

    conn.execute(
        "INSERT INTO notion_user (id, email, given_name, family_name) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params!["user-1", "alice@acme.example", "Alice", "Forensics"],
    )
    .unwrap();

    conn.execute(
        "INSERT INTO collection (id, name, space_id) VALUES (?1, ?2, ?3)",
        rusqlite::params!["coll-1", r#"[["Incident Runbooks"]]"#, "space-1"],
    )
    .unwrap();

    // Active page with child blocks
    conn.execute(
        "INSERT INTO block (id, type, properties, content, parent_id, parent_table, space_id, alive, created_time, last_edited_time, created_by_id, last_edited_by_id, format)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        rusqlite::params![
            "page-1",
            "page",
            r#"{"title":[["IR Playbook 2025"]]}"#,
            r#"["blk-1","blk-2"]"#,
            "coll-1",
            "collection",
            "space-1",
            1,
            1_700_000_100_000_i64,
            1_700_050_000_000_i64,
            "user-1",
            "user-1",
            r#"{}"#
        ],
    )
    .unwrap();

    conn.execute(
        "INSERT INTO block (id, type, properties, content, parent_id, parent_table, space_id, alive, created_time, last_edited_time, created_by_id, last_edited_by_id, format)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        rusqlite::params![
            "blk-1",
            "header",
            r#"{"title":[["Containment Steps"]]}"#,
            "[]",
            "page-1",
            "block",
            "space-1",
            1,
            1_700_000_100_000_i64,
            1_700_050_000_000_i64,
            "user-1",
            "user-1",
            "{}"
        ],
    )
    .unwrap();

    conn.execute(
        "INSERT INTO block (id, type, properties, content, parent_id, parent_table, space_id, alive, created_time, last_edited_time, created_by_id, last_edited_by_id, format)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        rusqlite::params![
            "blk-2",
            "bulleted_list",
            r#"{"title":[["Isolate host "],["immediately",[["b"]]]]}"#,
            "[]",
            "page-1",
            "block",
            "space-1",
            1,
            1_700_000_100_000_i64,
            1_700_050_000_000_i64,
            "user-1",
            "user-1",
            "{}"
        ],
    )
    .unwrap();

    // Deleted page
    conn.execute(
        "INSERT INTO block (id, type, properties, content, parent_id, parent_table, space_id, alive, created_time, last_edited_time, created_by_id, last_edited_by_id, format)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        rusqlite::params![
            "page-deleted",
            "page",
            r#"{"title":[["Draft Exfil Notes"]]}"#,
            "[]",
            "space-1",
            "space",
            "space-1",
            0,
            1_700_000_200_000_i64,
            1_700_000_300_000_i64,
            "user-1",
            "user-1",
            r#"{"bookmark_link":"https://internal.acme.example/secret"}"#
        ],
    )
    .unwrap();

    // Checkpoint base rows into main DB file.
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .expect("checkpoint");

    // Hold a second connection open with an active read transaction so subsequent writes
    // remain exclusively in the `-wal` file when we copy/inspect the files on disk.
    let reader = Connection::open(&db_path).expect("open reader");
    reader
        .execute_batch("BEGIN DEFERRED; SELECT count(*) FROM block;")
        .unwrap();

    // Write WAL-only records.
    conn.execute(
        "INSERT INTO notion_user (id, email, given_name, family_name) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params!["user-wal", "wal-user@acme.example", "Wal", "Observer"],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO block (id, type, properties, content, parent_id, parent_table, space_id, alive, created_time, last_edited_time, created_by_id, last_edited_by_id, format)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        rusqlite::params![
            "page-wal",
            "page",
            r#"{"title":[["WAL Recovery Evidence"]]}"#,
            "[]",
            "space-1",
            "space",
            "space-1",
            1,
            1_700_200_000_000_i64,
            1_700_200_050_000_i64,
            "user-wal",
            "user-wal",
            "{}"
        ],
    )
    .unwrap();

    // Snapshot raw DB + WAL into a clean copy directory before closing connections
    // (closing both connections would auto-checkpoint WAL).
    let snap_dir = dir.join("snapshot");
    fs::create_dir_all(&snap_dir).unwrap();
    let snap_db = snap_dir.join("notion.db");
    let snap_wal = snap_dir.join("notion.db-wal");
    fs::copy(&db_path, &snap_db).unwrap();
    fs::copy(dir.join("notion.db-wal"), &snap_wal).unwrap();
    assert!(fs::metadata(&snap_wal).unwrap().len() > 0);

    drop(reader);
    drop(conn);
    snap_db
}

fn build_synthetic_joplin_db(dir: &Path) -> PathBuf {
    let db_path = dir.join("database.sqlite");
    let conn = Connection::open(&db_path).expect("open joplin db");
    conn.execute_batch(
        "CREATE TABLE folders (
             id TEXT PRIMARY KEY,
             title TEXT,
             parent_id TEXT
         );
         CREATE TABLE notes (
             id TEXT PRIMARY KEY,
             parent_id TEXT,
             title TEXT,
             body TEXT,
             created_time INTEGER,
             updated_time INTEGER,
             user_created_time INTEGER,
             user_updated_time INTEGER,
             deleted_time INTEGER,
             latitude REAL,
             longitude REAL,
             altitude REAL,
             author TEXT,
             source_url TEXT,
             is_todo INTEGER,
             is_conflict INTEGER,
             source_application TEXT,
             encryption_applied INTEGER,
             encryption_cipher_text TEXT
         );
         CREATE TABLE tags (id TEXT PRIMARY KEY, title TEXT);
         CREATE TABLE note_tags (id TEXT PRIMARY KEY, note_id TEXT, tag_id TEXT);
         CREATE TABLE resources (
             id TEXT PRIMARY KEY,
             title TEXT,
             mime TEXT,
             filename TEXT,
             size INTEGER,
             encryption_applied INTEGER
         );
         CREATE TABLE note_resources (id TEXT PRIMARY KEY, note_id TEXT, resource_id TEXT);
         CREATE TABLE revisions (
             id TEXT PRIMARY KEY,
             item_type INTEGER,
             item_id TEXT,
             item_updated_time INTEGER,
             title_diff TEXT,
             body_diff TEXT,
             metadata_diff TEXT,
             encryption_applied INTEGER,
             encryption_cipher_text TEXT,
             created_time INTEGER,
             updated_time INTEGER
         );",
    )
    .unwrap();

    conn.execute(
        "INSERT INTO folders (id, title, parent_id) VALUES ('fld-root', 'Operations', ''), ('fld-sub', 'Incident 42', 'fld-root')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO tags (id, title) VALUES ('tag-1', 'urgent'), ('tag-2', 'forensics')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO resources (id, title, mime, filename, size, encryption_applied)
         VALUES ('0123456789abcdef0123456789abcdef', 'packet_capture.pcap', 'application/vnd.tcpdump.pcap', 'cap.pcap', 4096, 0)",
        [],
    )
    .unwrap();

    // Active note with geo, tags, resource, source_url
    conn.execute(
        "INSERT INTO notes (id, parent_id, title, body, created_time, updated_time, user_created_time, user_updated_time, deleted_time, latitude, longitude, altitude, author, source_url, is_todo, is_conflict, source_application, encryption_applied, encryption_cipher_text)
         VALUES ('note-1', 'fld-sub', 'Lateral Movement Findings', 'Captured traffic ![cap](:/0123456789abcdef0123456789abcdef)', 1705000000000, 1705003600000, 1705000000000, 1705003600000, 0, 37.7749, -122.4194, 15.0, 'investigator@corp.local', 'https://tickets.corp.local/INC-42', 1, 0, 'net.cozic.joplin-desktop', 0, '')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO note_tags (id, note_id, tag_id) VALUES ('nt-1', 'note-1', 'tag-1'), ('nt-2', 'note-1', 'tag-2')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO note_resources (id, note_id, resource_id) VALUES ('nr-1', 'note-1', '0123456789abcdef0123456789abcdef')",
        [],
    )
    .unwrap();

    // Encrypted & deleted note
    conn.execute(
        "INSERT INTO notes (id, parent_id, title, body, created_time, updated_time, user_created_time, user_updated_time, deleted_time, latitude, longitude, altitude, author, source_url, is_todo, is_conflict, source_application, encryption_applied, encryption_cipher_text)
         VALUES ('note-enc', 'fld-root', '', '', 1705010000000, 1705020000000, 0, 0, 1705030000000, 0.0, 0.0, 0.0, '', '', 0, 0, 'net.cozic.joplin-desktop', 1, 'JED0100002201abc...')",
        [],
    )
    .unwrap();

    // Historical revision for note-1 + non-note revision (item_type = 2 should be skipped)
    conn.execute(
        "INSERT INTO revisions (id, item_type, item_id, item_updated_time, title_diff, body_diff, metadata_diff, encryption_applied, encryption_cipher_text, created_time, updated_time)
         VALUES ('rev-1', 1, 'note-1', 1705001800000, 'Initial Findings Draft', 'Original deleted credentials line before edit', '{\"author\":\"investigator@corp.local\"}', 0, '', 1705001800000, 1705001800000)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO revisions (id, item_type, item_id, item_updated_time, title_diff, body_diff, metadata_diff, encryption_applied, encryption_cipher_text, created_time, updated_time)
         VALUES ('rev-folder', 2, 'fld-root', 1705001900000, 'Folder rename', '', '', 0, '', 1705001900000, 1705001900000)",
        [],
    )
    .unwrap();

    db_path
}

fn build_synthetic_evernote_exb(dir: &Path) -> PathBuf {
    let db_path = dir.join("analyst.exb");
    let conn = Connection::open(&db_path).expect("open evernote exb");
    conn.execute_batch(
        "CREATE TABLE notebook_attr (
             uid INTEGER PRIMARY KEY,
             guid TEXT,
             name TEXT,
             stack TEXT
         );
         CREATE TABLE tag_attr (uid INTEGER PRIMARY KEY, name TEXT);
         CREATE TABLE note_tags (note_uid INTEGER, tag_uid INTEGER);
         CREATE TABLE resource_attr (
             uid INTEGER PRIMARY KEY,
             guid TEXT,
             note_uid INTEGER,
             mime TEXT,
             file_name TEXT,
             data_size INTEGER,
             source_url TEXT
         );
         CREATE TABLE note_attr (
             uid INTEGER PRIMARY KEY,
             guid TEXT,
             title TEXT,
             notebook_uid INTEGER,
             date_created INTEGER,
             date_updated INTEGER,
             date_deleted INTEGER,
             is_deleted INTEGER,
             is_active INTEGER,
             author TEXT,
             source_url TEXT,
             latitude REAL,
             longitude REAL,
             altitude REAL,
             place_name TEXT
         );
         CREATE TABLE note_content (
             uid INTEGER PRIMARY KEY,
             content TEXT
         );",
    )
    .unwrap();

    conn.execute(
        "INSERT INTO notebook_attr (uid, guid, name, stack) VALUES (1, 'nb-guid-1', 'Case 101', 'Investigations')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO tag_attr (uid, name) VALUES (10, 'evidence'), (11, 'cloud')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO note_attr (uid, guid, title, notebook_uid, date_created, date_updated, date_deleted, is_deleted, is_active, author, source_url, latitude, longitude, altitude, place_name)
         VALUES (100, 'en-guid-100', 'AWS Audit Notes', 1, 1706000000, 1706007200, 0, 0, 1, 'Jane Analyst', 'https://console.aws.amazon.com/', 51.5074, -0.1278, 11.0, 'London')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO note_content (uid, content) VALUES (100, '<?xml version=\"1.0\"?><en-note><div>Reviewed IAM &amp; S3 logs</div><div><en-todo checked=\"true\"/>Rotated access keys</div></en-note>')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO note_tags (note_uid, tag_uid) VALUES (100, 10), (100, 11)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO resource_attr (uid, guid, note_uid, mime, file_name, data_size, source_url)
         VALUES (500, 'res-guid-500', 100, 'application/pdf', 'iam-report.pdf', 81920, 'https://internal.example/iam-report.pdf')",
        [],
    )
    .unwrap();

    // Encrypted & deleted note
    conn.execute(
        "INSERT INTO note_attr (uid, guid, title, notebook_uid, date_created, date_updated, date_deleted, is_deleted, is_active, author, source_url, latitude, longitude, altitude, place_name)
         VALUES (101, 'en-guid-101', 'Secret Vault Seed', 1, 1706010000, 1706015000, 1706020000, 1, 0, 'Jane Analyst', '', 0.0, 0.0, 0.0, '')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO note_content (uid, content) VALUES (101, '<en-note><en-crypt cipher=\"AES\" length=\"128\">U2FsdGVkX1+abc==</en-crypt></en-note>')",
        [],
    )
    .unwrap();

    // Oversized UTF-8 body note (> 64 KiB) to verify bounded truncation
    let huge_body = format!("<en-note><div>{}</div></en-note>", "é".repeat(40_000)); // 80_000 bytes
    conn.execute(
        "INSERT INTO note_attr (uid, guid, title, notebook_uid, date_created, date_updated, date_deleted, is_deleted, is_active, author, source_url, latitude, longitude, altitude, place_name)
         VALUES (102, 'en-guid-102', 'Oversized Dump', 1, 1706030000, 1706031000, 0, 0, 1, 'Jane Analyst', '', 0.0, 0.0, 0.0, '')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO note_content (uid, content) VALUES (102, ?1)",
        rusqlite::params![huge_body],
    )
    .unwrap();

    db_path
}

#[test]
fn parses_synthetic_notion_with_wal_companion() {
    let tmp = TempDir::new().unwrap();
    let snap_db = build_synthetic_notion_db_with_wal(tmp.path());

    let input = make_input(
        "in-notion",
        snap_db,
        "C:/Users/alice/AppData/Roaming/Notion/notion.db",
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .expect("parse notion.db");

    assert_eq!(stats.artifacts, 4); // 1 workspace_config + 3 pages (child blocks folded into page-1)

    let ws = sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "office.workspace_config")
        .expect("workspace_config artifact");
    assert_eq!(ws.category, "documents");
    assert_eq!(ws.sensitivity, "private");
    assert_eq!(ws.attributes["app"], json!("Notion"));
    assert_eq!(ws.attributes["workspace_names"], json!(["Acme Security"]));
    assert_eq!(
        ws.attributes["user_emails"],
        json!(["alice@acme.example", "wal-user@acme.example"])
    );
    assert_eq!(ws.attributes["wal_companion_applied"], json!(true));

    let page1 = sink
        .artifacts
        .iter()
        .find(|a| {
            a.artifact_type == "office.note_entry" && a.attributes["note_id"] == json!("page-1")
        })
        .expect("page-1");
    assert_eq!(page1.attributes["title"], json!("IR Playbook 2025"));
    assert_eq!(
        page1.attributes["folder_or_notebook"],
        json!("Acme Security / Incident Runbooks")
    );
    assert_eq!(
        page1.attributes["author"],
        json!("Alice Forensics <alice@acme.example>")
    );
    assert_eq!(page1.attributes["is_deleted"], json!(false));
    let body = page1.attributes["body_text"].as_str().unwrap();
    assert!(body.contains("# Containment Steps"));
    assert!(body.contains("- Isolate host immediately"));
    assert_eq!(page1.attributes["body_truncated"], json!(false));

    let deleted = sink
        .artifacts
        .iter()
        .find(|a| a.attributes.get("note_id") == Some(&json!("page-deleted")))
        .expect("deleted page");
    assert_eq!(deleted.attributes["is_deleted"], json!(true));
    assert_eq!(
        deleted.attributes["source_url"],
        json!("https://internal.acme.example/secret")
    );

    let wal_page = sink
        .artifacts
        .iter()
        .find(|a| a.attributes.get("note_id") == Some(&json!("page-wal")))
        .expect("WAL-only page");
    assert_eq!(wal_page.attributes["title"], json!("WAL Recovery Evidence"));
    assert_eq!(
        wal_page.attributes["author"],
        json!("Wal Observer <wal-user@acme.example>")
    );
    assert_eq!(wal_page.attributes["wal_companion_applied"], json!(true));
}

#[test]
fn parses_obsidian_workspace_plugins_and_settings() {
    let tmp = TempDir::new().unwrap();
    let obs_dir = tmp.path().join(".obsidian");
    fs::create_dir_all(&obs_dir).unwrap();

    let ws_path = obs_dir.join("workspace.json");
    fs::write(
        &ws_path,
        serde_json::to_vec_pretty(&json!({
            "main": {
                "id": "root",
                "type": "split",
                "children": [
                    {
                        "id": "leaf-1",
                        "type": "leaf",
                        "state": {
                            "type": "markdown",
                            "pinned": true,
                            "state": { "file": "Investigations/Passwords.md" }
                        }
                    },
                    {
                        "id": "leaf-2",
                        "type": "leaf",
                        "state": {
                            "type": "markdown",
                            "state": { "file": "Daily/2025-03-01.md" }
                        }
                    }
                ]
            },
            "left": { "id": "left", "type": "split", "collapsed": true, "children": [] },
            "right": { "id": "right", "type": "split", "collapsed": false, "children": [] },
            "active": "leaf-1",
            "lastOpenFiles": [
                "Investigations/Passwords.md",
                "Architecture/NetworkMap.md"
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let plugins_path = obs_dir.join("community-plugins.json");
    fs::write(
        &plugins_path,
        r#"["dataview", "templater-obsidian", "obsidian-shellcommands"]"#,
    )
    .unwrap();

    let core_path = obs_dir.join("core-plugins.json");
    fs::write(
        &core_path,
        r#"{"file-explorer": true, "sync": true, "publish": false}"#,
    )
    .unwrap();

    let app_path = obs_dir.join("app.json");
    fs::write(
        &app_path,
        r#"{"attachmentFolderPath": "Attachments", "useMarkdownLinks": true}"#,
    )
    .unwrap();

    // 1. Parse workspace.json with explicit companions
    let mut input = make_input(
        "in-obs-ws",
        ws_path,
        "/Users/alice/Vaults/CorpSec/.obsidian/workspace.json",
    );
    input.companions = vec![plugins_path.clone(), core_path.clone(), app_path.clone()];

    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .expect("parse obsidian workspace");
    assert_eq!(stats.artifacts, 1);

    let a = &sink.artifacts[0];
    assert_eq!(a.artifact_type, "office.workspace_config");
    assert_eq!(a.category, "documents");
    assert_eq!(a.sensitivity, "private");
    assert_eq!(a.attributes["app"], json!("Obsidian"));
    assert_eq!(a.attributes["vault_path"], json!("/Users/alice/Vaults/CorpSec"));
    assert_eq!(
        a.attributes["open_files"],
        json!(["Investigations/Passwords.md", "Daily/2025-03-01.md"])
    );
    assert_eq!(
        a.attributes["recent_files"],
        json!(["Investigations/Passwords.md", "Architecture/NetworkMap.md"])
    );
    assert_eq!(
        a.attributes["installed_plugins"],
        json!(["dataview", "templater-obsidian", "obsidian-shellcommands"])
    );
    assert_eq!(a.attributes["plugin_persistence_signal"], json!(true));
    assert_eq!(
        a.attributes["workspace_layout"]["active_file"],
        json!("Investigations/Passwords.md")
    );
    assert_eq!(
        a.attributes["workspace_layout"]["pinned_files"],
        json!(["Investigations/Passwords.md"])
    );
    assert_eq!(
        a.attributes["app_settings"]["attachmentFolderPath"],
        json!("Attachments")
    );

    // 2. Parse standalone community-plugins.json
    let plugin_input = make_input(
        "in-obs-plug",
        plugins_path,
        "/Users/alice/Vaults/CorpSec/.obsidian/community-plugins.json",
    );
    let mut plugin_sink = CollectingSink::default();
    parse_input(
        &plugin_input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut plugin_sink,
    )
    .expect("parse community-plugins.json");
    assert_eq!(plugin_sink.artifacts.len(), 1);
    assert_eq!(
        plugin_sink.artifacts[0].attributes["installed_plugins"],
        json!(["dataview", "templater-obsidian", "obsidian-shellcommands"])
    );
    assert_eq!(
        plugin_sink.artifacts[0].attributes["plugin_persistence_signal"],
        json!(true)
    );
}

#[test]
fn parses_synthetic_joplin_notes_folders_revisions_and_encryption() {
    let tmp = TempDir::new().unwrap();
    let db_path = build_synthetic_joplin_db(tmp.path());

    let input = make_input(
        "in-joplin",
        db_path,
        "/home/analyst/.config/joplin-desktop/database.sqlite",
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .expect("parse joplin db");

    assert_eq!(stats.artifacts, 3); // 2 notes + 1 note revision (folder revision skipped)

    let note1 = sink
        .artifacts
        .iter()
        .find(|a| {
            a.attributes["note_id"] == json!("note-1")
                && a.attributes["is_historical_revision"] == json!(false)
        })
        .expect("note-1");
    assert_eq!(note1.attributes["app"], json!("Joplin"));
    assert_eq!(
        note1.attributes["folder_or_notebook"],
        json!("Operations / Incident 42")
    );
    assert_eq!(note1.attributes["author"], json!("investigator@corp.local"));
    assert_eq!(
        note1.attributes["source_url"],
        json!("https://tickets.corp.local/INC-42")
    );
    assert_eq!(note1.attributes["latitude"], json!(37.7749));
    assert_eq!(note1.attributes["longitude"], json!(-122.4194));
    assert_eq!(note1.attributes["tags"], json!(["forensics", "urgent"]));
    assert_eq!(
        note1.attributes["resources"][0]["title"],
        json!("packet_capture.pcap")
    );
    assert_eq!(note1.attributes["is_deleted"], json!(false));
    assert_eq!(note1.attributes["is_encrypted"], json!(false));

    let enc_note = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["note_id"] == json!("note-enc"))
        .expect("encrypted note");
    assert_eq!(enc_note.attributes["is_encrypted"], json!(true));
    assert_eq!(enc_note.attributes["is_deleted"], json!(true));

    let rev = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["is_historical_revision"] == json!(true))
        .expect("historical revision");
    assert_eq!(rev.attributes["note_id"], json!("note-1"));
    assert_eq!(rev.attributes["revision_id"], json!("rev-1"));
    assert_eq!(rev.attributes["title"], json!("Initial Findings Draft"));
    assert!(
        rev.attributes["body_text"]
            .as_str()
            .unwrap()
            .contains("Original deleted credentials line")
    );
    assert_eq!(
        rev.attributes["folder_or_notebook"],
        json!("Operations / Incident 42")
    );
    assert_eq!(rev.provenance.table, "revisions");
}

#[test]
fn parses_synthetic_evernote_exb_and_bounds_body_text() {
    let tmp = TempDir::new().unwrap();
    let exb_path = build_synthetic_evernote_exb(tmp.path());

    let input = make_input(
        "in-evernote",
        exb_path,
        "C:/Users/jane/Evernote/Databases/analyst.exb",
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .expect("parse evernote exb");

    assert_eq!(stats.artifacts, 3);

    let note = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["note_id"] == json!("en-guid-100"))
        .expect("note 100");
    assert_eq!(note.attributes["app"], json!("Evernote"));
    assert_eq!(note.attributes["title"], json!("AWS Audit Notes"));
    assert_eq!(
        note.attributes["folder_or_notebook"],
        json!("Investigations / Case 101")
    );
    assert_eq!(note.attributes["author"], json!("Jane Analyst"));
    assert_eq!(
        note.attributes["source_url"],
        json!("https://console.aws.amazon.com/")
    );
    assert_eq!(note.attributes["latitude"], json!(51.5074));
    assert_eq!(note.attributes["longitude"], json!(-0.1278));
    assert_eq!(note.attributes["place_name"], json!("London"));
    assert_eq!(note.attributes["tags"], json!(["cloud", "evidence"]));
    assert_eq!(
        note.attributes["resources"][0]["file_name"],
        json!("iam-report.pdf")
    );
    let body = note.attributes["body_text"].as_str().unwrap();
    assert!(body.contains("Reviewed IAM & S3 logs"));
    assert!(body.contains("[x] Rotated access keys"));
    assert_eq!(note.attributes["is_deleted"], json!(false));
    assert_eq!(note.attributes["is_encrypted"], json!(false));

    let enc = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["note_id"] == json!("en-guid-101"))
        .expect("encrypted deleted note");
    assert_eq!(enc.attributes["is_encrypted"], json!(true));
    assert_eq!(enc.attributes["is_deleted"], json!(true));

    let oversized = sink
        .artifacts
        .iter()
        .find(|a| a.attributes["note_id"] == json!("en-guid-102"))
        .expect("oversized note");
    assert_eq!(oversized.attributes["body_truncated"], json!(true));
    assert!(oversized.attributes["body_text"].as_str().unwrap().len() <= MAX_BODY_BYTES);
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_and_out_of_dir_companions() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let real_db = build_synthetic_joplin_db(tmp.path());

    // 1. Symlinked main DB
    let link_db = tmp.path().join("link.sqlite");
    symlink(&real_db, &link_db).unwrap();
    let input = make_input("in-sym-main", link_db, "joplin/database.sqlite");
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err.code(), "INPUT_LIMIT");

    // 2. Symlinked -wal companion
    let wal_target = tmp.path().join("wal_target");
    fs::write(&wal_target, b"not-empty").unwrap();
    let wal_link = tmp.path().join("database.sqlite-wal");
    symlink(&wal_target, &wal_link).unwrap();
    let input2 = make_input("in-sym-wal", real_db.clone(), "joplin/database.sqlite");
    let err2 = parse_input(
        &input2,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err2.code(), "INPUT_LIMIT");
    fs::remove_file(&wal_link).unwrap();

    // 3. Out-of-directory companion
    let other_dir = tmp.path().join("other");
    fs::create_dir_all(&other_dir).unwrap();
    let outside_wal = other_dir.join("database.sqlite-wal");
    fs::write(&outside_wal, b"outside").unwrap();
    let mut input3 = make_input("in-outside-wal", real_db, "joplin/database.sqlite");
    input3.companions = vec![outside_wal];
    let err3 = parse_input(
        &input3,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err3.code(), "INPUT_LIMIT");

    // 4. Symlinked Obsidian JSON
    let real_json = tmp.path().join("real-workspace.json");
    fs::write(&real_json, b"{}").unwrap();
    let link_json = tmp.path().join("workspace.json");
    symlink(&real_json, &link_json).unwrap();
    let input4 = make_input("in-sym-obs", link_json, "/vault/.obsidian/workspace.json");
    let err4 = parse_input(
        &input4,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert_eq!(err4.code(), "INPUT_LIMIT");
}

#[test]
fn enforces_cancellation_and_row_limit() {
    let tmp = TempDir::new().unwrap();
    let db_path = build_synthetic_joplin_db(tmp.path());

    // Pre-cancelled
    let input = make_input("in-cancel", db_path.clone(), "joplin/database.sqlite");
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(true)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert_eq!(err.code(), "CANCELLED");

    // Bounded maxRowsPerTable = 1
    let mut limited_sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParserConfig {
            max_input_bytes: 16 * 1024 * 1024,
            max_rows_per_table: 1,
        },
        Arc::new(AtomicBool::new(false)),
        &mut limited_sink,
    )
    .expect("bounded parse");
    assert!(stats.warnings >= 1);
    let note_entries: Vec<_> = limited_sink
        .artifacts
        .iter()
        .filter(|a| a.attributes["is_historical_revision"] == json!(false))
        .collect();
    assert_eq!(note_entries.len(), 1);
}

#[test]
fn end_to_end_jsonl_protocol_handles_all_apps_and_errors() {
    let tmp = TempDir::new().unwrap();
    let notion_db = build_synthetic_notion_db_with_wal(tmp.path());
    let joplin_db = build_synthetic_joplin_db(tmp.path());
    let evernote_db = build_synthetic_evernote_exb(tmp.path());
    let obs_plugins = tmp.path().join("community-plugins.json");
    fs::write(&obs_plugins, r#"["dataview"]"#).unwrap();

    // Unrecognized SQLite database
    let bad_db = tmp.path().join("unrelated.sqlite");
    {
        let c = Connection::open(&bad_db).unwrap();
        c.execute("CREATE TABLE foo (id INTEGER PRIMARY KEY)", [])
            .unwrap();
    }

    let bin = env!("CARGO_BIN_EXE_martyrdom-notes-apps-artifacts");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn plugin binary");

    {
        let mut stdin = child.stdin.take().unwrap();
        let frames = vec![
            // Invalid config first -> INVALID_CONFIG
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-bad",
                "config": { "unknownFlag": true }
            }),
            // Valid start -> ready
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-1",
                "config": {}
            }),
            // Duplicate start -> PROTOCOL_ERROR
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-2",
                "config": {}
            }),
            // Notion input
            json!({
                "type": "input",
                "input_id": "i-notion",
                "staged_path": notion_db,
                "metadata": { "source_path": "Users/alice/AppData/Roaming/Notion/notion.db" }
            }),
            // Duplicate input_id -> PROTOCOL_ERROR
            json!({
                "type": "input",
                "input_id": "i-notion",
                "staged_path": joplin_db,
                "metadata": {}
            }),
            // Obsidian input
            json!({
                "type": "input",
                "input_id": "i-obsidian",
                "staged_path": obs_plugins,
                "metadata": { "source_path": "/home/alice/Vault/.obsidian/community-plugins.json" }
            }),
            // Joplin input
            json!({
                "type": "input",
                "input_id": "i-joplin",
                "staged_path": joplin_db,
                "metadata": { "source_path": "/home/alice/.config/joplin-desktop/database.sqlite" }
            }),
            // Evernote input
            json!({
                "type": "input",
                "input_id": "i-evernote",
                "staged_path": evernote_db,
                "metadata": { "source_path": "C:/Users/alice/Evernote/analyst.exb" }
            }),
            // Malformed/unrelated SQLite -> error + complete
            json!({
                "type": "input",
                "input_id": "i-bad",
                "staged_path": bad_db,
                "metadata": { "source_path": "unrelated.sqlite" }
            }),
            json!({ "type": "finish" }),
        ];
        for f in frames {
            writeln!(stdin, "{f}").unwrap();
        }
    }

    let output = child.wait_with_output().expect("wait plugin");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_str = String::from_utf8(output.stdout).unwrap();
    let parsed: Vec<Value> = stdout_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSONL frame"))
        .collect();

    assert!(parsed.iter().any(|f| {
        f["type"] == "error" && f["code"] == "INVALID_CONFIG"
    }));
    assert!(parsed.iter().any(|f| {
        f["type"] == "ready"
            && f["capabilities"]["notion_sqlite"] == true
            && f["capabilities"]["obsidian_json"] == true
            && f["capabilities"]["joplin_sqlite"] == true
            && f["capabilities"]["evernote_exb"] == true
    }));
    assert!(parsed.iter().any(|f| {
        f["type"] == "error" && f["code"] == "PROTOCOL_ERROR"
    }));

    let artifact_apps: Vec<&str> = parsed
        .iter()
        .filter(|f| f["type"] == "artifact")
        .filter_map(|f| f["artifact"]["attributes"]["app"].as_str())
        .collect();
    assert!(artifact_apps.contains(&"Notion"));
    assert!(artifact_apps.contains(&"Obsidian"));
    assert!(artifact_apps.contains(&"Joplin"));
    assert!(artifact_apps.contains(&"Evernote"));

    assert!(parsed.iter().any(|f| {
        f["type"] == "error" && f["input_id"] == "i-bad" && f["code"] == "MALFORMED_INPUT"
    }));

    // Dedicated deterministic cancel protocol test
    let mut cancel_child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn plugin binary for cancel test");
    {
        let mut stdin = cancel_child.stdin.take().unwrap();
        for f in [
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-cancel",
                "config": {}
            }),
            json!({ "type": "cancel" }),
            json!({
                "type": "input",
                "input_id": "i-after-cancel",
                "staged_path": joplin_db,
                "metadata": {}
            }),
            json!({ "type": "finish" }),
        ] {
            writeln!(stdin, "{f}").unwrap();
        }
    }
    let cancel_out = cancel_child.wait_with_output().expect("wait cancel plugin");
    assert!(cancel_out.status.success());
    let cancel_frames: Vec<Value> = String::from_utf8(cancel_out.stdout)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid cancel JSONL"))
        .collect();
    assert!(cancel_frames.iter().any(|f| {
        f["type"] == "error" && f["input_id"] == "i-after-cancel" && f["code"] == "CANCELLED"
    }));
    assert!(cancel_frames.iter().any(|f| {
        f["type"] == "complete"
            && f["input_id"] == "i-after-cancel"
            && f["stats"]["cancelled"] == true
    }));
}
