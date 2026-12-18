use std::{
    fs,
    io::Cursor,
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_jetbrains_artifacts::{
    ARTIFACT_TYPE_IDE_PROJECT, ARTIFACT_TYPE_LOCAL_HISTORY, ARTIFACT_TYPE_SAVED_CONNECTION,
    CollectingSink, InputMessage, PLUGIN_ID, ParseConfig, PluginError, parse_input,
    protocol::{run_protocol, run_protocol_with_limit},
};
use serde_json::{Map, Value, json};
use tempfile::TempDir;

fn make_input(staged_path: PathBuf, source_path: &str, companions: Vec<PathBuf>) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    InputMessage {
        input_id: "input-1".into(),
        object_id: Some(json!("obj-42")),
        staged_path,
        companions,
        metadata,
    }
}

fn push_utf(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    buf.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn push_nullable_utf(buf: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(v) => {
            buf.push(1);
            push_utf(buf, v);
        }
        None => buf.push(0),
    }
}

/// Encodes a ChangeSet in `id, timestamp, nullable name, count, changes` layout (with per-change id).
fn encode_changeset_ts_first(
    id: i64,
    timestamp_ms: i64,
    action_name: Option<&str>,
    changes: &[Vec<u8>],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&id.to_be_bytes());
    body.extend_from_slice(&timestamp_ms.to_be_bytes());
    push_nullable_utf(&mut body, action_name);
    body.extend_from_slice(&(changes.len() as i32).to_be_bytes());
    for c in changes {
        body.extend_from_slice(c);
    }
    body
}

/// Encodes a ChangeSet in canonical IntelliJ `id, nullable name, timestamp, count, changes` layout.
fn encode_changeset_canonical(
    id: i64,
    timestamp_ms: i64,
    action_name: Option<&str>,
    changes: &[Vec<u8>],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&id.to_be_bytes());
    push_nullable_utf(&mut body, action_name);
    body.extend_from_slice(&timestamp_ms.to_be_bytes());
    body.extend_from_slice(&(changes.len() as i32).to_be_bytes());
    for c in changes {
        body.extend_from_slice(c);
    }
    body
}

fn wrap_length_prefixed(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn change_create_file(change_id: i64, path: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&1i32.to_be_bytes());
    b.extend_from_slice(&change_id.to_be_bytes());
    push_utf(&mut b, path);
    b
}

fn change_create_dir(change_id: i64, path: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&2i32.to_be_bytes());
    b.extend_from_slice(&change_id.to_be_bytes());
    push_utf(&mut b, path);
    b
}

fn change_content(change_id: i64, path: &str, content_id: i32, old_ts: i64) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&3i32.to_be_bytes());
    b.extend_from_slice(&change_id.to_be_bytes());
    push_utf(&mut b, path);
    b.extend_from_slice(&content_id.to_be_bytes());
    b.extend_from_slice(&old_ts.to_be_bytes());
    b
}

fn change_rename(change_id: i64, path: &str, old_name: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&4i32.to_be_bytes());
    b.extend_from_slice(&change_id.to_be_bytes());
    push_utf(&mut b, path);
    push_utf(&mut b, old_name);
    b
}

fn change_ro_status(change_id: i64, path: &str, ro: bool) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&5i32.to_be_bytes());
    b.extend_from_slice(&change_id.to_be_bytes());
    push_utf(&mut b, path);
    b.push(u8::from(ro));
    b
}

fn change_move(change_id: i64, path: &str, old_parent: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&6i32.to_be_bytes());
    b.extend_from_slice(&change_id.to_be_bytes());
    push_utf(&mut b, path);
    push_utf(&mut b, old_parent);
    b
}

fn change_delete_file_entry(
    change_id: i64,
    path: &str,
    entry_name: &str,
    content_id: i32,
    ts: i64,
    ro: bool,
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&7i32.to_be_bytes());
    b.extend_from_slice(&change_id.to_be_bytes());
    push_utf(&mut b, path);
    // Entry type 0 = FileEntry
    b.extend_from_slice(&0i32.to_be_bytes());
    push_utf(&mut b, entry_name);
    b.extend_from_slice(&content_id.to_be_bytes());
    b.extend_from_slice(&ts.to_be_bytes());
    b.push(u8::from(ro));
    b
}

fn change_delete_dir_entry(
    change_id: i64,
    path: &str,
    dir_name: &str,
    child_name: &str,
    child_content_id: i32,
    child_ts: i64,
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&7i32.to_be_bytes());
    b.extend_from_slice(&change_id.to_be_bytes());
    push_utf(&mut b, path);
    // Entry type 1 = DirectoryEntry
    b.extend_from_slice(&1i32.to_be_bytes());
    push_utf(&mut b, dir_name);
    b.extend_from_slice(&1i32.to_be_bytes()); // 1 child
    b.extend_from_slice(&0i32.to_be_bytes()); // FileEntry
    push_utf(&mut b, child_name);
    b.extend_from_slice(&child_content_id.to_be_bytes());
    b.extend_from_slice(&child_ts.to_be_bytes());
    b.push(0); // not read-only
    b
}

fn change_put_label(change_id: i64, label: &str, project_id: &str) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&8i32.to_be_bytes());
    b.extend_from_slice(&change_id.to_be_bytes());
    push_utf(&mut b, label);
    push_utf(&mut b, project_id);
    b
}

fn change_put_system_label(change_id: i64, label: &str, project_id: &str, color: i32) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&9i32.to_be_bytes());
    b.extend_from_slice(&change_id.to_be_bytes());
    push_utf(&mut b, label);
    push_utf(&mut b, project_id);
    b.extend_from_slice(&color.to_be_bytes());
    b
}

#[test]
fn parses_modern_and_legacy_recent_projects_and_rider_solutions() {
    let dir = TempDir::new().unwrap();
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<application>
  <component name="RecentProjectsManager">
    <option name="additionalInfo">
      <map>
        <entry key="$USER_HOME$/src/exfil-tool">
          <value>
            <RecentProjectMetaInfo frameTitle="exfil-tool - uploader.py" opened="true" projectWorkspaceId="ws-991">
              <option name="activationTimestamp" value="1700000123456" />
              <option name="binFolder" value="$APPLICATION_HOME_DIR$/bin" />
              <option name="build" value="PY-241.15989.155" />
              <option name="buildTimestamp" value="1714348800000" />
              <option name="eap" value="false" />
              <option name="productionCode" value="PY" />
              <option name="projectOpenTimestamp" value="1700000000000" />
            </RecentProjectMetaInfo>
          </value>
        </entry>
      </map>
    </option>
    <option name="groups">
      <list>
        <ProjectGroup>
          <option name="name" value="Incident" />
          <option name="projects">
            <list>
              <option value="$USER_HOME$/src/exfil-tool" />
            </list>
          </option>
        </ProjectGroup>
      </list>
    </option>
    <option name="recentPaths">
      <list>
        <option value="$USER_HOME$/src/exfil-tool" />
        <option value="$USER_HOME$/IdeaProjects/legacy-service" />
      </list>
    </option>
    <option name="openPaths">
      <list>
        <option value="$USER_HOME$/IdeaProjects/legacy-service" />
      </list>
    </option>
    <option name="lastOpenedProject" value="$USER_HOME$/src/exfil-tool" />
    <option name="lastProjectLocation" value="$USER_HOME$/src" />
  </component>
</application>
"#;
    let file_path = dir.path().join("recentProjects.xml");
    fs::write(&file_path, xml).unwrap();

    let input = make_input(
        file_path,
        "/home/alice/.config/JetBrains/PyCharm2024.1/options/recentProjects.xml",
        vec![],
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.warnings, 0);

    let first = &sink.artifacts[0];
    assert_eq!(first.artifact_type, ARTIFACT_TYPE_IDE_PROJECT);
    assert_eq!(first.category, "developer");
    assert_eq!(first.sensitivity, "private");
    assert_eq!(
        first.timestamp.as_deref(),
        Some("2023-11-14T22:15:23.456Z")
    );
    assert_eq!(
        first.attributes["project_path"],
        json!("$USER_HOME$/src/exfil-tool")
    );
    assert_eq!(
        first.attributes["display_path"],
        json!("/home/alice/src/exfil-tool")
    );
    assert!(
        first.attributes["path_display_note"]
            .as_str()
            .unwrap()
            .contains("/home/alice")
    );
    assert_eq!(
        first.attributes["ide_family"],
        json!("PyCharm Professional")
    );
    assert_eq!(first.attributes["production_code"], json!("PY"));
    assert_eq!(first.attributes["frame_opened"], json!(true));
    assert_eq!(
        first.attributes["frame_title"],
        json!("exfil-tool - uploader.py")
    );
    assert_eq!(
        first.attributes["open_timestamp"],
        json!("2023-11-14T22:13:20Z")
    );
    assert_eq!(
        first.attributes["activation_timestamp"],
        json!("2023-11-14T22:15:23.456Z")
    );
    assert_eq!(first.attributes["project_group"], json!("Incident"));
    assert_eq!(first.attributes["is_last_opened"], json!(true));
    assert_eq!(first.provenance.parser, PLUGIN_ID);

    let second = &sink.artifacts[1];
    assert_eq!(
        second.attributes["project_path"],
        json!("$USER_HOME$/IdeaProjects/legacy-service")
    );
    assert_eq!(second.attributes["source_section"], json!("recentPaths"));
    assert_eq!(second.attributes["frame_opened"], json!(true));
    assert_eq!(second.attributes["ide_family"], json!("PyCharm"));

    // Rider recentSolutions.xml without user home in source path expands $USER_HOME$ to ~
    let rider_xml = r#"<application>
  <component name="RiderRecentProjectsManager">
    <option name="additionalInfo">
      <map>
        <entry key="$USER_HOME$/RiderProjects/Vault.sln">
          <value>
            <RiderRecentProjectMetaInfo frameTitle="Vault" opened="false">
              <option name="productionCode" value="RD" />
              <option name="projectOpenTimestamp" value="1700000000000" />
            </RiderRecentProjectMetaInfo>
          </value>
        </entry>
      </map>
    </option>
  </component>
</application>"#;
    let rider_path = dir.path().join("recentSolutions.xml");
    fs::write(&rider_path, rider_xml).unwrap();
    let rider_input = make_input(rider_path, "options/recentSolutions.xml", vec![]);
    let mut rider_sink = CollectingSink::default();
    parse_input(
        &rider_input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut rider_sink,
    )
    .unwrap();
    assert_eq!(rider_sink.artifacts.len(), 1);
    let r = &rider_sink.artifacts[0];
    assert_eq!(r.attributes["ide_family"], json!("Rider"));
    assert_eq!(r.attributes["display_path"], json!("~/RiderProjects/Vault.sln"));
    assert_eq!(
        r.attributes["project_path"],
        json!("$USER_HOME$/RiderProjects/Vault.sln")
    );
    assert_eq!(r.provenance.format, "jetbrains_recent_solutions_xml");
}

#[test]
fn parses_data_sources_and_correlates_local_companion() {
    let dir = TempDir::new().unwrap();
    let ds_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<project version="4">
  <component name="DataSourceManagerImpl" format="xml" multifile-model="true">
    <data-source source="LOCAL" name="Prod Postgres" uuid="11111111-2222-3333-4444-555555555555">
      <driver-ref>postgresql</driver-ref>
      <synchronize>true</synchronize>
      <jdbc-driver>org.postgresql.Driver</jdbc-driver>
      <jdbc-url>jdbc:postgresql://pg.internal.corp:5432/billing?sslmode=require</jdbc-url>
      <working-dir>$ProjectFileDir$</working-dir>
      <user-name>base_user</user-name>
      <auth-provider>user-pass</auth-provider>
      <read-only>false</read-only>
      <ssh-properties enabled="true" host="bastion.corp" port="2222" user="ops" />
    </data-source>
    <data-source source="LOCAL" name="Local SQLite" uuid="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee">
      <jdbc-driver>org.sqlite.JDBC</jdbc-driver>
      <jdbc-url>jdbc:sqlite:/var/tmp/scratch.db</jdbc-url>
      <read-only>true</read-only>
    </data-source>
  </component>
</project>
"#;
    let local_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<project version="4">
  <component name="dataSourceStorageLocal" created-in="DB-241.15989.49">
    <data-source name="Prod Postgres" uuid="11111111-2222-3333-4444-555555555555">
      <database-info product="PostgreSQL" version="16.2" dbms="POSTGRES" />
      <secret-storage>master_key</secret-storage>
      <user-name>alice_dba</user-name>
      <auth-provider>pgpass</auth-provider>
      <read-only>true</read-only>
    </data-source>
  </component>
</project>
"#;

    let ds_path = dir.path().join("dataSources.xml");
    let local_path = dir.path().join("dataSources.local.xml");
    fs::write(&ds_path, ds_xml).unwrap();
    fs::write(&local_path, local_xml).unwrap();

    let input = make_input(
        ds_path,
        "/home/alice/src/repo/.idea/dataSources.xml",
        vec![local_path.clone()],
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 2);
    let pg = &sink.artifacts[0];
    assert_eq!(pg.artifact_type, ARTIFACT_TYPE_SAVED_CONNECTION);
    assert_eq!(pg.sensitivity, "private");
    assert_eq!(pg.attributes["client"], json!("JetBrains"));
    assert_eq!(pg.attributes["ide_family"], json!("DataGrip"));
    assert_eq!(pg.attributes["host"], json!("pg.internal.corp"));
    assert_eq!(pg.attributes["port"], json!(5432));
    assert_eq!(pg.attributes["database"], json!("billing"));
    assert_eq!(pg.attributes["user_name"], json!("alice_dba"));
    assert_eq!(pg.attributes["auth_provider"], json!("pgpass"));
    assert_eq!(pg.attributes["read_only"], json!(true));
    assert_eq!(pg.attributes["secret_storage"], json!("master_key"));
    assert_eq!(pg.attributes["database_product"], json!("PostgreSQL"));
    assert_eq!(pg.attributes["companion_correlated"], json!(true));
    assert_eq!(pg.attributes["ssh_host"], json!("bastion.corp"));
    assert_eq!(pg.attributes["ssh_port"], json!(2222));
    assert_eq!(pg.attributes["working_dir"], json!("$ProjectFileDir$"));

    let sqlite = &sink.artifacts[1];
    assert_eq!(sqlite.attributes["provider"], json!("sqlite"));
    assert_eq!(sqlite.attributes["database"], json!("/var/tmp/scratch.db"));
    assert_eq!(sqlite.attributes["read_only"], json!(true));
    assert_eq!(sqlite.attributes["companion_correlated"], json!(false));

    // Also verify standalone dataSources.local.xml parsing
    let local_input = make_input(
        local_path,
        "/home/alice/src/repo/.idea/dataSources.local.xml",
        vec![],
    );
    let mut local_sink = CollectingSink::default();
    parse_input(
        &local_input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut local_sink,
    )
    .unwrap();
    assert_eq!(local_sink.artifacts.len(), 1);
    assert_eq!(local_sink.artifacts[0].attributes["local_override_only"], json!(true));
}

#[test]
fn parses_local_history_standalone_all_change_types_and_slack_scanning() {
    let dir = TempDir::new().unwrap();

    let cs1 = encode_changeset_ts_first(
        101,
        1_700_000_000_000,
        Some("Create file"),
        &[
            change_create_dir(1, "/project/src"),
            change_create_file(2, "/project/src/secrets.py"),
            change_content(3, "/project/src/secrets.py", 77, 1_699_999_000_000),
            change_ro_status(4, "/project/src/secrets.py", true),
        ],
    );
    let cs2 = encode_changeset_canonical(
        102,
        1_700_000_060_000,
        Some("Refactor and Delete"),
        &[
            change_rename(5, "/project/src/creds.py", "secrets.py"),
            change_move(6, "/project/archive/creds.py", "/project/src"),
            change_delete_file_entry(
                7,
                "/project/archive/creds.py",
                "creds.py",
                88,
                1_700_000_050_000,
                false,
            ),
            change_delete_dir_entry(
                8,
                "/project/tmp",
                "tmp",
                "dump.sql",
                89,
                1_700_000_055_000,
            ),
            change_put_label(9, "Before wipe", "proj-abc"),
            change_put_system_label(10, "External change", "proj-abc", -65536),
        ],
    );

    // Combine: length-prefixed cs1 + 13 slack bytes + unframed canonical cs2!
    let mut storage = Vec::new();
    storage.extend_from_slice(&wrap_length_prefixed(&cs1));
    storage.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    storage.extend_from_slice(&cs2);

    let data_path = dir.path().join("changes.storageData");
    fs::write(&data_path, &storage).unwrap();

    let input = make_input(
        data_path,
        "/home/alice/.cache/JetBrains/IntelliJIdea2024.1/LocalHistory/changes.storageData",
        vec![],
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 10);
    assert_eq!(stats.warnings, 1); // UNPARSED_GAP_BYTES warning for 0xDEADBEEF slack

    let types: Vec<&str> = sink
        .artifacts
        .iter()
        .map(|a| a.attributes["change_type"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        vec![
            "create_directory",
            "create_file",
            "content_change",
            "ro_status_change",
            "rename",
            "move",
            "delete",
            "delete",
            "put_label",
            "put_system_label",
        ]
    );

    let content_ev = &sink.artifacts[2];
    assert_eq!(content_ev.artifact_type, ARTIFACT_TYPE_LOCAL_HISTORY);
    assert_eq!(content_ev.category, "developer");
    assert_eq!(content_ev.sensitivity, "private");
    assert_eq!(
        content_ev.timestamp.as_deref(),
        Some("2023-11-14T22:13:20Z")
    );
    assert_eq!(content_ev.attributes["change_set_id"], json!(101));
    assert_eq!(content_ev.attributes["action_name"], json!("Create file"));
    assert_eq!(content_ev.attributes["content_id"], json!(77));
    assert_eq!(
        content_ev.attributes["path"],
        json!("/project/src/secrets.py")
    );
    assert_eq!(content_ev.attributes["ide_family"], json!("IntelliJ IDEA"));
    assert_eq!(content_ev.attributes["indexed"], json!(false));

    let rename_ev = &sink.artifacts[4];
    assert_eq!(rename_ev.attributes["path"], json!("/project/src/creds.py"));
    assert_eq!(rename_ev.attributes["old_name"], json!("secrets.py"));
    assert_eq!(
        rename_ev.attributes["old_path"],
        json!("/project/src/secrets.py")
    );

    let move_ev = &sink.artifacts[5];
    assert_eq!(
        move_ev.attributes["path"],
        json!("/project/archive/creds.py")
    );
    assert_eq!(
        move_ev.attributes["old_path"],
        json!("/project/src/creds.py")
    );

    let delete_file_ev = &sink.artifacts[6];
    assert_eq!(delete_file_ev.attributes["content_id"], json!(88));
    assert_eq!(
        delete_file_ev.attributes["path"],
        json!("/project/archive/creds.py")
    );

    let delete_dir_ev = &sink.artifacts[7];
    assert_eq!(delete_dir_ev.attributes["deleted_entries_count"], json!(2));

    let sys_label_ev = &sink.artifacts[9];
    assert_eq!(sys_label_ev.attributes["label_name"], json!("External change"));
    assert_eq!(sys_label_ev.attributes["project_id"], json!("proj-abc"));
    assert_eq!(sys_label_ev.attributes["label_color"], json!(-65536));
}

#[test]
fn parses_local_history_using_record_index_companion() {
    let dir = TempDir::new().unwrap();

    let cs1 = encode_changeset_canonical(
        501,
        1_710_000_000_000,
        Some("Create file"),
        &[change_create_file(10, "/repo/main.rs")],
    );
    let cs2 = encode_changeset_canonical(
        502,
        1_710_000_120_000,
        Some("Delete"),
        &[change_delete_file_entry(
            11,
            "/repo/main.rs",
            "main.rs",
            42,
            1_710_000_100_000,
            false,
        )],
    );

    // Place records at arbitrary offsets with 8-byte header and padding between slots.
    let mut storage = vec![0u8; 8];
    let offset1 = storage.len() as i64;
    storage.extend_from_slice(&cs1);
    storage.extend_from_slice(&[0u8; 24]); // slot slack
    let offset2 = storage.len() as i64;
    storage.extend_from_slice(&cs2);

    // Build 32-byte LocalHistoryRecordsTable index:
    // Record 0 (header 32 bytes) + Record 1 (cs1) + Record 2 (freed) + Record 3 (cs2) + Record 4 (OOB)
    let mut index = vec![0u8; 32];
    index[0..4].copy_from_slice(&6i32.to_be_bytes()); // version
    index[4..8].copy_from_slice(&0x1234_5678i32.to_be_bytes());

    let push_slot_32 = |buf: &mut Vec<u8>, addr: i64, size: i32, cap: i32, ts: i64| {
        buf.extend_from_slice(&addr.to_be_bytes());
        buf.extend_from_slice(&size.to_be_bytes());
        buf.extend_from_slice(&cap.to_be_bytes());
        buf.extend_from_slice(&ts.to_be_bytes());
        buf.extend_from_slice(&0i32.to_be_bytes());
        buf.extend_from_slice(&0i32.to_be_bytes());
    };
    push_slot_32(&mut index, offset1, cs1.len() as i32, cs1.len() as i32 + 24, 1_710_000_000_000);
    push_slot_32(&mut index, -1, -1, 0, 0); // freed slot
    push_slot_32(&mut index, offset2, cs2.len() as i32, cs2.len() as i32, 1_710_000_120_000);
    push_slot_32(&mut index, 999_999, 64, 64, 1_710_000_200_000); // out-of-bounds

    let data_path = dir.path().join("changes.storageData");
    let index_path = dir.path().join("changes.storageRecordIndex");
    fs::write(&data_path, &storage).unwrap();
    fs::write(&index_path, &index).unwrap();

    let input = make_input(
        data_path,
        "LocalHistory/changes.storageData",
        vec![index_path],
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 2);
    assert_eq!(stats.warnings, 1); // INDEX_OUT_OF_BOUNDS for record 4
    assert_eq!(sink.warnings[0].code, "INDEX_OUT_OF_BOUNDS");

    assert_eq!(sink.artifacts[0].attributes["indexed"], json!(true));
    assert_eq!(sink.artifacts[0].attributes["index_record_id"], json!(1));
    assert_eq!(sink.artifacts[0].provenance.byte_offset, Some(offset1 as u64));
    assert_eq!(sink.artifacts[0].provenance.byte_length, Some(cs1.len() as u64));

    assert_eq!(sink.artifacts[1].attributes["indexed"], json!(true));
    assert_eq!(sink.artifacts[1].attributes["index_record_id"], json!(3));
    assert_eq!(sink.artifacts[1].attributes["change_type"], json!("delete"));
    assert_eq!(sink.artifacts[1].attributes["content_id"], json!(42));
}

#[test]
fn rejects_xml_dtd_declarations() {
    let dir = TempDir::new().unwrap();
    let hostile_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE application [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<application>
  <component name="RecentProjectsManager">
    <option name="lastOpenedProject" value="&xxe;" />
  </component>
</application>
"#;
    let file_path = dir.path().join("recentProjects.xml");
    fs::write(&file_path, hostile_xml).unwrap();
    let input = make_input(file_path, "options/recentProjects.xml", vec![]);
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed(_)));
    assert_eq!(err.code(), "MALFORMED_EVIDENCE");

    let hostile_ds = r#"<?xml version="1.0"?>
<!DOCTYPE project SYSTEM "http://evil.invalid/dtd">
<project><component name="DataSourceManagerImpl"/></project>"#;
    let ds_path = dir.path().join("dataSources.xml");
    fs::write(&ds_path, hostile_ds).unwrap();
    let ds_input = make_input(ds_path, ".idea/dataSources.xml", vec![]);
    let err2 = parse_input(
        &ds_input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err2, PluginError::Malformed(_)));
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_for_primary_and_companion_inputs() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let target = dir.path().join("real.xml");
    fs::write(
        &target,
        r#"<application><component name="RecentProjectsManager"/></application>"#,
    )
    .unwrap();
    let link = dir.path().join("recentProjects.xml");
    symlink(&target, &link).unwrap();

    let input = make_input(link, "options/recentProjects.xml", vec![]);
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::UnsupportedInput(_)));
    assert_eq!(err.code(), "UNSUPPORTED_INPUT");

    // Symlink companion must also be rejected
    let storage = dir.path().join("changes.storageData");
    fs::write(&storage, b"").unwrap();
    let real_idx = dir.path().join("real.idx");
    fs::write(&real_idx, b"").unwrap();
    let link_idx = dir.path().join("changes.storageRecordIndex");
    symlink(&real_idx, &link_idx).unwrap();
    let comp_input = make_input(storage, "LocalHistory/changes.storageData", vec![link_idx]);
    let err2 = parse_input(
        &comp_input,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err2, PluginError::UnsupportedInput(_)));
}

#[test]
fn respects_cancellation_and_input_size_limits() {
    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("recentProjects.xml");
    fs::write(
        &file_path,
        r#"<application><component name="RecentProjectsManager"><option name="lastOpenedProject" value="/tmp/demo"/></component></application>"#,
    )
    .unwrap();

    let input = make_input(file_path.clone(), "options/recentProjects.xml", vec![]);
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let err = parse_input(&input, ParseConfig::default(), cancelled, &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert_eq!(err.code(), "CANCELLED");

    let mut small_cfg = ParseConfig::default();
    small_cfg.max_xml_bytes = 32;
    let err2 = parse_input(
        &input,
        small_cfg,
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err2, PluginError::InputTooLarge { .. }));
    assert_eq!(err2.code(), "INPUT_LIMIT");
}

#[test]
fn jsonl_protocol_roundtrip_and_error_handling() {
    let dir = TempDir::new().unwrap();
    let file_path = dir.path().join("recentProjects.xml");
    fs::write(
        &file_path,
        r#"<application>
  <component name="RecentProjectsManager">
    <option name="additionalInfo">
      <map>
        <entry key="$USER_HOME$/code/service">
          <value>
            <RecentProjectMetaInfo opened="true">
              <option name="productionCode" value="GO" />
              <option name="projectOpenTimestamp" value="1700000000000" />
            </RecentProjectMetaInfo>
          </value>
        </entry>
      </map>
    </option>
  </component>
</application>"#,
    )
    .unwrap();

    let commands = [
        json!({"type": "input", "input_id": "early", "staged_path": file_path}),
        json!({"type": "start", "protocol": "wrong/v0", "run_id": "r0"}),
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r1", "config": {"unknownKey": 1}}),
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r2", "config": {"maxRecords": 100}}),
        json!({
            "type": "input",
            "input_id": "in-1",
            "staged_path": file_path,
            "metadata": {"source_path": "/Users/bob/Library/Application Support/JetBrains/GoLand2024.1/options/recentProjects.xml"}
        }),
        json!({"type": "finish"}),
    ];

    let mut inbound = String::new();
    for cmd in &commands {
        inbound.push_str(&cmd.to_string());
        inbound.push('\n');
    }

    let mut stdout = Vec::new();
    run_protocol(Cursor::new(inbound.into_bytes()), &mut stdout).unwrap();

    let frames: Vec<Value> = String::from_utf8(stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
    assert_eq!(frames[1]["type"], "error");
    assert_eq!(frames[1]["code"], "PROTOCOL_ERROR");
    assert_eq!(frames[2]["type"], "error");
    assert_eq!(frames[2]["code"], "INVALID_CONFIG");
    assert_eq!(frames[3]["type"], "ready");
    assert_eq!(frames[3]["capabilities"]["local_history_storage"], true);

    let artifact_frame = frames
        .iter()
        .find(|f| f["type"] == "artifact" && f["input_id"] == "in-1")
        .expect("expected artifact frame");
    assert_eq!(artifact_frame["artifact"]["type"], "dev.ide_project");
    assert_eq!(
        artifact_frame["artifact"]["attributes"]["ide_family"],
        "GoLand"
    );
    assert_eq!(
        artifact_frame["artifact"]["attributes"]["display_path"],
        "/Users/bob/code/service"
    );

    let complete_1 = frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "in-1")
        .expect("expected complete frame for in-1");
    assert_eq!(complete_1["stats"]["artifacts"], 1);

    // Separate protocol session verifying cancel command stops subsequent input
    let cancel_commands = [
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r-cancel"}),
        json!({"type": "cancel"}),
        json!({
            "type": "input",
            "input_id": "in-2",
            "staged_path": file_path,
            "metadata": {"source_path": "/Users/bob/options/recentProjects.xml"}
        }),
        json!({"type": "finish"}),
    ];
    let mut cancel_in = String::new();
    for cmd in &cancel_commands {
        cancel_in.push_str(&cmd.to_string());
        cancel_in.push('\n');
    }
    let mut cancel_out = Vec::new();
    run_protocol(Cursor::new(cancel_in.into_bytes()), &mut cancel_out).unwrap();
    let cancel_frames: Vec<Value> = String::from_utf8(cancel_out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    let cancel_err = cancel_frames
        .iter()
        .find(|f| f["type"] == "error" && f["input_id"] == "in-2")
        .expect("expected cancel error frame for in-2");
    assert_eq!(cancel_err["code"], "CANCELLED");

    let complete_2 = cancel_frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "in-2")
        .expect("expected complete frame for in-2");
    assert_eq!(complete_2["stats"]["cancelled"], true);

    // Output limit enforcement
    let small_cmd = format!(
        "{}\n{}\n",
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r3"}),
        json!({"type": "finish"})
    );
    let mut tiny_out = Vec::new();
    let limit_err =
        run_protocol_with_limit(Cursor::new(small_cmd.into_bytes()), &mut tiny_out, 16)
            .unwrap_err();
    assert!(matches!(limit_err, PluginError::OutputLimit(16)));
}

#[test]
fn parses_compact_local_history_and_16byte_index_with_corrupt_index_fallback() {
    let dir = TempDir::new().unwrap();

    // Compact ChangeSet: id(8), timestamp(8), direct UTF name, count(4), changes without per-change id
    let mut compact_body = Vec::new();
    compact_body.extend_from_slice(&777i64.to_be_bytes());
    compact_body.extend_from_slice(&1_720_000_000_000i64.to_be_bytes());
    push_utf(&mut compact_body, "Reformat Code");
    compact_body.extend_from_slice(&2i32.to_be_bytes());
    // CreateFileChange (1) without change_id
    compact_body.extend_from_slice(&1i32.to_be_bytes());
    push_utf(&mut compact_body, "/app/lib.rs");
    // DeleteChange (7) compact (content_id + old_ts)
    compact_body.extend_from_slice(&7i32.to_be_bytes());
    push_utf(&mut compact_body, "/app/old.rs");
    compact_body.extend_from_slice(&55i32.to_be_bytes());
    compact_body.extend_from_slice(&1_719_999_000_000i64.to_be_bytes());

    let framed = wrap_length_prefixed(&compact_body);
    let data_path = dir.path().join("changes.storageData");
    fs::write(&data_path, &framed).unwrap();

    // 16-byte AbstractRecordsTable index pointing to framed record (offset=0, size=framed.len())
    let mut index16 = vec![0u8; 16];
    index16.extend_from_slice(&0i64.to_be_bytes());
    index16.extend_from_slice(&(framed.len() as i32).to_be_bytes());
    index16.extend_from_slice(&(framed.len() as i32).to_be_bytes());
    let index16_path = dir.path().join("changes.storageRecordIndex");
    fs::write(&index16_path, &index16).unwrap();

    let input16 = make_input(
        data_path.clone(),
        "LocalHistory/changes.storageData",
        vec![index16_path.clone()],
    );
    let mut sink16 = CollectingSink::default();
    let stats16 = parse_input(
        &input16,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink16,
    )
    .unwrap();
    assert_eq!(stats16.artifacts, 2);
    assert_eq!(sink16.artifacts[0].attributes["indexed"], json!(true));
    assert_eq!(sink16.artifacts[0].attributes["action_name"], json!("Reformat Code"));
    assert_eq!(sink16.artifacts[1].attributes["change_type"], json!("delete"));
    assert_eq!(sink16.artifacts[1].attributes["content_id"], json!(55));

    // Corrupt index triggers warning and falls back to standalone parsing
    fs::write(&index16_path, b"not-a-valid-index").unwrap();
    let mut sink_fb = CollectingSink::default();
    let stats_fb = parse_input(
        &input16,
        ParseConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink_fb,
    )
    .unwrap();
    assert_eq!(stats_fb.artifacts, 2);
    assert!(sink_fb.warnings.iter().any(|w| w.code == "INDEX_FALLBACK"));
    assert_eq!(sink_fb.artifacts[0].attributes["indexed"], json!(false));
}
