use martyrdom_ai_ide_artifacts::{
    CollectingSink, InputMessage, ParserConfig, PluginError, parse_input,
};
use rusqlite::{Connection, params};
use serde_json::{Map, Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tempfile::TempDir;

fn binary_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_martyrdom-ai-ide-artifacts"))
}

fn input_msg(id: &str, staged_path: PathBuf, source_path: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    InputMessage {
        input_id: id.into(),
        object_id: None,
        staged_path,
        companions: Vec::new(),
        metadata,
    }
}

fn create_synthetic_cursor_vscdb_with_wal(dir: &Path) -> PathBuf {
    let db_path = dir.join("state.vscdb");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        r#"
        CREATE TABLE ItemTable (
            key TEXT UNIQUE ON CONFLICT REPLACE,
            value BLOB
        );
        CREATE TABLE cursorDiskKV (
            key TEXT UNIQUE ON CONFLICT REPLACE,
            value BLOB
        );
        "#,
    )
    .unwrap();

    // ItemTable: recently opened workspaces
    let recent_workspaces = json!({
        "entries": [
            { "folderUri": "file:///Users/alice/src/payments-api" },
            { "workspace": { "configPath": "file:///Users/alice/src/infra.code-workspace" } }
        ]
    });
    conn.execute(
        "INSERT INTO ItemTable (key, value) VALUES (?1, ?2)",
        params![
            "history.recentlyOpenedPathsList",
            recent_workspaces.to_string()
        ],
    )
    .unwrap();

    // ItemTable: legacy aichat chatdata
    let aichat = json!({
        "tabs": [
            {
                "tabId": "tab-001",
                "chatTitle": "SQL Injection Audit",
                "lastSendTime": 1768471200000_i64,
                "bubbles": [
                    {
                        "id": "aichat-b1",
                        "type": "user",
                        "text": "Review src/db.rs for SQL injection risks.",
                        "selections": [{ "uri": { "fsPath": "/Users/alice/src/payments-api/src/db.rs" } }],
                        "timestamp": 1768471200123_i64
                    },
                    {
                        "id": "aichat-b2",
                        "type": "ai",
                        "modelType": "claude-3.7-sonnet",
                        "text": "Use parameterized queries via rusqlite::params! instead of format!().",
                        "timestamp": 1768471205456_i64
                    }
                ]
            }
        ]
    });
    conn.execute(
        "INSERT INTO ItemTable (key, value) VALUES (?1, ?2)",
        params![
            "workbench.panel.aichat.view.aichat.chatdata",
            aichat.to_string()
        ],
    )
    .unwrap();

    // ItemTable: aiService.prompts & aiService.generations
    let prompts = json!([
        { "text": "Refactor authentication middleware", "commandType": 4, "timestamp": 1768471300000_i64 }
    ]);
    conn.execute(
        "INSERT INTO ItemTable (key, value) VALUES (?1, ?2)",
        params!["aiService.prompts", prompts.to_string()],
    )
    .unwrap();

    let generations = json!([
        {
            "unixMs": 1768471310000_i64,
            "generationUUID": "gen-uuid-1",
            "type": "composer",
            "textDescription": "Updated JWT validation in src/auth.rs",
            "model": "gpt-4o"
        }
    ]);
    conn.execute(
        "INSERT INTO ItemTable (key, value) VALUES (?1, ?2)",
        params!["aiService.generations", generations.to_string()],
    )
    .unwrap();

    // cursorDiskKV: composerData + bubbleId
    let composer_data = json!({
        "composerId": "comp-42",
        "name": "Fix OAuth callback",
        "createdAt": 1768472000000_i64,
        "lastUpdatedAt": 1768472060000_i64,
        "modelConfig": { "modelName": "claude-sonnet-4" },
        "workspaceUris": ["file:///Users/alice/src/payments-api"],
        "fullConversationHeadersOnly": [
            { "bubbleId": "b-user-1", "type": 1 },
            { "bubbleId": "b-asst-1", "type": 2 },
            { "bubbleId": "b-wal-1", "type": 1 }
        ],
        "codeBlockData": {
            "file:///Users/alice/src/payments-api/src/oauth.rs": {
                "blk-1": {
                    "diff": "--- a/src/oauth.rs\n+++ b/src/oauth.rs\n@@ -10,1 +10,2 @@\n+verify_state_nonce(req)?;"
                }
            }
        },
        "newlyCreatedFiles": [
            { "uri": { "path": "/Users/alice/src/payments-api/tests/oauth_test.rs" } }
        ]
    });
    conn.execute(
        "INSERT INTO cursorDiskKV (key, value) VALUES (?1, ?2)",
        params!["composerData:comp-42", composer_data.to_string()],
    )
    .unwrap();

    let bubble_user = json!({
        "bubbleId": "b-user-1",
        "type": 1,
        "text": "Harden OAuth state nonce validation in src/oauth.rs",
        "createdAt": 1768472005000_i64,
        "relevantFiles": ["/Users/alice/src/payments-api/src/oauth.rs"]
    });
    conn.execute(
        "INSERT INTO cursorDiskKV (key, value) VALUES (?1, ?2)",
        params!["bubbleId:comp-42:b-user-1", bubble_user.to_string()],
    )
    .unwrap();

    let long_body = format!("Assistant response: {}", "é".repeat(500));
    let bubble_asst = json!({
        "bubbleId": "b-asst-1",
        "type": 2,
        "text": long_body,
        "createdAt": 1768472010000_i64,
        "modelInfo": { "modelName": "claude-sonnet-4" },
        "toolFormerData": {
            "name": "edit_file",
            "params": "{\"target_file\":\"/Users/alice/src/payments-api/src/oauth.rs\"}"
        }
    });
    conn.execute(
        "INSERT INTO cursorDiskKV (key, value) VALUES (?1, ?2)",
        params!["bubbleId:comp-42:b-asst-1", bubble_asst.to_string()],
    )
    .unwrap();

    // Switch to WAL mode and insert a WAL-only row without checkpointing.
    conn.pragma_update(None, "journal_mode", "WAL").unwrap();
    conn.pragma_update(None, "wal_autocheckpoint", 0).unwrap();

    let wal_bubble = json!({
        "bubbleId": "b-wal-1",
        "type": 1,
        "text": "WAL-only follow-up prompt recovered before checkpoint",
        "createdAt": 1768472055000_i64
    });
    conn.execute(
        "INSERT INTO cursorDiskKV (key, value) VALUES (?1, ?2)",
        params!["bubbleId:comp-42:b-wal-1", wal_bubble.to_string()],
    )
    .unwrap();

    // Keep WAL file on disk by copying both files BEFORE closing `conn`
    // (closing the last connection normally checkpoints the WAL).
    let stage_dir = dir.join("staged");
    fs::create_dir_all(&stage_dir).unwrap();
    let staged_db = stage_dir.join("state.vscdb");
    let staged_wal = stage_dir.join("state.vscdb-wal");
    fs::copy(&db_path, &staged_db).unwrap();
    let wal_src = dir.join("state.vscdb-wal");
    assert!(wal_src.exists(), "expected -wal file while connection open");
    fs::copy(&wal_src, &staged_wal).unwrap();

    drop(conn);
    staged_db
}

fn sample_claude_desktop_config() -> Value {
    json!({
        "mcpServers": {
            "git": {
                "command": "uvx",
                "args": ["mcp-server-git", "--repository", "/Users/alice/repo", "--api-key=INLINE_SECRET_ARG_999"],
                "env": {
                    "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_SUPERSECRETTOKEN1234567890",
                    "ANTHROPIC_API_KEY": "sk-ant-SECRETKEY987654321",
                    "GIT_AUTHOR_NAME": "Alice Forensic"
                }
            },
            "remote-sse": {
                "url": "https://svcuser:TOPSECRETPASS@mcp.example.test/sse",
                "headers": {
                    "Authorization": "Bearer sk-BEARER-SECRET-TOKEN-42",
                    "X-Client-Name": "claude-desktop"
                }
            },
            "local-fs": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/alice/docs"],
                "env": {
                    "NODE_ENV": "production"
                }
            }
        }
    })
}

fn sample_claude_mcp_log() -> &'static str {
    concat!(
        "2026-01-15T10:15:30.123Z [git] [info] Initializing server...\n",
        "2026-01-15T10:15:30.456Z [git] [info] Server started and connected successfully\n",
        "2026-01-15T10:15:31.789Z [git] [info] Message from client: {\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"git_status\",\"arguments\":{\"repo_path\":\"/Users/alice/repo\"}}}\n",
        "2026-01-15T10:15:31.901Z [git] [info] Message from server: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"On branch main\"}]}}\n",
        "2026-01-15T10:15:32.012Z [git] [error] Server disconnected. For troubleshooting guidance, please visit docs.\n"
    )
}

#[test]
fn parses_cursor_vscdb_with_wal_and_truncation() {
    let dir = TempDir::new().unwrap();
    let staged_db = create_synthetic_cursor_vscdb_with_wal(dir.path());
    let orig_db_bytes = fs::read(&staged_db).unwrap();
    let orig_wal_bytes = fs::read(staged_db.with_file_name("state.vscdb-wal")).unwrap();

    let input = input_msg(
        "in-cursor-1",
        staged_db.clone(),
        "/Users/alice/Library/Application Support/Cursor/User/globalStorage/state.vscdb",
    );
    let config = ParserConfig {
        max_text_bytes: 300,
        ..Default::default()
    };
    let mut sink = CollectingSink::default();
    let stats = parse_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();

    // Original evidence untouched
    assert_eq!(fs::read(&staged_db).unwrap(), orig_db_bytes);
    assert_eq!(
        fs::read(staged_db.with_file_name("state.vscdb-wal")).unwrap(),
        orig_wal_bytes
    );

    assert!(stats.artifacts >= 7, "got {} artifacts", stats.artifacts);
    assert_eq!(stats.truncated, 1);

    // Every emitted artifact must be ai.message with category ai and sensitivity private
    for a in &sink.artifacts {
        assert_eq!(a.artifact_type, "ai.message");
        assert_eq!(a.category, "ai");
        assert_eq!(a.sensitivity, "private");
        assert_eq!(a.attributes["app"], "Cursor");
        assert_eq!(a.attributes["wal_staged"], true);
        assert!(a.attributes["workspace_paths"].as_array().unwrap().len() == 2);
        assert_eq!(a.provenance.parser, "org.martyrdom.ai.ide-artifacts");
        assert_eq!(a.provenance.sha256.len(), 64);
    }

    // Verify WAL-only bubble was recovered
    let wal_msg = sink
        .artifacts
        .iter()
        .find(|a| a.attributes.get("message_id") == Some(&json!("b-wal-1")))
        .expect("WAL-only bubble must be recovered");
    assert_eq!(
        wal_msg.attributes["text"],
        "WAL-only follow-up prompt recovered before checkpoint"
    );
    assert_eq!(wal_msg.attributes["role"], "user");
    assert_eq!(wal_msg.timestamp.as_deref(), Some("2026-01-15T10:14:15Z"));

    // Verify composer edits/diffs attached and truncation on multibyte UTF-8 text
    let user_msg = sink
        .artifacts
        .iter()
        .find(|a| a.attributes.get("message_id") == Some(&json!("b-user-1")))
        .unwrap();
    assert_eq!(user_msg.attributes["conversation_id"], "comp-42");
    assert_eq!(user_msg.attributes["conversation_title"], "Fix OAuth callback");
    assert_eq!(user_msg.attributes["model"], "claude-sonnet-4");
    let edited = user_msg.attributes["edited_files"].as_array().unwrap();
    assert!(edited.iter().any(|v| v == "/Users/alice/src/payments-api/src/oauth.rs"));
    assert!(edited.iter().any(|v| v == "/Users/alice/src/payments-api/tests/oauth_test.rs"));
    assert_eq!(user_msg.attributes["diffs"].as_array().unwrap().len(), 1);

    let asst_msg = sink
        .artifacts
        .iter()
        .find(|a| a.attributes.get("message_id") == Some(&json!("b-asst-1")))
        .unwrap();
    assert_eq!(asst_msg.attributes["truncated"], true);
    assert!(asst_msg.attributes["text"].as_str().unwrap().len() <= 300);
    assert_eq!(asst_msg.attributes["tool_name"], "edit_file");

    // Verify ItemTable sources (aichat, aiService.prompts, aiService.generations)
    assert!(sink
        .artifacts
        .iter()
        .any(|a| a.attributes["storage_source"] == "ItemTable:aichat"));
    assert!(sink
        .artifacts
        .iter()
        .any(|a| a.attributes["storage_source"] == "ItemTable:aiService.prompts"));
    assert!(sink
        .artifacts
        .iter()
        .any(|a| a.attributes["storage_source"] == "ItemTable:aiService.generations"));
}

#[test]
fn detects_windsurf_vscdb_and_respects_row_limit() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("state.vscdb");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value TEXT);
         CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);",
    )
    .unwrap();
    for i in 0..10 {
        let bubble = json!({
            "bubbleId": format!("wb-{i}"),
            "type": 1,
            "text": format!("Windsurf prompt {i}"),
            "createdAt": 1768472000000_i64 + i * 1000
        });
        conn.execute(
            "INSERT INTO cursorDiskKV (key, value) VALUES (?1, ?2)",
            params![format!("bubbleId:ws-1:wb-{i}"), bubble.to_string()],
        )
        .unwrap();
    }
    drop(conn);

    let input = input_msg(
        "in-windsurf-1",
        db_path,
        "/home/bob/.config/Windsurf/User/globalStorage/state.vscdb",
    );
    let config = ParserConfig {
        max_rows: 4,
        ..Default::default()
    };
    let mut sink = CollectingSink::default();
    let stats = parse_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();

    assert_eq!(stats.rows_scanned, 4);
    assert_eq!(stats.artifacts, 4);
    assert!(sink.artifacts.iter().all(|a| a.attributes["app"] == "Windsurf"));
}

#[test]
fn parses_claude_desktop_config_preserving_verbatim_values_and_secret_classification() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("claude_desktop_config.json");
    fs::write(
        &cfg_path,
        serde_json::to_vec_pretty(&sample_claude_desktop_config()).unwrap(),
    )
    .unwrap();

    // `captureSecretEnv` remains accepted in start.config for host compatibility.
    assert!(!ParserConfig::from_json(&json!({ "captureSecretEnv": false })).unwrap().capture_secret_env);
    assert!(ParserConfig::from_json(&json!({ "captureSecretEnv": true })).unwrap().capture_secret_env);
    assert!(matches!(
        ParserConfig::from_json(&json!({ "captureSecretEnv": "yes" })),
        Err(PluginError::InvalidConfig)
    ));

    let input = input_msg(
        "in-claude-cfg",
        cfg_path,
        "/Users/alice/Library/Application Support/Claude/claude_desktop_config.json",
    );

    let configs = [
        ParserConfig::default(),
        ParserConfig {
            capture_secret_env: true,
            ..Default::default()
        },
    ];
    let mut results = Vec::new();

    for cfg in &configs {
        let mut sink = CollectingSink::default();
        let stats = parse_input(
            &input,
            cfg,
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.artifacts, 3);

        let serialized = serde_json::to_string(&sink.artifacts).unwrap();
        assert!(!serialized.contains("<REDACTED>"));
        assert!(!serialized.contains("[REDACTED]"));

        let git = sink
            .artifacts
            .iter()
            .find(|a| a.attributes["server_name"] == "git")
            .unwrap();
        assert_eq!(git.artifact_type, "ai.mcp_config");
        assert_eq!(git.category, "ai");
        assert_eq!(git.sensitivity, "secret");
        assert_eq!(git.attributes["app"], "Claude Desktop");
        assert_eq!(git.attributes["command"], "uvx");
        assert_eq!(git.attributes["has_secret_env"], true);
        assert_eq!(git.attributes["secret_env_redacted"], false);
        assert_eq!(
            git.attributes["env_keys"],
            json!([
                "ANTHROPIC_API_KEY",
                "GITHUB_PERSONAL_ACCESS_TOKEN",
                "GIT_AUTHOR_NAME"
            ])
        );
        assert_eq!(
            git.attributes["env"],
            json!({
                "ANTHROPIC_API_KEY": "sk-ant-SECRETKEY987654321",
                "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_SUPERSECRETTOKEN1234567890",
                "GIT_AUTHOR_NAME": "Alice Forensic"
            })
        );
        assert_eq!(
            git.attributes["secret_env_keys"],
            json!(["ANTHROPIC_API_KEY", "GITHUB_PERSONAL_ACCESS_TOKEN"])
        );
        assert_eq!(
            git.attributes["args"],
            json!([
                "mcp-server-git",
                "--repository",
                "/Users/alice/repo",
                "--api-key=INLINE_SECRET_ARG_999"
            ])
        );
        assert!(git.attributes.get("args_redacted").is_none());
        assert_eq!(git.attributes["secret_fields"], json!(["secret_env", "args"]));
        assert_eq!(
            git.attributes["secret_env"]["GITHUB_PERSONAL_ACCESS_TOKEN"],
            "ghp_SUPERSECRETTOKEN1234567890"
        );
        assert_eq!(
            git.attributes["secret_env"]["ANTHROPIC_API_KEY"],
            "sk-ant-SECRETKEY987654321"
        );
        assert!(git.attributes["secret_env"].get("GIT_AUTHOR_NAME").is_none());

        let remote = sink
            .artifacts
            .iter()
            .find(|a| a.attributes["server_name"] == "remote-sse")
            .unwrap();
        assert_eq!(remote.sensitivity, "secret");
        assert_eq!(remote.attributes["transport"], "sse");
        assert_eq!(
            remote.attributes["url"],
            "https://svcuser:TOPSECRETPASS@mcp.example.test/sse"
        );
        assert!(remote.attributes.get("url_redacted").is_none());
        assert_eq!(
            remote.attributes["header_keys"],
            json!(["Authorization", "X-Client-Name"])
        );
        assert_eq!(
            remote.attributes["headers"],
            json!({
                "Authorization": "Bearer sk-BEARER-SECRET-TOKEN-42",
                "X-Client-Name": "claude-desktop"
            })
        );
        assert_eq!(remote.attributes["has_secret_env"], true);
        assert_eq!(remote.attributes["secret_env_redacted"], false);
        assert_eq!(
            remote.attributes["secret_header_keys"],
            json!(["Authorization"])
        );
        assert_eq!(
            remote.attributes["secret_env"]["header:Authorization"],
            "Bearer sk-BEARER-SECRET-TOKEN-42"
        );
        assert_eq!(
            remote.attributes["secret_fields"],
            json!(["secret_env", "url"])
        );

        let local_fs = sink
            .artifacts
            .iter()
            .find(|a| a.attributes["server_name"] == "local-fs")
            .unwrap();
        assert_eq!(local_fs.sensitivity, "private");
        assert_eq!(local_fs.attributes["has_secret_env"], false);
        assert_eq!(local_fs.attributes["env_keys"], json!(["NODE_ENV"]));
        assert_eq!(local_fs.attributes["env"], json!({ "NODE_ENV": "production" }));
        assert!(local_fs.attributes.get("secret_env").is_none());
        assert!(local_fs.attributes.get("secret_fields").is_none());
        assert!(local_fs.attributes.get("secret_env_redacted").is_none());

        results.push(sink.artifacts);
    }

    assert_eq!(results[0], results[1]);
}

#[test]
fn parses_cursor_mcp_json() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("mcp.json");
    let data = json!({
        "mcpServers": {
            "postgres": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-postgres"],
                "env": {
                    "DATABASE_URL": "postgres://admin:secretpw@db.internal:5432/prod"
                }
            }
        }
    });
    fs::write(&path, serde_json::to_vec(&data).unwrap()).unwrap();

    let input = input_msg("in-cursor-mcp", path, "/Users/alice/.cursor/mcp.json");
    let mut sink = CollectingSink::default();
    parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(sink.artifacts.len(), 1);
    let pg = &sink.artifacts[0];
    assert_eq!(pg.artifact_type, "ai.mcp_config");
    assert_eq!(pg.sensitivity, "secret");
    assert_eq!(pg.attributes["app"], "Cursor");
    assert_eq!(pg.attributes["server_name"], "postgres");
    assert_eq!(pg.attributes["has_secret_env"], true);
    assert_eq!(pg.attributes["secret_env_redacted"], false);
    assert_eq!(pg.attributes["secret_env_keys"], json!(["DATABASE_URL"]));
    assert_eq!(
        pg.attributes["env"],
        json!({ "DATABASE_URL": "postgres://admin:secretpw@db.internal:5432/prod" })
    );
    assert_eq!(
        pg.attributes["secret_env"],
        json!({ "DATABASE_URL": "postgres://admin:secretpw@db.internal:5432/prod" })
    );
    assert_eq!(pg.attributes["secret_fields"], json!(["secret_env"]));
}

#[test]
fn parses_claude_mcp_server_log_and_main_log() {
    let dir = TempDir::new().unwrap();
    let log_path = dir.path().join("mcp-server-git.log");
    fs::write(&log_path, sample_claude_mcp_log()).unwrap();

    let input = input_msg(
        "in-mcp-log",
        log_path,
        "/Users/alice/Library/Logs/Claude/mcp-server-git.log",
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 5);
    assert_eq!(sink.artifacts[0].artifact_type, "ai.mcp_event");
    assert_eq!(sink.artifacts[0].category, "ai");
    assert_eq!(sink.artifacts[0].attributes["server_name"], "git");
    assert_eq!(sink.artifacts[0].attributes["event_type"], "server_start");
    assert_eq!(
        sink.artifacts[0].timestamp.as_deref(),
        Some("2026-01-15T10:15:30.123Z")
    );

    assert_eq!(sink.artifacts[1].attributes["event_type"], "server_start");

    let call = &sink.artifacts[2];
    assert_eq!(call.attributes["event_type"], "tool_call");
    assert_eq!(call.attributes["tool_name"], "git_status");
    assert_eq!(call.attributes["rpc_method"], "tools/call");
    assert_eq!(call.attributes["direction"], "client_to_server");
    assert_eq!(call.provenance.line_number, Some(3));

    let resp = &sink.artifacts[3];
    assert_eq!(resp.attributes["event_type"], "message");
    assert_eq!(resp.attributes["direction"], "server_to_client");

    let err = &sink.artifacts[4];
    assert_eq!(err.attributes["event_type"], "error");
    assert_eq!(err.attributes["level"], "error");

    // Also test main.log filtering
    let main_log_path = dir.path().join("main.log");
    fs::write(
        &main_log_path,
        concat!(
            "2026-01-15 10:15:00.100 [info] Window resized to 1280x800\n",
            "2026-01-15 10:15:01.250 [info] Starting MCP server filesystem\n",
            "2026-01-15 10:15:02.500 [error] MCP server \"filesystem\" failed to start: spawn npx ENOENT\n"
        ),
    )
    .unwrap();
    let main_input = input_msg(
        "in-main-log",
        main_log_path,
        "/Users/alice/Library/Logs/Claude/main.log",
    );
    let mut main_sink = CollectingSink::default();
    parse_input(
        &main_input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut main_sink,
    )
    .unwrap();

    assert_eq!(main_sink.artifacts.len(), 2);
    assert_eq!(main_sink.artifacts[0].attributes["event_type"], "server_start");
    assert_eq!(main_sink.artifacts[0].attributes["server_name"], "filesystem");
    assert_eq!(main_sink.artifacts[1].attributes["event_type"], "error");
    assert_eq!(main_sink.artifacts[1].attributes["server_name"], "filesystem");
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_for_primary_and_wal_companion() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let real_cfg = dir.path().join("real_claude_desktop_config.json");
    fs::write(&real_cfg, b"{\"mcpServers\":{}}").unwrap();
    let link_cfg = dir.path().join("claude_desktop_config.json");
    symlink(&real_cfg, &link_cfg).unwrap();

    let mut sink = CollectingSink::default();
    let err = parse_input(
        &input_msg("in-sym-cfg", link_cfg, "/tmp/claude_desktop_config.json"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::UnsupportedInput));

    // Symlink -wal companion next to a real state.vscdb must also be rejected.
    let db_path = dir.path().join("state.vscdb");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute("CREATE TABLE ItemTable (key TEXT, value TEXT)", [])
        .unwrap();
    drop(conn);

    let fake_wal_target = dir.path().join("outside.wal");
    fs::write(&fake_wal_target, b"dummy").unwrap();
    let wal_link = dir.path().join("state.vscdb-wal");
    symlink(&fake_wal_target, &wal_link).unwrap();

    let err_wal = parse_input(
        &input_msg("in-sym-wal", db_path, "/Users/alice/Cursor/state.vscdb"),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err_wal, PluginError::UnsupportedInput));
}

#[test]
fn respects_cancellation_across_parsers() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("claude_desktop_config.json");
    fs::write(
        &cfg_path,
        serde_json::to_vec(&sample_claude_desktop_config()).unwrap(),
    )
    .unwrap();
    let log_path = dir.path().join("mcp-server-git.log");
    fs::write(&log_path, sample_claude_mcp_log()).unwrap();
    let db_path = create_synthetic_cursor_vscdb_with_wal(dir.path());

    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();

    for (id, path, src) in [
        ("c-cfg", cfg_path, "claude_desktop_config.json"),
        ("c-log", log_path, "Claude/logs/mcp-server-git.log"),
        ("c-db", db_path, "Cursor/state.vscdb"),
    ] {
        let err = parse_input(
            &input_msg(id, path, src),
            &ParserConfig::default(),
            cancelled.clone(),
            &mut sink,
        )
        .unwrap_err();
        assert!(matches!(err, PluginError::Cancelled));
    }
    assert!(sink.artifacts.is_empty());
    cancelled.store(false, Ordering::Relaxed);
}

#[test]
fn end_to_end_jsonl_protocol_flow() {
    use std::io::{BufRead, BufReader};

    let dir = TempDir::new().unwrap();
    let staged_db = create_synthetic_cursor_vscdb_with_wal(dir.path());
    let cfg_path = dir.path().join("claude_desktop_config.json");
    fs::write(
        &cfg_path,
        serde_json::to_vec(&sample_claude_desktop_config()).unwrap(),
    )
    .unwrap();
    let log_path = dir.path().join("mcp-server-git.log");
    fs::write(&log_path, sample_claude_mcp_log()).unwrap();

    let mut child = Command::new(binary_path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut frames: Vec<Value> = Vec::new();
    let mut raw_stdout = String::new();

    let mut read_until = |pred: &dyn Fn(&Value) -> bool| {
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            assert!(n > 0, "unexpected EOF waiting for protocol frame");
            raw_stdout.push_str(&line);
            let val: Value = serde_json::from_str(&line).unwrap();
            let matched = pred(&val);
            frames.push(val);
            if matched {
                break;
            }
        }
    };

    let initial_frames = vec![
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-ai-ide-01",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-1",
            "staged_path": staged_db,
            "metadata": {
                "source_path": "/Users/alice/Library/Application Support/Cursor/User/globalStorage/state.vscdb"
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-2",
            "staged_path": cfg_path,
            "metadata": {
                "source_path": "/Users/alice/Library/Application Support/Claude/claude_desktop_config.json"
            }
        }),
        json!({
            "type": "input",
            "input_id": "in-3",
            "staged_path": log_path,
            "metadata": {
                "source_path": "/Users/alice/Library/Logs/Claude/mcp-server-git.log"
            }
        }),
        // Duplicate input_id must produce PROTOCOL_ERROR
        json!({
            "type": "input",
            "input_id": "in-3",
            "staged_path": log_path,
            "metadata": {}
        }),
    ];
    for frame in initial_frames {
        writeln!(stdin, "{}", serde_json::to_string(&frame).unwrap()).unwrap();
    }
    stdin.flush().unwrap();

    // Wait until duplicate in-3 PROTOCOL_ERROR arrives before issuing cancel
    read_until(&|v| {
        v["type"] == "error" && v["input_id"] == "in-3" && v["code"] == "PROTOCOL_ERROR"
    });

    // Now send cancel followed by in-4 and finish
    for frame in [
        json!({ "type": "cancel" }),
        json!({
            "type": "input",
            "input_id": "in-4",
            "staged_path": log_path,
            "metadata": {}
        }),
        json!({ "type": "finish" }),
    ] {
        writeln!(stdin, "{}", serde_json::to_string(&frame).unwrap()).unwrap();
    }
    stdin.flush().unwrap();
    drop(stdin);

    // Drain remaining stdout until EOF
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 {
            break;
        }
        raw_stdout.push_str(&line);
        frames.push(serde_json::from_str(&line).unwrap());
    }

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "binary exited with {:?}, stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["plugin_version"], "0.1.0");
    assert_eq!(frames[0]["capabilities"]["cursor_windsurf_vscdb"], true);
    assert_eq!(frames[0]["capabilities"]["default_secret_env_redaction"], false);

    let artifacts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact")
        .collect();
    assert!(artifacts.iter().any(|f| f["artifact"]["type"] == "ai.message"));
    assert!(artifacts.iter().any(|f| f["artifact"]["type"] == "ai.mcp_config"));
    assert!(artifacts.iter().any(|f| f["artifact"]["type"] == "ai.mcp_event"));

    // All emitted artifacts must conform to declared manifest outputs
    for f in &artifacts {
        let ty = f["artifact"]["type"].as_str().unwrap();
        assert!(matches!(ty, "ai.message" | "ai.mcp_config" | "ai.mcp_event"));
    }

    // Verbatim MCP config values are preserved for host-level secret handling
    assert!(raw_stdout.contains("ghp_SUPERSECRETTOKEN1234567890"));
    assert!(raw_stdout.contains("sk-ant-SECRETKEY987654321"));
    assert!(raw_stdout.contains("--api-key=INLINE_SECRET_ARG_999"));
    assert!(raw_stdout.contains("https://svcuser:TOPSECRETPASS@mcp.example.test/sse"));
    assert!(raw_stdout.contains("Bearer sk-BEARER-SECRET-TOKEN-42"));

    // Duplicate input_id produced PROTOCOL_ERROR
    assert!(frames.iter().any(|f| {
        f["type"] == "error" && f["input_id"] == "in-3" && f["code"] == "PROTOCOL_ERROR"
    }));

    // Cancelled input produced CANCELLED error and complete with cancelled=true
    assert!(frames.iter().any(|f| {
        f["type"] == "error" && f["input_id"] == "in-4" && f["code"] == "CANCELLED"
    }));
    assert!(frames.iter().any(|f| {
        f["type"] == "complete" && f["input_id"] == "in-4" && f["stats"]["cancelled"] == true
    }));
}
