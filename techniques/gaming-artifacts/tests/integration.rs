use martyrdom_gaming_artifacts::{
    Artifact, CollectingSink, InputMessage, ParserConfig, PluginError, parse_input,
};
use serde_json::{Map, Value, json};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
};
use tempfile::TempDir;

fn make_input(path: &Path, source_path: &str, id: &str) -> InputMessage {
    let mut metadata = Map::new();
    metadata.insert("source_path".into(), json!(source_path));
    InputMessage {
        input_id: id.into(),
        object_id: None,
        staged_path: path.to_path_buf(),
        companions: Vec::new(),
        metadata,
    }
}

fn serialized_artifacts(artifacts: &[Artifact]) -> String {
    serde_json::to_string(artifacts).expect("serialize artifacts")
}

#[test]
fn parses_steam_loginusers_vdf() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("loginusers.vdf");
    fs::write(
        &path,
        r#"
// Steam loginusers fixture
"users"
{
    "76561198012345678"
    {
        "AccountName"        "alice_steam"
        "PersonaName"        "Alice \"Ace\""
        "RememberPassword"   "1"
        "WantsOfflineMode"   "0"
        "AllowAutoLogin"     "1"
        "MostRecent"         "1"
        "Timestamp"          "1708000000"
    }
    "76561198099999999"
    {
        "AccountName"        "bob_alt"
        "PersonaName"        "Bob"
        "RememberPassword"   "0"
        "WantsOfflineMode"   "1"
        "AllowAutoLogin"     "0"
        "MostRecent"         "0"
        "Timestamp"          "1707000000"
    }
}
"#,
    )
    .unwrap();

    let input = make_input(
        &path,
        "C:/Program Files (x86)/Steam/config/loginusers.vdf",
        "in-steam-login",
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 2);
    let first = &sink.artifacts[0];
    assert_eq!(first.artifact_type, "gaming.account");
    assert_eq!(first.category, "applications");
    assert_eq!(first.sensitivity, "private");
    assert_eq!(first.timestamp.as_deref(), Some("2024-02-15T12:26:40Z"));
    assert_eq!(first.attributes["platform"], json!("Steam"));
    assert_eq!(first.attributes["account_id"], json!("76561198012345678"));
    assert_eq!(first.attributes["username"], json!("alice_steam"));
    assert_eq!(first.attributes["display_name"], json!("Alice \"Ace\""));
    assert_eq!(first.attributes["auto_login"], json!(true));
    assert_eq!(first.attributes["most_recent"], json!(true));
    assert_eq!(first.attributes["has_saved_session"], json!(true));
    assert_eq!(first.attributes["wants_offline_mode"], json!(false));

    let second = &sink.artifacts[1];
    assert_eq!(second.attributes["wants_offline_mode"], json!(true));
    assert_eq!(second.attributes["has_saved_session"], json!(false));
}

#[test]
fn parses_steam_config_vdf_preserving_connect_cache() {
    let secret_token = "01000000D08C9DDF0115D1118C7A00C04FC297EB_STEAM_CONNECTCACHE_SECRET_999";
    let secret_key = "cc_key_secret_identifier_777";
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("config.vdf");
    fs::write(
        &path,
        format!(
            r#"
"InstallConfigStore"
{{
    "Software"
    {{
        "Valve"
        {{
            "Steam"
            {{
                "AutoLoginUser" "alice_steam"
                "Accounts"
                {{
                    "alice_steam"
                    {{
                        "SteamID" "76561198012345678"
                    }}
                }}
                "ConnectCache"
                {{
                    "{secret_key}" "{secret_token}"
                }}
                "BaseInstallFolder_1" "D:\\SteamLibrary"
                "BaseInstallFolder_2" "E:\\Games\\Steam"
            }}
        }}
    }}
}}
"#
        ),
    )
    .unwrap();

    let input = make_input(
        &path,
        "C:/Program Files (x86)/Steam/config/config.vdf",
        "in-steam-cfg",
    );
    let mut sink = CollectingSink::default();
    let stats = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    assert_eq!(stats.artifacts, 3);
    let serialized = serialized_artifacts(&sink.artifacts);
    assert!(serialized.contains(secret_token));
    assert!(serialized.contains(secret_key));
    assert!(!serialized.contains("[REDACTED"));

    let acc = sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "gaming.account")
        .unwrap();
    assert_eq!(acc.attributes["username"], json!("alice_steam"));
    assert_eq!(acc.attributes["account_id"], json!("76561198012345678"));
    assert_eq!(acc.attributes["has_saved_session"], json!(true));
    assert_eq!(acc.attributes["auto_login"], json!(true));
    assert_eq!(acc.attributes["connect_cache_present"], json!(true));
    assert_eq!(acc.attributes["connect_cache"][secret_key], json!(secret_token));

    let libs: Vec<&Artifact> = sink
        .artifacts
        .iter()
        .filter(|a| a.artifact_type == "gaming.activity")
        .collect();
    assert_eq!(libs.len(), 2);
    assert_eq!(libs[0].attributes["activity_type"], json!("installed_game"));
    assert_eq!(
        libs[0].attributes["install_path"],
        json!(r"D:\SteamLibrary")
    );
}

#[test]
fn parses_steam_localconfig_and_screenshots_vdf() {
    let dir = TempDir::new().unwrap();
    let local_path = dir.path().join("localconfig.vdf");
    fs::write(
        &local_path,
        r#"
"UserLocalConfigStore"
{
    "friends"
    {
        "PersonaName" "Alice"
        "52380951"
        {
            "name" "BobGamer"
            "nickname" "Coworker Bob"
            "NameHistory"
            {
                "0" "OldBob"
            }
        }
    }
    "Software"
    {
        "Valve"
        {
            "Steam"
            {
                "apps"
                {
                    "730"
                    {
                        "LastPlayed" "1708100000"
                        "Playtime" "1420"
                        "LaunchOptions" "-novid -tickrate 128"
                    }
                }
            }
        }
    }
}
"#,
    )
    .unwrap();

    let input = make_input(
        &local_path,
        "/home/alice/.local/share/Steam/userdata/52380950/config/localconfig.vdf",
        "in-localconfig",
    );
    let mut sink = CollectingSink::default();
    parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();

    // Expect local account + 1 friend profile + 1 played app
    assert_eq!(sink.artifacts.len(), 3);
    let acc = sink
        .artifacts
        .iter()
        .find(|a| a.artifact_type == "gaming.account")
        .unwrap();
    assert_eq!(acc.attributes["account_id"], json!("76561198012646678"));
    assert_eq!(acc.attributes["steam_id3"], json!("52380950"));
    assert_eq!(acc.attributes["display_name"], json!("Alice"));

    let friend = sink
        .artifacts
        .iter()
        .find(|a| a.attributes.get("activity_type") == Some(&json!("profile")))
        .unwrap();
    assert_eq!(friend.attributes["friend_name"], json!("BobGamer"));
    assert_eq!(friend.attributes["friend_nickname"], json!("Coworker Bob"));
    assert_eq!(friend.attributes["name_history"], json!(["OldBob"]));

    let app = sink
        .artifacts
        .iter()
        .find(|a| a.attributes.get("activity_type") == Some(&json!("game_played")))
        .unwrap();
    assert_eq!(app.attributes["app_id"], json!("730"));
    assert_eq!(app.attributes["playtime_minutes"], json!(1420));
    assert_eq!(
        app.attributes["launch_options"],
        json!("-novid -tickrate 128")
    );
    assert!(app.timestamp.is_some());

    // Screenshots VDF
    let ss_path = dir.path().join("screenshots.vdf");
    fs::write(
        &ss_path,
        r#"
"screenshots"
{
    "730"
    {
        "0"
        {
            "filename" "730/screenshots/20240215120000_1.jpg"
            "creation" "1707998400"
            "caption" "Ace on Mirage"
            "Permissions" "2"
            "taggedusers"
            {
                "0" "76561198099999999"
            }
        }
    }
    "shortcutnames"
    {
        "730" "Counter-Strike 2"
    }
}
"#,
    )
    .unwrap();

    let ss_input = make_input(
        &ss_path,
        "/home/alice/.local/share/Steam/userdata/52380950/760/screenshots.vdf",
        "in-screenshots",
    );
    let mut ss_sink = CollectingSink::default();
    parse_input(
        &ss_input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut ss_sink,
    )
    .unwrap();
    assert_eq!(ss_sink.artifacts.len(), 1);
    let ss = &ss_sink.artifacts[0];
    assert_eq!(ss.artifact_type, "gaming.activity");
    assert_eq!(ss.attributes["activity_type"], json!("screenshot"));
    assert_eq!(ss.attributes["app_id"], json!("730"));
    assert_eq!(ss.attributes["app_name"], json!("Counter-Strike 2"));
    assert_eq!(ss.attributes["caption"], json!("Ace on Mirage"));
    assert_eq!(ss.attributes["privacy"], json!("private"));
    assert_eq!(
        ss.attributes["tagged_steam_ids"],
        json!(["76561198099999999"])
    );
    assert_eq!(ss.timestamp.as_deref(), Some("2024-02-15T12:00:00Z"));
}

#[test]
fn parses_steam_connection_log() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("connection_log.txt");
    fs::write(
        &path,
        "[2024-02-15 10:22:31] [0,0] SetSteamID( [U:1:52380950] )\n\
         [2024-02-15 10:22:32] [1,3] ConnectionCompleted() (162.254.193.7:27017, UDP)\n\
         [2024-02-15 10:22:33] [1,3] RecvMsgClientLogOnResponse() : [U:1:52380950] 'OK'\n",
    )
    .unwrap();

    let input = make_input(&path, "C:/Program Files/Steam/logs/connection_log.txt", "in-conn");
    let mut sink = CollectingSink::default();
    parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 3);
    let conn = &sink.artifacts[1];
    assert_eq!(conn.attributes["activity_type"], json!("server_connection"));
    assert_eq!(conn.attributes["server_host"], json!("162.254.193.7"));
    assert_eq!(conn.attributes["server_port"], json!(27017));
    assert_eq!(conn.attributes["account_id"], json!("76561198012646678"));
    assert_eq!(conn.timestamp.as_deref(), Some("2024-02-15T10:22:32Z"));
}

#[test]
fn parses_epic_installed_settings_and_log_preserving_tokens() {
    let dir = TempDir::new().unwrap();

    // 1. LauncherInstalled.dat
    let installed_path = dir.path().join("LauncherInstalled.dat");
    fs::write(
        &installed_path,
        r#"{
  "InstallationList": [
    {
      "InstallLocation": "C:\\Program Files\\Epic Games\\Fortnite",
      "NamespaceId": "fn",
      "ItemId": "4fe75bbc5a674f4f9b356b5c90567da5",
      "ArtifactId": "Fortnite",
      "AppVersion": "++Fortnite+Release-28.30",
      "AppName": "Fortnite"
    }
  ]
}"#,
    )
    .unwrap();
    let mut sink = CollectingSink::default();
    parse_input(
        &make_input(
            &installed_path,
            "C:/ProgramData/Epic/UnrealEngineLauncher/LauncherInstalled.dat",
            "in-epic-inst",
        ),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    assert_eq!(sink.artifacts[0].attributes["platform"], json!("Epic Games"));
    assert_eq!(
        sink.artifacts[0].attributes["activity_type"],
        json!("installed_game")
    );
    assert_eq!(sink.artifacts[0].attributes["app_name"], json!("Fortnite"));
    assert_eq!(sink.artifacts[0].attributes["namespace_id"], json!("fn"));

    // 2. GameUserSettings.ini with [RememberMe] Data= secret
    let epic_secret = "EPIC_REMEMBERME_SUPER_SECRET_DATA_BLOB_1234567890";
    let ini_path = dir.path().join("GameUserSettings.ini");
    fs::write(
        &ini_path,
        format!(
            "[RememberMe]\nEnable=True\nData={epic_secret}\n\n[Offline]\nUserID=1a2b3c4d5e6f\nEmail=alice@example.com\nDisplayName=AliceEpic\n\n[Portal]\nRegion=US\n"
        ),
    )
    .unwrap();
    let mut ini_sink = CollectingSink::default();
    parse_input(
        &make_input(
            &ini_path,
            "C:/Users/Alice/AppData/Local/EpicGamesLauncher/Saved/Config/Windows/GameUserSettings.ini",
            "in-epic-ini",
        ),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut ini_sink,
    )
    .unwrap();
    assert_eq!(ini_sink.artifacts.len(), 1);
    let ini_json = serialized_artifacts(&ini_sink.artifacts);
    assert!(ini_json.contains(epic_secret));
    assert!(!ini_json.contains("[REDACTED"));
    let acc = &ini_sink.artifacts[0];
    assert_eq!(acc.artifact_type, "gaming.account");
    assert_eq!(acc.attributes["platform"], json!("Epic Games"));
    assert_eq!(acc.attributes["has_saved_session"], json!(true));
    assert_eq!(acc.attributes["remember_me_data"], json!(epic_secret));
    assert_eq!(acc.attributes["auto_login"], json!(true));
    assert_eq!(acc.attributes["account_id"], json!("1a2b3c4d5e6f"));
    assert_eq!(acc.attributes["email"], json!("alice@example.com"));
    assert_eq!(acc.attributes["country_code"], json!("US"));

    // 3. EpicGamesLauncher.log with Bearer JWT token
    let bearer_secret = "eyJhbGciOiJSUzI1NiJ9.EPIC_SECRET_BEARER_TOKEN_XYZ.SIGNATURE";
    let log_path = dir.path().join("EpicGamesLauncher.log");
    fs::write(
        &log_path,
        format!(
            "[2024.02.15-14.22.10:123][  0]LogOnline: Display: OSS: Login complete UserId=1a2b3c4d5e6f Authorization: Bearer {bearer_secret}\n\
             [2024.02.15-14.25.01:456][ 12]LogPortal: LaunchGame AppName=Fortnite\n\
             [2024.02.15-14.26.30:789][ 15]LogBuildPatchServices: Starting download AppName=RocketLeague\n"
        ),
    )
    .unwrap();
    let mut log_sink = CollectingSink::default();
    parse_input(
        &make_input(
            &log_path,
            "C:/Users/Alice/AppData/Local/EpicGamesLauncher/Saved/Logs/EpicGamesLauncher.log",
            "in-epic-log",
        ),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut log_sink,
    )
    .unwrap();
    assert_eq!(log_sink.artifacts.len(), 3);
    let log_json = serialized_artifacts(&log_sink.artifacts);
    assert!(log_json.contains(bearer_secret));
    assert!(!log_json.contains("[REDACTED"));
    assert_eq!(
        log_sink.artifacts[0].timestamp.as_deref(),
        Some("2024-02-15T14:22:10.123Z")
    );
    assert_eq!(
        log_sink.artifacts[1].attributes["activity_type"],
        json!("game_played")
    );
    assert_eq!(
        log_sink.artifacts[2].attributes["activity_type"],
        json!("installed_game")
    );
}

#[test]
fn parses_minecraft_accounts_profiles_and_latest_log_preserving_tokens() {
    let dir = TempDir::new().unwrap();
    let mc_access = "eyJhbGciOiJSUzI1NiJ9.MINECRAFT_SECRET_ACCESS_TOKEN.SIG";
    let mc_refresh = "M.R3_BAY.MINECRAFT_SECRET_REFRESH_TOKEN";
    let mc_client = "MINECRAFT_SECRET_CLIENT_TOKEN_ABC";

    // 1. launcher_accounts.json
    let acc_path = dir.path().join("launcher_accounts.json");
    fs::write(
        &acc_path,
        format!(
            r#"{{
  "accounts": {{
    "local-1": {{
      "accessToken": "{mc_access}",
      "refreshToken": "{mc_refresh}",
      "localId": "local-1",
      "minecraftProfile": {{
        "id": "069a79f444e94726a5befca90e38aaf5",
        "name": "AliceCraft"
      }},
      "persistent": true,
      "type": "Xbox",
      "username": "alice@example.com",
      "lastUsed": "2024-02-15T18:30:00Z"
    }}
  }},
  "activeAccountLocalId": "local-1",
  "mojangClientToken": "{mc_client}"
}}"#
        ),
    )
    .unwrap();

    let mut sink = CollectingSink::default();
    parse_input(
        &make_input(
            &acc_path,
            "/home/alice/.minecraft/launcher_accounts.json",
            "in-mc-acc",
        ),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    assert_eq!(sink.artifacts.len(), 1);
    let acc_json = serialized_artifacts(&sink.artifacts);
    assert!(acc_json.contains(mc_access));
    assert!(acc_json.contains(mc_refresh));
    assert!(acc_json.contains(mc_client));
    assert!(!acc_json.contains("[REDACTED"));
    let acc = &sink.artifacts[0];
    assert_eq!(acc.artifact_type, "gaming.account");
    assert_eq!(acc.attributes["platform"], json!("Minecraft"));
    assert_eq!(acc.attributes["access_token"], json!(mc_access));
    assert_eq!(acc.attributes["refresh_token"], json!(mc_refresh));
    assert_eq!(acc.attributes["mojang_client_token"], json!(mc_client));
    assert_eq!(
        acc.attributes["account_id"],
        json!("069a79f444e94726a5befca90e38aaf5")
    );
    assert_eq!(acc.attributes["display_name"], json!("AliceCraft"));
    assert_eq!(acc.attributes["username"], json!("alice@example.com"));
    assert_eq!(acc.attributes["profile_type"], json!("Microsoft"));
    assert_eq!(acc.attributes["most_recent"], json!(true));
    assert_eq!(acc.attributes["has_saved_session"], json!(true));
    assert_eq!(acc.timestamp.as_deref(), Some("2024-02-15T18:30:00Z"));

    // 2. launcher_profiles.json
    let prof_path = dir.path().join("launcher_profiles.json");
    fs::write(
        &prof_path,
        r#"{
  "profiles": {
    "fabric-1": {
      "name": "Fabric 1.20.4",
      "type": "custom",
      "lastVersionId": "fabric-loader-1.20.4",
      "gameDir": "/home/alice/.minecraft/fabric",
      "lastUsed": "2024-02-15T19:00:00Z"
    }
  }
}"#,
    )
    .unwrap();
    let mut prof_sink = CollectingSink::default();
    parse_input(
        &make_input(
            &prof_path,
            "/home/alice/.minecraft/launcher_profiles.json",
            "in-mc-prof",
        ),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut prof_sink,
    )
    .unwrap();
    assert_eq!(prof_sink.artifacts.len(), 1);
    assert_eq!(
        prof_sink.artifacts[0].attributes["activity_type"],
        json!("profile")
    );
    assert_eq!(
        prof_sink.artifacts[0].attributes["install_path"],
        json!("/home/alice/.minecraft/fabric")
    );

    // 3. latest.log
    let log_path = dir.path().join("latest.log");
    fs::write(
        &log_path,
        "[14:22:01] [main/INFO]: Setting user: AliceCraft\n\
         [14:22:05] [Render thread/INFO]: Connecting to play.hypixel.net, 25565\n\
         [14:22:06] [Render thread/INFO]: [System] [CHAT] AliceCraft joined the game\n",
    )
    .unwrap();
    let mut log_sink = CollectingSink::default();
    parse_input(
        &make_input(
            &log_path,
            "/home/alice/.minecraft/logs/latest.log",
            "in-mc-log",
        ),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut log_sink,
    )
    .unwrap();
    assert_eq!(log_sink.artifacts.len(), 3);
    assert_eq!(log_sink.artifacts[0].artifact_type, "gaming.account");
    assert_eq!(
        log_sink.artifacts[0].attributes["username"],
        json!("AliceCraft")
    );
    assert_eq!(
        log_sink.artifacts[1].attributes["activity_type"],
        json!("server_connection")
    );
    assert_eq!(
        log_sink.artifacts[1].attributes["server_host"],
        json!("play.hypixel.net")
    );
    assert_eq!(log_sink.artifacts[1].attributes["server_port"], json!(25565));
    assert_eq!(
        log_sink.artifacts[2].attributes["activity_type"],
        json!("game_join")
    );
}

#[test]
fn parses_roblox_storage_xml_and_join_log_preserving_roblosecurity() {
    let dir = TempDir::new().unwrap();
    let rbx_cookie = "_|WARNING:-DO-NOT-SHARE-THIS.--ROBLOX_SUPER_SECRET_COOKIE_TOKEN_987654";

    // 1. appStorage.json
    let storage_path = dir.path().join("appStorage.json");
    fs::write(
        &storage_path,
        format!(
            r#"{{
  "UserId": "123456789",
  "Username": "BuilderAlice",
  "DisplayName": "AliceBuilds",
  "CountryCode": "US",
  "RecentPlaceIds": "[2753915549, 4924922222]",
  "RecentUniverseIds": [994732206],
  ".ROBLOSECURITY": "{rbx_cookie}"
}}"#
        ),
    )
    .unwrap();

    let mut sink = CollectingSink::default();
    parse_input(
        &make_input(
            &storage_path,
            "C:/Users/Alice/AppData/Local/Roblox/LocalStorage/appStorage.json",
            "in-rbx-storage",
        ),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap();
    // 1 account + 2 place IDs + 1 universe ID
    assert_eq!(sink.artifacts.len(), 4);
    let storage_json = serialized_artifacts(&sink.artifacts);
    assert!(storage_json.contains(rbx_cookie));
    assert!(!storage_json.contains("[REDACTED"));
    let acc = &sink.artifacts[0];
    assert_eq!(acc.artifact_type, "gaming.account");
    assert_eq!(acc.attributes["platform"], json!("Roblox"));
    assert_eq!(acc.attributes["account_id"], json!("123456789"));
    assert_eq!(acc.attributes["username"], json!("BuilderAlice"));
    assert_eq!(acc.attributes["display_name"], json!("AliceBuilds"));
    assert_eq!(acc.attributes["country_code"], json!("US"));
    assert_eq!(acc.attributes["has_saved_session"], json!(true));
    assert_eq!(acc.attributes["roblosecurity"], json!(rbx_cookie));

    // 2. GlobalBasicSettings_13.xml
    let xml_path = dir.path().join("GlobalBasicSettings_13.xml");
    fs::write(
        &xml_path,
        r#"<roblox version="4">
  <Item class="UserGameSettings" referent="RBX0">
    <Properties>
      <bool name="Fullscreen">true</bool>
      <int name="SavedQualityLevel">7</int>
      <string name="UiLanguage">en_us</string>
      <string name="RobloSecurityToken">SHOULD_NOT_EMIT_XML_SECRET</string>
    </Properties>
  </Item>
</roblox>"#,
    )
    .unwrap();
    let mut xml_sink = CollectingSink::default();
    parse_input(
        &make_input(
            &xml_path,
            "C:/Users/Alice/AppData/Local/Roblox/GlobalBasicSettings_13.xml",
            "in-rbx-xml",
        ),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut xml_sink,
    )
    .unwrap();
    assert_eq!(xml_sink.artifacts.len(), 1);
    let xml_json = serialized_artifacts(&xml_sink.artifacts);
    assert!(xml_json.contains("SHOULD_NOT_EMIT_XML_SECRET"));
    assert_eq!(
        xml_sink.artifacts[0].attributes["settings"]["RobloSecurityToken"],
        json!("SHOULD_NOT_EMIT_XML_SECRET")
    );
    assert_eq!(
        xml_sink.artifacts[0].attributes["settings"]["Fullscreen"],
        json!(true)
    );
    assert_eq!(
        xml_sink.artifacts[0].attributes["settings"]["SavedQualityLevel"],
        json!(7)
    );

    // 3. Roblox join log
    let log_path = dir.path().join("0.610.0_20240215T184512Z_Player_1A2B_last.log");
    fs::write(
        &log_path,
        format!(
            "2024-02-15T18:45:10.000Z,10.000,1a2b,6 [FLog::SingleSurfaceApp] setUserId: 123456789\n\
             2024-02-15T18:45:12.345Z,12.345,1a2b,6 [FLog::Output] ! Joining game 'a1b2c3d4-e5f6-7890-abcd-ef1234567890' place 2753915549 at 128.116.44.12\n\
             2024-02-15T18:45:12.400Z,12.400,1a2b,6 [FLog::GameJoinUtil] joinGamePostStandard Body: {{\"placeId\":2753915549,\"universeId\":994732206,\"gameId\":\"a1b2c3d4-e5f6-7890-abcd-ef1234567890\"}} Cookie: .ROBLOSECURITY={rbx_cookie}\n\
             2024-02-15T18:45:13.100Z,13.100,1a2b,6 [FLog::Network] Connecting to UDMUX server 128.116.44.12:51234\n"
        ),
    )
    .unwrap();
    let mut log_sink = CollectingSink::default();
    parse_input(
        &make_input(
            &log_path,
            "C:/Users/Alice/AppData/Local/Roblox/logs/0.610.0_20240215T184512Z_Player_1A2B_last.log",
            "in-rbx-log",
        ),
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut log_sink,
    )
    .unwrap();
    assert_eq!(log_sink.artifacts.len(), 3);
    let log_json = serialized_artifacts(&log_sink.artifacts);
    assert!(log_json.contains(rbx_cookie));
    assert!(!log_json.contains("[REDACTED"));

    let join = &log_sink.artifacts[0];
    assert_eq!(join.attributes["activity_type"], json!("game_join"));
    assert_eq!(join.attributes["account_id"], json!("123456789"));
    assert_eq!(join.attributes["app_id"], json!("2753915549"));
    assert_eq!(
        join.attributes["game_id"],
        json!("a1b2c3d4-e5f6-7890-abcd-ef1234567890")
    );
    assert_eq!(join.attributes["server_host"], json!("128.116.44.12"));
    assert_eq!(join.timestamp.as_deref(), Some("2024-02-15T18:45:12.345Z"));

    let join_post = &log_sink.artifacts[1];
    assert_eq!(join_post.attributes["universe_id"], json!("994732206"));

    let udmux = &log_sink.artifacts[2];
    assert_eq!(
        udmux.attributes["activity_type"],
        json!("server_connection")
    );
    assert_eq!(udmux.attributes["server_host"], json!("128.116.44.12"));
    assert_eq!(udmux.attributes["server_port"], json!(51234));
}

#[cfg(unix)]
#[test]
fn rejects_symlinks() {
    use std::os::unix::fs::symlink;
    let dir = TempDir::new().unwrap();
    let real = dir.path().join("real_loginusers.vdf");
    fs::write(&real, "\"users\" {}").unwrap();
    let link = dir.path().join("loginusers.vdf");
    symlink(&real, &link).unwrap();

    let input = make_input(&link, "/Steam/config/loginusers.vdf", "in-symlink");
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::UnsupportedInput));
}

#[test]
fn respects_cancellation() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("loginusers.vdf");
    fs::write(&path, "\"users\" {}").unwrap();

    let input = make_input(&path, "/Steam/config/loginusers.vdf", "in-cancel");
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(true)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
}

#[test]
fn subprocess_protocol_jsonl_end_to_end_preserving_tokens() {
    let dir = TempDir::new().unwrap();

    let secret_cc = "CONNECTCACHE_TOKEN_DO_NOT_LEAK_111";
    let secret_epic = "EPIC_REMEMBERME_DATA_DO_NOT_LEAK_222";
    let secret_mc = "MC_ACCESS_TOKEN_DO_NOT_LEAK_333";
    let secret_rbx = "_|WARNING:-DO-NOT-SHARE-THIS.--RBX_COOKIE_DO_NOT_LEAK_444";

    let cfg_vdf = dir.path().join("config.vdf");
    fs::write(
        &cfg_vdf,
        format!(
            "\"InstallConfigStore\" {{\"Software\" {{\"Valve\" {{\"Steam\" {{\"Accounts\" {{\"alice\" {{\"SteamID\" \"76561198012345678\"}}}} \"ConnectCache\" {{\"k\" \"{secret_cc}\"}} \"BaseInstallFolder_1\" \"D:\\\\Steam\"}}}}}}}}"
        ),
    )
    .unwrap();

    let epic_ini = dir.path().join("GameUserSettings.ini");
    fs::write(
        &epic_ini,
        format!("[RememberMe]\nEnable=True\nData={secret_epic}\n[Offline]\nUserID=epic-u1\n"),
    )
    .unwrap();

    let mc_acc = dir.path().join("launcher_accounts.json");
    fs::write(
        &mc_acc,
        format!(
            r#"{{"accounts":{{"l1":{{"accessToken":"{secret_mc}","minecraftProfile":{{"id":"uuid1","name":"Steve"}},"username":"steve@example.com","type":"Xbox"}}}},"activeAccountLocalId":"l1"}}"#
        ),
    )
    .unwrap();

    let rbx_storage = dir.path().join("appStorage.json");
    fs::write(
        &rbx_storage,
        format!(
            r#"{{"UserId":"998877","Username":"RbxUser",".ROBLOSECURITY":"{secret_rbx}"}}"#
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-gaming-artifacts");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn plugin binary");

    {
        let mut stdin = child.stdin.take().unwrap();
        let frames = [
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-test-1",
                "config": {
                    "maxInputBytes": 16 * 1024 * 1024,
                    "maxRecords": 1000,
                    "maxLineBytes": 32 * 1024
                }
            }),
            json!({
                "type": "input",
                "input_id": "i1",
                "staged_path": cfg_vdf,
                "metadata": { "source_path": "C:/Steam/config/config.vdf" }
            }),
            json!({
                "type": "input",
                "input_id": "i2",
                "staged_path": epic_ini,
                "metadata": { "source_path": "C:/EpicGamesLauncher/Saved/Config/Windows/GameUserSettings.ini" }
            }),
            json!({
                "type": "input",
                "input_id": "i3",
                "staged_path": mc_acc,
                "metadata": { "source_path": "C:/Users/Alice/.minecraft/launcher_accounts.json" }
            }),
            json!({
                "type": "input",
                "input_id": "i4",
                "staged_path": rbx_storage,
                "metadata": { "source_path": "C:/Users/Alice/Roblox/LocalStorage/appStorage.json" }
            }),
            json!({ "type": "finish" }),
        ];
        for frame in frames {
            writeln!(stdin, "{frame}").unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "plugin exited non-zero");

    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();

    // Assert extracted tokens are preserved verbatim in stdout artifacts and absent from stderr.
    for secret in [secret_cc, secret_epic, secret_mc, secret_rbx] {
        assert!(stdout.contains(secret), "missing token in stdout");
        assert!(!stderr.contains(secret), "token printed in stderr");
    }
    assert!(!stdout.contains("[REDACTED"));

    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("valid jsonl frame"))
        .collect();

    assert_eq!(lines[0]["type"], json!("ready"));
    let artifacts: Vec<&Value> = lines
        .iter()
        .filter(|v| v["type"] == json!("artifact"))
        .collect();
    let completes: Vec<&Value> = lines
        .iter()
        .filter(|v| v["type"] == json!("complete"))
        .collect();
    assert_eq!(completes.len(), 4);
    assert_eq!(artifacts.len(), 5); // Steam account + Steam lib + Epic account + MC account + Roblox account

    let platforms: Vec<&str> = artifacts
        .iter()
        .filter_map(|v| v["artifact"]["attributes"]["platform"].as_str())
        .collect();
    assert!(platforms.contains(&"Steam"));
    assert!(platforms.contains(&"Epic Games"));
    assert!(platforms.contains(&"Minecraft"));
    assert!(platforms.contains(&"Roblox"));
}

#[test]
fn rejects_deeply_nested_vdf_and_non_regular_files() {
    let dir = TempDir::new().unwrap();
    let vdf_path = dir.path().join("loginusers.vdf");
    let mut deep = String::new();
    for i in 0..40 {
        deep.push_str(&format!("\"lvl{i}\" {{\n"));
    }
    deep.push_str("\"a\" \"b\"\n");
    for _ in 0..40 {
        deep.push_str("}\n");
    }
    fs::write(&vdf_path, deep).unwrap();

    let input = make_input(&vdf_path, "/Steam/config/loginusers.vdf", "in-deep-vdf");
    let mut sink = CollectingSink::default();
    let err = parse_input(
        &input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::Malformed));

    // Non-regular file (directory) is rejected.
    let dir_input = make_input(dir.path(), "/Steam/config/loginusers.vdf", "in-dir");
    let err = parse_input(
        &dir_input,
        &ParserConfig::default(),
        Arc::new(AtomicBool::new(false)),
        &mut sink,
    )
    .unwrap_err();
    assert!(matches!(err, PluginError::UnsupportedInput));
}

#[test]
fn subprocess_rejects_unknown_config_and_handles_cancel() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("loginusers.vdf");
    fs::write(&path, "\"users\" {}").unwrap();

    let bin = env!("CARGO_BIN_EXE_martyrdom-gaming-artifacts");
    let mut child = Command::new(bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn plugin binary");

    {
        let mut stdin = child.stdin.take().unwrap();
        let frames = [
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-bad-cfg",
                "config": { "bogusKey": "secretValueNotEchoed" }
            }),
            json!({
                "type": "start",
                "protocol": "martyrdom.plugin/v1",
                "run_id": "run-good-cfg",
                "config": {}
            }),
            json!({ "type": "cancel" }),
            json!({
                "type": "input",
                "input_id": "i-cancel",
                "staged_path": path,
                "metadata": { "source_path": "/Steam/config/loginusers.vdf" }
            }),
            json!({ "type": "finish" }),
        ];
        for frame in frames {
            writeln!(stdin, "{frame}").unwrap();
        }
    }

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains("bogusKey"));
    assert!(!stdout.contains("secretValueNotEchoed"));

    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert_eq!(lines[0]["type"], json!("error"));
    assert_eq!(lines[0]["code"], json!("INVALID_CONFIG"));
    assert_eq!(lines[1]["type"], json!("ready"));
    assert_eq!(lines[2]["type"], json!("error"));
    assert_eq!(lines[2]["code"], json!("CANCELLED"));
    assert_eq!(lines[3]["type"], json!("complete"));
    assert_eq!(lines[3]["stats"]["cancelled"], json!(true));
}
