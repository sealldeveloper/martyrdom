#![cfg(unix)]
//! Synthetic canaries only. Public real conversation is opt-in and never bundled.
use std::{io::Cursor, path::Path};
use martyrdom_cline_task_history::protocol::{run_protocol, run_protocol_with_limit};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const SOURCE: &str = "Users/research/AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/12345/api_conversation_history.json";
const SECRET: &str = "SECRET_PROMPT_TOOL_ID_TOKEN_DO_NOT_EMIT";
fn sample() -> Vec<u8> {
    serde_json::to_vec(&json!([
        {"role":"user","content":[{"type":"text","text":SECRET},{"type":"tool_result","tool_use_id":SECRET,"content":[{"type":"text","text":SECRET}]}]},
        {"role":"assistant","content":[{"type":"text","text":SECRET},{"type":"tool_use","id":SECRET,"name":SECRET,"input":{"password":SECRET}},
            {"type":"thinking","thinking":SECRET,"signature":SECRET},{"type":"redacted_thinking","data":SECRET}]},
        {"role":"user","content":SECRET},
        {"role":"assistant","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":SECRET}},
            {"type":"document","source":{"type":"text","data":SECRET}}]}
    ])).unwrap()
}
fn inspect_file(path: &Path, source: &str, size: Option<u64>, config: Value,
    companions: &[&str]) -> (Result<(), String>, Vec<Value>) {
    let mut metadata = json!({"source_path":source});
    if let Some(size) = size { metadata["size"] = json!(size); }
    let input = [json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":config}),
        json!({"type":"input","input_id":"one","staged_path":path,"companions":companions,"metadata":metadata}),
        json!({"type":"finish"})].iter().map(|frame| format!("{frame}\n")).collect::<String>();
    let mut out = Vec::new();
    let result = run_protocol(Cursor::new(input.into_bytes()), &mut out).map_err(|e| e.code().to_owned());
    let frames = String::from_utf8(out).unwrap().lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    (result, frames)
}
fn inspect(bytes: &[u8], source: &str) -> (Result<(), String>, Vec<Value>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("opaque-stage");
    std::fs::write(&path, bytes).unwrap();
    inspect_file(&path, source, Some(bytes.len() as u64), json!({}), &[])
}
fn artifacts(frames: &[Value]) -> Vec<&Value> {
    frames.iter().filter(|v| v["type"] == "artifact").collect()
}
#[test]
fn bounded_counts_and_ordinals_without_bodies_or_dynamic_metadata() {
    let (result, frames) = inspect(&sample(), SOURCE); result.unwrap();
    assert_eq!(frames.len(), 6);
    let found = artifacts(&frames);
    assert_eq!(found.len(), 4);
    assert_eq!(found[0]["artifact"]["attributes"], json!({"message_ordinal":1,"role":"user","text_blocks":1,"tool_use_blocks":0,"tool_result_blocks":1,"other_blocks":0}));
    assert_eq!(found[1]["artifact"]["attributes"], json!({"message_ordinal":2,"role":"assistant","text_blocks":1,"tool_use_blocks":1,"tool_result_blocks":0,"other_blocks":2}));
    assert_eq!(found[2]["artifact"]["attributes"]["text_blocks"], 1);
    assert_eq!(found[3]["artifact"]["attributes"]["other_blocks"], 2);
    assert_eq!(found[3]["artifact"]["provenance"]["recordPath"], "/messages/3");
    assert_eq!(found[0]["artifact"]["sensitivity"], "private");
    assert_eq!(found[0]["artifact"]["category"], "communications");
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 4);
    let rendered = serde_json::to_string(&frames).unwrap();
    assert!(!rendered.contains(SECRET) && !rendered.contains("research") && !rendered.contains("12345"));
    assert!(!rendered.contains("password") && !rendered.contains("source_path") && !rendered.contains("timestamp"));
}
#[test]
fn invalid_original_paths_are_skipped_before_staged_file_io() {
    let dir = tempfile::tempdir().unwrap(); let missing = dir.path().join("not-present");
    let bad = [SOURCE.replace("/tasks/12345/", "/tasks/12345/nested/"),
        SOURCE.replace("Users/research/", "evidence/Users/research/"),
        SOURCE.replace("/tasks/12345/", "/tasks/../"),
        SOURCE.replace("/12345/", "/../"), SOURCE.replace("/12345/", "/CON/"),
        SOURCE.replace("/12345/", "/id.with.dot/"),
        SOURCE.replace("/Code/", "/Code - Insiders/"),
        SOURCE.replace("/saoudrizwan.claude-dev/", "/saoudrizwan.claude-dev-copy/"),
        SOURCE.replace("api_conversation_history.json", "task_metadata.json"),
        format!("{SOURCE}-wal"), format!("{SOURCE}:ads"), format!("//remote/{SOURCE}"),
        SOURCE.replace("/tasks/12345/", "/tasks/12345\\")];
    for path in bad {
        let (result, frames) = inspect_file(&missing, &path, None, json!({}), &[]);
        result.unwrap();
        assert_eq!(frames[1]["code"], "UNSUPPORTED_CLINE_SOURCE", "{path}");
        assert_eq!(frames[2]["stats"]["bytes_read"], 0);
        assert!(artifacts(&frames).is_empty());
        assert!(!serde_json::to_string(&frames).unwrap().contains(&path));
    }
}
#[test]
fn malformed_tail_wrong_role_partial_json_and_unsupported_block_never_emit() {
    let mut cases = vec![b"[{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"a\"}]},".to_vec(),
        b"{\"role\":\"user\",\"content\":\"x\"}".to_vec(),
        serde_json::to_vec(&json!([{"role":"system","content":"x"}])).unwrap(),
        serde_json::to_vec(&json!([{"role":"user","content":[{"type":"tool_use","id":"1","name":"x","input":{}}]}])).unwrap(),
        serde_json::to_vec(&json!([{"role":"assistant","content":[{"type":"tool_result","tool_use_id":"1"}]}])).unwrap(),
        serde_json::to_vec(&json!([{"role":"assistant","content":[{"type":"server_tool_use","name":"x"}]}])).unwrap(),
        serde_json::to_vec(&json!([{"role":"user","content":[{"type":"text","text":null}]}])).unwrap(),
        serde_json::to_vec(&json!([{"role":"user","content":[{"type":"image","source":{}}]}])).unwrap(),
        serde_json::to_vec(&json!([{"role":"user","content":[{"type":"image","source":{"type":"base64","data":"x"}}]}])).unwrap(),
        serde_json::to_vec(&json!([{"role":"user","content":[{"type":"tool_result","tool_use_id":"x","content":[{"type":"unknown"}]}]}])).unwrap(),
        serde_json::to_vec(&json!([{"role":"user","content":null}])).unwrap()];
    let mut tail: Value = serde_json::from_slice(&sample()).unwrap();
    tail.as_array_mut().unwrap().push(json!({"role":"admin","content":SECRET}));
    cases.push(serde_json::to_vec(&tail).unwrap());
    for bytes in cases {
        let (result, frames) = inspect(&bytes, SOURCE);
        assert_eq!(result.unwrap_err(), "MALFORMED_CLINE_HISTORY");
        assert!(artifacts(&frames).is_empty());
        assert!(!frames.iter().any(|v| v["type"] == "complete"));
        assert!(!serde_json::to_string(&frames).unwrap().contains(SECRET));
    }
}
#[test]
fn companions_partial_declared_size_limits_and_symlink_fail_closed() {
    let dir = tempfile::tempdir().unwrap(); let file = dir.path().join("opaque");
    std::fs::write(&file, sample()).unwrap();
    std::fs::write(dir.path().join("opaque-wal"), SECRET).unwrap();
    assert_eq!(inspect_file(&file, SOURCE, Some(1), json!({}), &[]).0.unwrap_err(), "PROTOCOL_ERROR");
    assert_eq!(inspect_file(&file, SOURCE, None, json!({}), &[]).0.unwrap_err(), "PROTOCOL_ERROR");
    assert_eq!(inspect_file(&file, SOURCE, Some(sample().len() as u64), json!({"maxInputBytes":16}), &[]).0.unwrap_err(), "INPUT_LIMIT");
    assert_eq!(inspect_file(&file, SOURCE, Some(sample().len() as u64), json!({"extractMessages":true}), &[]).0.unwrap_err(), "INVALID_CONFIG");
    assert_eq!(inspect_file(&file, SOURCE, Some(sample().len() as u64), json!({}), &["sidecar"]).0.unwrap_err(), "UNSUPPORTED_INPUT");
    let cmd=[json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":{}}),
        json!({"type":"input","input_id":"one","staged_path":file,"metadata":{"source_path":SOURCE,"size":sample().len(),"materialization":{"kind":"prefix"}}}),
        json!({"type":"finish"})].iter().map(|frame|format!("{frame}\n")).collect::<String>();
    let mut out=Vec::new();
    assert_eq!(run_protocol(Cursor::new(cmd.into_bytes()),&mut out).unwrap_err().code(),"UNSUPPORTED_INPUT");
    assert!(artifacts(&String::from_utf8(out).unwrap().lines().map(|v|serde_json::from_str(v).unwrap()).collect::<Vec<_>>()).is_empty());
    let link = dir.path().join("link"); std::os::unix::fs::symlink(&file, &link).unwrap();
    assert_eq!(inspect_file(&link, SOURCE, Some(sample().len() as u64), json!({}), &[]).0.unwrap_err(), "UNSUPPORTED_INPUT");
    let big = dir.path().join("oversize"); std::fs::write(&big, vec![b'X'; 8_388_609]).unwrap();
    assert_eq!(inspect_file(&big, SOURCE, Some(8_388_609), json!({"maxInputBytes": 8_388_608}), &[]).0.unwrap_err(), "INPUT_LIMIT");
}
#[test]
fn count_caps_and_protocol_output_ceiling() {
    let mut messages = vec![json!({"role":"user","content":"x"}); 2049];
    let (status, frames) = inspect(&serde_json::to_vec(&messages).unwrap(), SOURCE);
    status.unwrap();
    assert_eq!(artifacts(&frames).len(), 2049);
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 2049);
    messages.truncate(1);
    messages[0]["content"] = json!(vec![json!({"type":"text","text":"x"}); 513]);
    assert_eq!(inspect(&serde_json::to_vec(&messages).unwrap(), SOURCE).0.unwrap_err(), "RECORD_LIMIT");
    let dir = tempfile::tempdir().unwrap(); let file=dir.path().join("opaque"); let bytes=sample(); std::fs::write(&file,&bytes).unwrap();
    let input=[json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"run","config":{}}),
        json!({"type":"input","input_id":"one","staged_path":file,"metadata":{"source_path":SOURCE,"size":bytes.len()}}),json!({"type":"finish"})]
        .iter().map(|v|format!("{v}\n")).collect::<String>();
    let mut out=Vec::new();
    assert_eq!(run_protocol_with_limit(Cursor::new(input.into_bytes()),&mut out,75).unwrap_err().code(),"OUTPUT_LIMIT");
    assert!(!String::from_utf8(out).unwrap().contains("complete"));
}
#[test]
fn duplicate_input_and_invalid_protocol_are_terminal() {
    let dir = tempfile::tempdir().unwrap(); let file=dir.path().join("opaque"); let bytes=sample(); std::fs::write(&file,&bytes).unwrap();
    let start=json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"run","config":{}});
    let input=json!({"type":"input","input_id":"one","staged_path":file,"metadata":{"source_path":SOURCE,"size":bytes.len()}});
    let command=[start.clone(), input.clone(), input, json!({"type":"finish"})]
        .iter().map(|v| format!("{v}\n")).collect::<String>();
    let mut out=Vec::new();
    assert_eq!(run_protocol(Cursor::new(command.into_bytes()),&mut out).unwrap_err().code(),"PROTOCOL_ERROR");
    assert!(!String::from_utf8(out).unwrap().contains(SECRET));
    let command=[json!({"type":"start","protocol":"wrong/v1","run_id":"run","config":{}}),json!({"type":"finish"})]
        .iter().map(|v| format!("{v}\n")).collect::<String>();
    let mut out=Vec::new();
    assert_eq!(run_protocol(Cursor::new(command.into_bytes()),&mut out).unwrap_err().code(),"PROTOCOL_ERROR");
    assert!(artifacts(&String::from_utf8(out).unwrap().lines().map(|v|serde_json::from_str(v).unwrap()).collect::<Vec<_>>()).is_empty());
}
#[test]
#[ignore = "requires independently downloaded private Cline v3.38.3 issue #7744 history via MARTYRDOM_CLINE_HISTORY_FIXTURE"]
fn opt_in_real_history_is_size_and_sha256_gated() {
    let path = std::path::PathBuf::from(std::env::var("MARTYRDOM_CLINE_HISTORY_FIXTURE").expect("set private fixture path"));
    assert!(path.is_absolute() && std::fs::symlink_metadata(&path).unwrap().is_file());
    assert_eq!(std::fs::symlink_metadata(&path).unwrap().len(), 9455);
    let bytes = std::fs::read(path).unwrap();
    assert_eq!(bytes.len(), 9455);
    assert_eq!(format!("{:x}", Sha256::digest(&bytes)), "d56b091e88704b0e06150e3de1f5c58bf01f2ceb3a907b1245a0090f171fab46");
    let (result, frames) = inspect(&bytes, SOURCE); result.unwrap();
    assert_eq!(artifacts(&frames).len(), 6);
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 6);
    assert_eq!(artifacts(&frames).iter().map(|item| item["artifact"]["attributes"]["text_blocks"].as_u64().unwrap()).collect::<Vec<_>>(), [3,1,3,1,3,1]);
    for item in artifacts(&frames) {
        assert_eq!(item["artifact"]["attributes"]["tool_use_blocks"], 0);
        assert_eq!(item["artifact"]["attributes"]["other_blocks"], 0);
    }
    assert!(!serde_json::to_string(&frames).unwrap().contains("text\":\""));
}
