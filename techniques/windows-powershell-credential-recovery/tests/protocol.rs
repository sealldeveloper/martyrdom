use std::{io::Write, process::{Command, Stdio}};
use serde_json::{json, Value};

fn invoke(lines: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-powershell-credential-recovery"))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    for line in lines { writeln!(input, "{line}").unwrap(); }
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty(), "unexpected worker diagnostics");
    output.stdout.split(|b| *b == b'\n').filter(|line| !line.is_empty()).map(|line| serde_json::from_slice(line).unwrap()).collect()
}

#[test]
fn start_accepts_empty_config_rejects_invalid_and_never_echoes_secret() {
    let frames = invoke(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"ps-test","config":{"dpapiPrekeyHex":"invalid-secret-sentinel"}}),
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"ps-test","config":{}}),
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"ps-test","config":{"dpapiPassword":"synthetic-secret-for-test"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["code"], "INVALID_CONFIG");
    assert_eq!(frames[1]["type"], "ready");
    assert_eq!(frames[2]["type"], "ready");
    let encoded = serde_json::to_string(&frames).unwrap();
    assert!(!encoded.contains("invalid-secret-sentinel"));
    assert!(!encoded.contains("synthetic-secret-for-test"));
}

#[test]
fn synthetic_authenticated_clixml_emits_only_reveal_gated_secret() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let guid = "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6";
    let frames = invoke(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"synthetic-test","config":{"dpapiPrekeyHex":"000102030405060708090a0b0c0d0e0f10111213"}}),
        json!({"type":"input","input_id":"ps-1","staged_path":dir.join("authenticated-pscredential.clixml"),"companions":[dir.join(guid)],"metadata":{"source_path":"C:/Users/Alice/authenticated-pscredential.clixml","companion_source_paths":{(guid):format!("C:/Users/Alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/{guid}")}}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[1]["type"], "artifact", "{:?}", frames);
    assert_eq!(frames[1]["artifact"]["type"], "os.account_credential");
    assert_eq!(frames[1]["artifact"]["sensitivity"], "secret");
    assert_eq!(frames[1]["artifact"]["attributes"]["secret_fields"], json!(["username", "secret"]));
    assert_eq!(frames[1]["artifact"]["attributes"]["secret"], "synthetic-password-123");
    assert_eq!(frames[1]["artifact"]["attributes"]["recovery_authenticated"], true);
    assert_eq!(frames[3]["stats"]["recovered"], 1);
    let mut cross_user = json!({"type":"input","input_id":"ps-2","staged_path":dir.join("authenticated-pscredential.clixml"),"companions":[dir.join(guid)],"metadata":{"source_path":"C:/Users/Bob/authenticated-pscredential.clixml","companion_source_paths":{(guid):format!("C:/Users/Alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/{guid}")}}});
    let fail = invoke(&[json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"synthetic-test","config":{"dpapiPrekeyHex":"000102030405060708090a0b0c0d0e0f10111213"}}),cross_user.take(),json!({"type":"finish"})]);
    assert_eq!(fail[1]["code"], "INVALID_CONTEXT");
    assert_eq!(fail[2]["stats"]["artifacts"], 0);
    let wrong_prekey = invoke(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"synthetic-test","config":{"dpapiPrekeyHex":"ffffffffffffffffffffffffffffffffffffffff"}}),
        json!({"type":"input","input_id":"ps-3","staged_path":dir.join("authenticated-pscredential.clixml"),"companions":[dir.join(guid)],"metadata":{"source_path":"C:/Users/Alice/authenticated-pscredential.clixml","companion_source_paths":{(guid):format!("C:/Users/Alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/{guid}")}}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(wrong_prekey[1]["code"], "DPAPI_LOCKED");
    assert_eq!(wrong_prekey[2]["stats"]["artifacts"], 0);
    assert!(!serde_json::to_string(&wrong_prekey).unwrap().contains("synthetic-password-123"));
}

#[test]
fn missing_staged_file_has_no_credential_artifact() {
    let frames = invoke(&[
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"ps-test","config":{"dpapiPrekeyHex":"0000000000000000000000000000000000000000"}}),
        json!({"type":"input","input_id":"clixml-1","staged_path":"/this/path/does/not/exist.clixml","companions":[],"metadata":{"source_path":"C:/Users/Alice/test.clixml"}}),
        json!({"type":"finish"}),
    ]);
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[1]["code"], "IO_ERROR");
    assert_eq!(frames[2]["type"], "complete");
    assert_eq!(frames[2]["stats"]["artifacts"], 0);
    assert!(!serde_json::to_string(&frames).unwrap().contains("/this/path"));
}
