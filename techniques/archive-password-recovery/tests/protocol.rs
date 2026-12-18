use std::{fs::{self, File}, io::{Read, Write}, process::{Command, Stdio}};
use serde_json::{json, Value};

fn archive(path: &std::path::Path) {
    let mut writer = zip::ZipWriter::new(File::create(path).unwrap());
    writer.start_file("secret.txt", zip::write::SimpleFileOptions::default()
        .with_aes_encryption(zip::AesMode::Aes256, "correct")).unwrap();
    writer.write_all(b"credential bytes").unwrap();
    writer.finish().unwrap();
}
fn protocol(archive: &std::path::Path, output: &std::path::Path, password: &str) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-archive-password-recovery"))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "{}", json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test",
        "config":{"password":password,"outputDirectory":output}})).unwrap();
    writeln!(stdin, "{}", json!({"type":"input","input_id":"one","staged_path":archive,
        "metadata":{"source_path":"evidence/private.zip"}})).unwrap();
    writeln!(stdin, "{}", json!({"type":"finish"})).unwrap();
    drop(stdin);
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "exit: {:?}, stderr: {:?}", result.status, String::from_utf8_lossy(&result.stderr));
    let stdout = String::from_utf8(result.stdout).unwrap();
    assert!(!stdout.contains(password), "password leaked to protocol frames");
    stdout.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
}
#[test]
fn only_authenticated_restricted_outputs() {
    let dir = tempfile::tempdir().unwrap();
    let zip = dir.path().join("encrypted.zip");
    let out = dir.path().join("output"); fs::create_dir(&out).unwrap();
    archive(&zip);
    let frames = protocol(&zip, &out, "correct");
    let artifact = frames.iter().find(|v| v["type"] == "artifact").unwrap();
    let derived = frames.iter().find(|v| v["type"] == "derived_file").unwrap();
    assert_eq!(artifact["artifact"]["sensitivity"], "restricted");
    assert_eq!(artifact["artifact"]["attributes"]["relationship"], "decrypted_archive_member");
    assert_eq!(derived["relationship"], "decrypted_archive_member");
    assert_eq!(fs::read(derived["path"].as_str().unwrap()).unwrap(), b"credential bytes");
    assert_eq!(frames.last().unwrap()["stats"]["derived_files"], 1);
}
#[test]
fn wrong_password_never_emits_plaintext_or_files() {
    let dir = tempfile::tempdir().unwrap();
    let zip = dir.path().join("encrypted.zip");
    let out = dir.path().join("output"); fs::create_dir(&out).unwrap();
    archive(&zip);
    let frames = protocol(&zip, &out, "incorrect");
    assert!(frames.iter().any(|v| v["type"] == "error" && v["code"] == "AUTHENTICATION_FAILED"));
    assert!(!frames.iter().any(|v| v["type"] == "derived_file" || v["type"] == "artifact"));
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
}
#[test]
fn tampered_aes_tag_never_publishes_or_keeps_file() {
    let dir = tempfile::tempdir().unwrap();
    let zip = dir.path().join("encrypted.zip");
    let out = dir.path().join("output"); fs::create_dir(&out).unwrap();
    archive(&zip);
    let (start, compressed) = {
        let mut archive = zip::ZipArchive::new(File::open(&zip).unwrap()).unwrap();
        let member = archive.by_index_raw(0).unwrap();
        (member.data_start().unwrap(), member.compressed_size())
    };
    let mut bytes = Vec::new(); File::open(&zip).unwrap().read_to_end(&mut bytes).unwrap();
    let tag_byte = (start + compressed - 1) as usize;
    bytes[tag_byte] ^= 0x01;
    fs::write(&zip, bytes).unwrap();
    let frames = protocol(&zip, &out, "correct");
    assert!(frames.iter().any(|v| v["code"] == "AUTHENTICATION_FAILED"));
    assert!(!frames.iter().any(|v| v["type"] == "derived_file"));
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
}
