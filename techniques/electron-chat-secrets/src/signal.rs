use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    decrypt::PreparedDecryptor,
    input::{App, ValidatedInput, profile_path, source_path},
    model::{
        Artifact, ArtifactSink, DerivedFile, InputMessage, MAX_CONFIG_BYTES, PLUGIN_ID,
        PLUGIN_VERSION, ParseConfig, ParseStats, PluginError, RunSecrets,
    },
    parser::{check_cancelled, emit_artifact, emit_warning},
};

pub fn parse_signal_config(
    input: &InputMessage,
    validated: &ValidatedInput,
    config: ParseConfig,
    secrets: &RunSecrets,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let bytes = read_bounded(
        &input.staged_path,
        MAX_CONFIG_BYTES.min(config.max_input_bytes),
    )?;
    let config_json: SignalConfig =
        serde_json::from_slice(&bytes).map_err(|_| PluginError::Json)?;
    let mut stats = ParseStats {
        bytes_read: validated.total_bytes,
        records_seen: 1,
        ..Default::default()
    };
    if config_json.key.is_some() && config_json.encrypted_key.is_some() {
        let mut attributes = base(input, "database_key");
        attributes.insert("state".into(), json!("ambiguous_key_fields"));
        emit_artifact(input, artifact(input, attributes), config, &mut stats, sink)?;
        return Ok(stats);
    }
    let decryptor = PreparedDecryptor::new(input, secrets);
    let recovered = if let Some(key) = config_json.key.as_deref() {
        parse_key_text(key).map(|key| (key, "config_key", "plaintext_config".to_owned(), false))
    } else if let Some(encoded) = config_json.encrypted_key.as_deref() {
        if encoded.len() > config.max_secret_bytes.saturating_mul(3) {
            None
        } else {
            match STANDARD.decode(encoded) {
                Ok(encrypted) if encrypted.len() <= config.max_secret_bytes.saturating_add(128) => {
                    match decryptor.decrypt_oscrypt(&encrypted) {
                        Ok(value) => key_from_plaintext(&value.plaintext).map(|key| {
                            (
                                key,
                                "config_encrypted_key",
                                value.method.to_owned(),
                                value.authenticated,
                            )
                        }),
                        Err(failure) => {
                            if let Some((code, message)) = failure.warning() {
                                emit_warning(input, code, message, &mut stats, sink)?;
                            }
                            let mut attributes = base(input, "database_key");
                            attributes.insert("state".into(), json!(failure.state()));
                            attributes.insert("storage_field".into(), json!("encryptedKey"));
                            emit_artifact(
                                input,
                                artifact(input, attributes),
                                config,
                                &mut stats,
                                sink,
                            )?;
                            return Ok(stats);
                        }
                    }
                }
                _ => None,
            }
        }
    } else {
        None
    };

    let Some((key, storage_field, method, authenticated)) = recovered else {
        let mut attributes = base(input, "database_key");
        attributes.insert(
            "state".into(),
            json!(
                if config_json.key.is_some() || config_json.encrypted_key.is_some() {
                    "invalid_key_material"
                } else {
                    "not_present"
                }
            ),
        );
        emit_artifact(input, artifact(input, attributes), config, &mut stats, sink)?;
        return Ok(stats);
    };
    check_cancelled(cancelled)?;
    let recovery = if let Some(database) = validated.signal_db.as_deref() {
        recover_signal_database(
            database,
            validated.signal_db_wal.as_deref(),
            validated.signal_db_shm.as_deref(),
            &key,
            (secrets.decrypt)
                .then_some(secrets.output_directory.as_deref())
                .flatten(),
            &input.input_id,
            &source_path(input),
            cancelled,
        )?
    } else {
        DatabaseRecovery {
            verification: "database_not_supplied".to_owned(),
            derived: None,
        }
    };
    let mut attributes = base(input, "database_key");
    attributes.insert("storage_field".into(), json!(storage_field));
    attributes.insert("decryption_method".into(), json!(method));
    attributes.insert("decryption_authenticated".into(), json!(authenticated));
    let database_verified = recovery.verification.starts_with("verified_sqlcipher_v");
    attributes.insert(
        "database_verification".into(),
        json!(recovery.verification.clone()),
    );
    if validated.signal_db.is_some() && !database_verified {
        attributes.insert("state".into(), json!("verification_failed"));
    } else {
        let value = Zeroizing::new(hex::encode(key.as_slice()));
        attributes.insert("state".into(), json!("recovered"));
        attributes.insert("value".into(), json!(value.as_str()));
        attributes.insert("secret_fields".into(), json!(["value"]));
    }
    emit_artifact(input, artifact(input, attributes), config, &mut stats, sink)?;
    if let Some(derived) = recovery.derived {
        let mut attributes = Map::from_iter([
            ("application".into(), json!("Signal")),
            ("format".into(), json!("sqlite")),
            ("source_encryption".into(), json!("sqlcipher")),
            ("decryption_authenticated".into(), json!(true)),
            (
                "validation".into(),
                json!("sqlcipher_key_and_plaintext_quick_check"),
            ),
            ("plaintext_bytes".into(), json!(derived.size)),
            ("plaintext_sha256".into(), json!(derived.sha256.clone())),
            ("derived_name".into(), json!(derived.name.clone())),
            ("materialized".into(), json!(true)),
        ]);
        attributes.insert("database_verification".into(), json!(recovery.verification));
        emit_artifact(
            input,
            Artifact {
                artifact_type: "file.decrypted".into(),
                category: "file".into(),
                timestamp: None,
                attributes,
                provenance: json!({"source":source_path(input),"parser":PLUGIN_ID,"parserVersion":PLUGIN_VERSION,"locator":"signal_sqlcipher_database"}),
                sensitivity: "restricted".into(),
            },
            config,
            &mut stats,
            sink,
        )?;
        sink.derived_file(&input.input_id, derived)?;
        stats.derived_files += 1;
    }
    Ok(stats)
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SignalConfig {
    key: Option<String>,
    encrypted_key: Option<String>,
}

impl Drop for SignalConfig {
    fn drop(&mut self) {
        if let Some(value) = self.key.as_mut() {
            value.zeroize();
        }
        if let Some(value) = self.encrypted_key.as_mut() {
            value.zeroize();
        }
    }
}

fn read_bounded(path: &Path, maximum: u64) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let meta = fs::metadata(path)?;
    if meta.len() > maximum {
        return Err(PluginError::InputTooLarge {
            actual: meta.len(),
            limit: maximum,
        });
    }
    let bytes = Zeroizing::new(fs::read(path)?);
    if bytes.len() as u64 > maximum {
        return Err(PluginError::InputTooLarge {
            actual: bytes.len() as u64,
            limit: maximum,
        });
    }
    Ok(bytes)
}

fn parse_key_text(value: &str) -> Option<Zeroizing<Vec<u8>>> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    hex::decode(value)
        .ok()
        .filter(|v| v.len() == 32)
        .map(Zeroizing::new)
}

fn key_from_plaintext(value: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if value.len() == 32 {
        return Some(Zeroizing::new(value.to_vec()));
    }
    std::str::from_utf8(value)
        .ok()
        .and_then(|value| parse_key_text(value.trim()))
}

struct DatabaseRecovery {
    verification: String,
    derived: Option<DerivedFile>,
}

fn recover_signal_database(
    database: &Path,
    wal: Option<&Path>,
    shm: Option<&Path>,
    key: &[u8],
    output: Option<&Path>,
    input_id: &str,
    source: &str,
    cancelled: &AtomicBool,
) -> Result<DatabaseRecovery, PluginError> {
    let Ok((temp, copied)) = copy_database(database, wal, shm) else {
        return Ok(DatabaseRecovery {
            verification: "copy_failed".into(),
            derived: None,
        });
    };
    for compatibility in [4, 3] {
        check_cancelled(cancelled)?;
        let Ok(connection) = Connection::open_with_flags(
            &copied,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) else {
            continue;
        };
        let mut command = Zeroizing::new(format!(
            "PRAGMA cipher_log_level=NONE; PRAGMA cipher_log_source=NONE; PRAGMA key=\"x'{}'\"; PRAGMA cipher_compatibility={compatibility}; PRAGMA trusted_schema=OFF;",
            hex::encode(key)
        ));
        let configured = connection.execute_batch(&command).is_ok();
        command.zeroize();
        if !configured
            || connection
                .query_row("SELECT count(*) FROM sqlite_master", [], |row| {
                    row.get::<_, i64>(0)
                })
                .is_err()
        {
            continue;
        }
        let verification = format!("verified_sqlcipher_v{compatibility}");
        let derived = match output {
            Some(root) => Some(export_plaintext_database(
                &connection,
                root,
                input_id,
                source,
                cancelled,
            )?),
            None => None,
        };
        drop(connection);
        drop(temp);
        return Ok(DatabaseRecovery {
            verification,
            derived,
        });
    }
    drop(temp);
    Ok(DatabaseRecovery {
        verification: "verification_failed".into(),
        derived: None,
    })
}

fn export_plaintext_database(
    connection: &Connection,
    root: &Path,
    input_id: &str,
    source: &str,
    cancelled: &AtomicBool,
) -> Result<DerivedFile, PluginError> {
    check_cancelled(cancelled)?;
    let id = hex::encode(Sha256::digest(input_id.as_bytes()));
    let component = format!("signal-{}", &id[..24]);
    let relative_path = format!("{component}/Signal/sql/db.sqlite");
    let input_directory = root.join(&component);
    let signal_directory = input_directory.join("Signal");
    let directory = signal_directory.join("sql");
    fs::create_dir(&input_directory)?;
    fs::create_dir(&signal_directory)?;
    fs::create_dir(&directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&input_directory, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&signal_directory, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    }
    let target = directory.join("db.sqlite");
    let target_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&target)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                PluginError::UnsafeCompanions("Signal plaintext output already exists".into())
            } else {
                PluginError::Io(error)
            }
        })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        target_file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    target_file.sync_all()?;
    drop(target_file);
    let escaped = target.to_string_lossy().replace('\'', "''");
    let mut command = Zeroizing::new(format!(
        "ATTACH DATABASE '{escaped}' AS martyrdom_plaintext KEY ''; SELECT sqlcipher_export('martyrdom_plaintext'); DETACH DATABASE martyrdom_plaintext;"
    ));
    let exported = connection.execute_batch(&command);
    command.zeroize();
    if exported.is_err() {
        let _ = fs::remove_file(&target);
        return Err(PluginError::Sqlite);
    }
    check_cancelled(cancelled).inspect_err(|_| {
        let _ = fs::remove_file(&target);
    })?;
    let metadata = fs::symlink_metadata(&target)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        let _ = fs::remove_file(&target);
        return Err(PluginError::UnsafeCompanions(
            "Signal plaintext output is not a regular file".into(),
        ));
    }
    let mut header = [0_u8; 16];
    File::open(&target)?.read_exact(&mut header)?;
    if &header != b"SQLite format 3\0" {
        let _ = fs::remove_file(&target);
        return Err(PluginError::CorruptDatabase);
    }
    let plain = Connection::open_with_flags(
        &target,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| PluginError::CorruptDatabase)?;
    let valid = plain
        .execute_batch(
            "PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA cell_size_check=ON;",
        )
        .is_ok()
        && plain
            .query_row("PRAGMA quick_check(1)", [], |row| row.get::<_, String>(0))
            .is_ok_and(|value| value == "ok")
        && plain
            .query_row("SELECT count(*) FROM sqlite_master", [], |row| {
                row.get::<_, i64>(0)
            })
            .is_ok();
    drop(plain);
    if !valid {
        let _ = fs::remove_file(&target);
        return Err(PluginError::CorruptDatabase);
    }
    let mut file = File::open(&target)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 128 * 1024];
    loop {
        check_cancelled(cancelled).inspect_err(|_| {
            let _ = fs::remove_file(&target);
        })?;
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    drop(file);
    File::options().write(true).open(&target)?.sync_all()?;
    let size = fs::metadata(&target)?.len();
    Ok(DerivedFile {
        path: target,
        relative_path,
        name: "db.sqlite".into(),
        relationship: "decrypted_copy".into(),
        parent_container: source.to_owned(),
        size,
        sha256: hex::encode(hasher.finalize()),
    })
}

fn copy_database(
    database: &Path,
    wal: Option<&Path>,
    shm: Option<&Path>,
) -> Result<(TempDir, PathBuf), PluginError> {
    let temp = tempfile::Builder::new()
        .prefix("martyrdom-signal-sqlcipher-")
        .tempdir()?;
    let copied = temp.path().join("db.sqlite");
    fs::copy(database, &copied)?;
    if let Some(wal) = wal {
        fs::copy(wal, temp.path().join("db.sqlite-wal"))?;
    }
    if let Some(shm) = shm {
        fs::copy(shm, temp.path().join("db.sqlite-shm"))?;
    }
    Ok((temp, copied))
}

fn base(input: &InputMessage, kind: &str) -> Map<String, Value> {
    Map::from_iter([
        ("app".into(), json!("signal")),
        ("credential_kind".into(), json!(kind)),
        ("source_store".into(), json!("config_json")),
        (
            "profile_path".into(),
            json!(profile_path(input, App::Signal)),
        ),
    ])
}
fn artifact(input: &InputMessage, attributes: Map<String, Value>) -> Artifact {
    Artifact {
        artifact_type: "app.credential".into(),
        category: "identity".into(),
        timestamp: None,
        attributes,
        provenance: json!({"source":source_path(input),"parser":PLUGIN_ID,"parserVersion":PLUGIN_VERSION,"locator":"config_field"}),
        sensitivity: "secret".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        input::{Classification, Kind},
        model::{CollectingSink, ElectronPlatform},
    };
    use aes::Aes128;
    use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
    use pbkdf2::pbkdf2_hmac;
    use sha1::Sha1;
    use std::sync::atomic::AtomicBool;
    #[test]
    fn accepts_only_exact_signal_database_keys() {
        assert!(parse_key_text(&"ab".repeat(32)).is_some());
        assert!(parse_key_text("ab").is_none());
        assert!(key_from_plaintext(&[7_u8; 32]).is_some());
    }

    #[test]
    fn decrypts_signal_encrypted_key_through_linux_safe_storage() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        let local_state = dir.path().join("Local State");
        fs::write(&local_state, b"{}").unwrap();
        let database_key_hex = "4c".repeat(32);
        let mut derived = [0_u8; 16];
        pbkdf2_hmac::<Sha1>(b"signal-safe", b"saltysalt", 1, &mut derived);
        let mut encrypted = b"v11".to_vec();
        encrypted.extend(
            cbc::Encryptor::<Aes128>::new_from_slices(&derived, &[b' '; 16])
                .unwrap()
                .encrypt_padded_vec_mut::<Pkcs7>(database_key_hex.as_bytes()),
        );
        fs::write(
            &config_path,
            serde_json::to_vec(&json!({"encryptedKey":STANDARD.encode(encrypted)})).unwrap(),
        )
        .unwrap();
        let input = InputMessage {
            input_id: "signal".into(),
            object_id: None,
            staged_path: config_path,
            companions: vec![],
            metadata: Map::from_iter([(
                "source_path".into(),
                json!("/home/a/.config/Signal/config.json"),
            )]),
        };
        let validated = ValidatedInput {
            classification: Classification {
                app: App::Signal,
                kind: Kind::SignalConfig,
            },
            local_state,
            sqlite_wal: None,
            sqlite_shm: None,
            leveldb_members: vec![],
            signal_db: None,
            signal_db_wal: None,
            signal_db_shm: None,
            total_bytes: 0,
        };
        let secrets = RunSecrets {
            decrypt: true,
            platform: ElectronPlatform::Linux,
            safe_storage_password: Zeroizing::new("signal-safe".into()),
            ..RunSecrets::default()
        };
        let mut sink = CollectingSink::default();
        parse_signal_config(
            &input,
            &validated,
            ParseConfig::default(),
            &secrets,
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap();
        let artifact = &sink.artifacts[0].1;
        assert_eq!(artifact.attributes["state"], "recovered");
        assert_eq!(artifact.attributes["value"], database_key_hex);
        assert_eq!(artifact.attributes["secret_fields"], json!(["value"]));
        assert!(!artifact.provenance.to_string().contains("4c4c4c"));
    }

    #[test]
    fn verifies_only_the_correct_sqlcipher_key_on_a_private_copy() {
        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("db.sqlite");
        let key = [0x5a_u8; 32];
        let connection = Connection::open(&database).unwrap();
        connection.execute_batch(&format!("PRAGMA cipher_log_level=NONE; PRAGMA cipher_log_source=NONE; PRAGMA key=\"x'{}'\"; PRAGMA cipher_compatibility=4; CREATE TABLE proof(id INTEGER);",hex::encode(key))).unwrap();
        drop(connection);
        assert!(
            recover_signal_database(
                &database,
                None,
                None,
                &key,
                None,
                "signal",
                "/synthetic/Signal/sql/db.sqlite",
                &AtomicBool::new(false)
            )
            .unwrap()
            .verification
            .starts_with("verified_sqlcipher_v")
        );
        assert_eq!(
            recover_signal_database(
                &database,
                None,
                None,
                &[0x6b_u8; 32],
                None,
                "signal",
                "/synthetic/Signal/sql/db.sqlite",
                &AtomicBool::new(false)
            )
            .unwrap()
            .verification,
            "verification_failed"
        );
    }

    #[test]
    fn exports_a_valid_plaintext_database_with_wal_rows() {
        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("db.sqlite");
        let output = dir.path().join("output");
        fs::create_dir(&output).unwrap();
        let key = [0x3c_u8; 32];
        let connection = Connection::open(&database).unwrap();
        connection.execute_batch(&format!("PRAGMA cipher_log_level=NONE; PRAGMA cipher_log_source=NONE; PRAGMA key=\"x'{}'\"; PRAGMA cipher_compatibility=4; PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE messages(id TEXT, body TEXT); PRAGMA wal_checkpoint(TRUNCATE); INSERT INTO messages VALUES('wal-message','private-body');",hex::encode(key))).unwrap();
        let wal = database.with_file_name("db.sqlite-wal");
        let shm = database.with_file_name("db.sqlite-shm");
        assert!(wal.exists());
        assert!(shm.exists());
        let recovery = recover_signal_database(
            &database,
            Some(&wal),
            Some(&shm),
            &key,
            Some(&output),
            "signal-input",
            "/synthetic/Signal/sql/db.sqlite",
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(recovery.verification, "verified_sqlcipher_v4");
        let derived = recovery.derived.unwrap();
        assert_eq!(derived.relationship, "decrypted_copy");
        assert_eq!(derived.name, "db.sqlite");
        let plain = Connection::open(&derived.path).unwrap();
        assert_eq!(
            plain
                .query_row(
                    "SELECT body FROM messages WHERE id='wal-message'",
                    [],
                    |row| row.get::<_, String>(0)
                )
                .unwrap(),
            "private-body"
        );
        assert!(
            fs::read(&derived.path)
                .unwrap()
                .starts_with(b"SQLite format 3\0")
        );
        assert_eq!(derived.sha256.len(), 64);
        drop(connection);
    }

    #[test]
    fn supplied_database_wrong_key_never_emits_a_recovered_value() {
        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("db.sqlite");
        let correct = [0x1a_u8; 32];
        let connection = Connection::open(&database).unwrap();
        connection.execute_batch(&format!("PRAGMA cipher_log_level=NONE; PRAGMA cipher_log_source=NONE; PRAGMA key=\"x'{}'\"; PRAGMA cipher_compatibility=4; CREATE TABLE proof(id INTEGER);",hex::encode(correct))).unwrap();
        drop(connection);
        let config_path = dir.path().join("config.json");
        fs::write(
            &config_path,
            serde_json::to_vec(&json!({"key":hex::encode([0x2b_u8;32])})).unwrap(),
        )
        .unwrap();
        let local_state = dir.path().join("Local State");
        fs::write(&local_state, b"{}").unwrap();
        let input = InputMessage {
            input_id: "signal".into(),
            object_id: None,
            staged_path: config_path,
            companions: vec![],
            metadata: Map::from_iter([(
                "source_path".into(),
                json!("/home/a/.config/Signal/config.json"),
            )]),
        };
        let validated = ValidatedInput {
            classification: Classification {
                app: App::Signal,
                kind: Kind::SignalConfig,
            },
            local_state,
            sqlite_wal: None,
            sqlite_shm: None,
            leveldb_members: vec![],
            signal_db: Some(database),
            signal_db_wal: None,
            signal_db_shm: None,
            total_bytes: 0,
        };
        let mut sink = CollectingSink::default();
        parse_signal_config(
            &input,
            &validated,
            ParseConfig::default(),
            &RunSecrets::default(),
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap();
        let artifact = &sink.artifacts[0].1;
        assert_eq!(artifact.attributes["state"], "verification_failed");
        assert!(!artifact.attributes.contains_key("value"));
        assert!(!artifact.attributes.contains_key("secret_fields"));
    }
}
