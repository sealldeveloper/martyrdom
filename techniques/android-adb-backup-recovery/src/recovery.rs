use std::{
    fs::{self, File},
    io::{BufWriter, Write},
    sync::{Arc, atomic::AtomicBool},
};

use martyrdom_mobile_backup::{BackupError, Encryption, RecoveryOptions, recover_adb_backup};
use serde_json::{Map, json};

use crate::{
    Artifact, DerivedFile, InputMessage, PluginError, Provenance, RecoveryConfig, RecoveryStats,
    Warning, safety::OutputTarget,
};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn derived_file(&mut self, file: DerivedFile) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub derived_files: Vec<DerivedFile>,
    pub warnings: Vec<Warning>,
}
impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, value: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(value);
        Ok(())
    }
    fn derived_file(&mut self, value: DerivedFile) -> Result<(), PluginError> {
        self.derived_files.push(value);
        Ok(())
    }
    fn warning(&mut self, value: Warning) -> Result<(), PluginError> {
        self.warnings.push(value);
        Ok(())
    }
    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}

pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<RecoveryStats, PluginError> {
    let metadata = fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged_path must be a regular non-symlink file".into(),
        ));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge);
    }
    let mut target = OutputTarget::prepare(
        &config.output_directory,
        &input.input_id,
        config.output_name.as_deref(),
    )?;
    let mut writer = BufWriter::with_capacity(128 * 1024, &mut target.file);
    let result = recover_adb_backup(
        File::open(&input.staged_path)?,
        metadata.len(),
        &mut writer,
        RecoveryOptions {
            password: config.password.as_deref().map(String::as_str),
            max_input_bytes: config.max_input_bytes,
            max_output_bytes: config.max_output_bytes,
            max_pbkdf_rounds: config.max_pbkdf_rounds,
            cancelled: &cancelled,
        },
    );
    let recovered = match result {
        Ok(value) => {
            if let Err(error) = writer.flush() {
                drop(writer);
                target.discard();
                return Err(error.into());
            }
            drop(writer);
            value
        }
        Err(error) => {
            drop(writer);
            target.discard();
            return Err(map_error(error));
        }
    };
    let source = input
        .metadata
        .get("source_path")
        .and_then(|v| v.as_str())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            input
                .staged_path
                .to_str()
                .unwrap_or("staged Android backup")
        })
        .to_owned();
    let sha256 = hex::encode(recovered.output_sha256);
    let relative_path = target.relative_path.clone();
    let name = target.name.clone();
    let final_path = target.commit()?;
    let mut attributes = Map::new();
    attributes.insert("format".into(), json!("android-adb-backup"));
    attributes.insert("version".into(), json!(recovered.metadata.version));
    attributes.insert("compressed".into(), json!(recovered.metadata.compressed));
    attributes.insert(
        "encryption".into(),
        json!(match recovered.metadata.encryption {
            Encryption::None => "none",
            Encryption::Aes256 => "AES-256",
        }),
    );
    attributes.insert(
        "authentication".into(),
        json!(if recovered.metadata.encryption == Encryption::Aes256 {
            "master_key_checksum"
        } else {
            "structural_tar_validation"
        }),
    );
    attributes.insert(
        "password_fallback_used".into(),
        json!(recovered.metadata.password_fallback_used),
    );
    attributes.insert(
        "pbkdf_rounds".into(),
        recovered
            .metadata
            .pbkdf_rounds
            .map_or(serde_json::Value::Null, |v| json!(v)),
    );
    attributes.insert("input_bytes".into(), json!(recovered.input_bytes));
    attributes.insert("plaintext_bytes".into(), json!(recovered.output_bytes));
    attributes.insert("plaintext_sha256".into(), json!(sha256.clone()));
    attributes.insert("materialized".into(), json!(true));
    attributes.insert("derived_name".into(), json!(name));
    sink.artifact(Artifact {
        artifact_type: "file.decrypted".into(),
        category: "file".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source: source.clone(),
            input_id: input.input_id.clone(),
            operation: "android_adb_backup_recovery".into(),
            parser: crate::PLUGIN_ID.into(),
            parser_version: crate::PLUGIN_VERSION.into(),
        },
        sensitivity: "restricted".into(),
    })?;
    sink.derived_file(DerivedFile {
        path: final_path,
        relative_path,
        name,
        relationship: "android_backup_tar".into(),
        parent_container: source,
        size: recovered.output_bytes,
        sha256,
    })?;
    Ok(RecoveryStats {
        artifacts: 1,
        derived_files: 1,
        warnings: 0,
        input_bytes: recovered.input_bytes,
        output_bytes: recovered.output_bytes,
        cancelled: false,
    })
}

fn map_error(error: BackupError) -> PluginError {
    match error {
        BackupError::Cancelled => PluginError::Cancelled,
        BackupError::InputTooLarge { .. } => PluginError::InputTooLarge,
        BackupError::OutputTooLarge { .. } => PluginError::OutputTooLarge,
        BackupError::PasswordRequired => PluginError::BackupLocked,
        BackupError::AuthenticationFailed => PluginError::AuthenticationFailed,
        BackupError::Io(error) => PluginError::Io(error),
        BackupError::InvalidHeader
        | BackupError::UnsupportedVersion(_)
        | BackupError::UnsupportedEncryption
        | BackupError::WorkFactor
        | BackupError::MalformedCiphertext
        | BackupError::InvalidCompression
        | BackupError::InvalidTar => PluginError::InvalidBackup,
    }
}
