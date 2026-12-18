use crate::{
    Artifact, DerivedFile, InputMessage, PluginError, Provenance, RecoveryConfig, RecoveryStats,
    Warning,
    pfx::{MAX_PFX_BYTES, encrypted_pkcs8_to_der, rsa_pkcs8_for_ddf},
    safety::OutputTarget,
};
use martyrdom_windows_efs::{
    MAX_EFS_METADATA_BYTES, decrypt_aes256, parse_ddfs, unwrap_aes256_fek,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{BufReader, BufWriter, Read, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

pub trait ArtifactSink {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError>;
    fn derived_file(&mut self, f: DerivedFile) -> Result<(), PluginError>;
    fn warning(&mut self, w: Warning) -> Result<(), PluginError>;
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
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(a);
        Ok(())
    }
    fn derived_file(&mut self, f: DerivedFile) -> Result<(), PluginError> {
        self.derived_files.push(f);
        Ok(())
    }
    fn warning(&mut self, w: Warning) -> Result<(), PluginError> {
        self.warnings.push(w);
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
    if cancelled.load(Ordering::Relaxed) {
        return Err(PluginError::Cancelled);
    }
    let meta = fs::symlink_metadata(&input.staged_path)?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput(
            "staged_path must be a regular file".into(),
        ));
    }
    let allocation = meta.len();
    if allocation > config.max_input_bytes {
        return Err(PluginError::UnsupportedInput(
            "encrypted allocation exceeds configured bound".into(),
        ));
    }
    let logical_size = input_logical_size(input, config)?;
    if allocation == 0 || allocation % 512 != 0 || logical_size > allocation {
        return Err(PluginError::UnsupportedInput(
            "EFS data must be sector aligned and logical_size must fit".into(),
        ));
    }
    let expected_companions = if config.pfx_password.is_some() { 2 } else { 1 };
    if input.companions.len() != expected_companions {
        return Err(PluginError::UnsupportedInput(
            "exactly one raw $EFS companion and, for PFX mode, exactly one EFS.pfx companion are required".into(),
        ));
    }
    let companion = &input.companions[0];
    if companion.file_name().and_then(|name| name.to_str()) != Some("$EFS") {
        return Err(PluginError::UnsupportedInput(
            "the metadata companion must be named exactly $EFS".into(),
        ));
    }
    let cm = fs::symlink_metadata(companion)?;
    if !cm.file_type().is_file()
        || cm.file_type().is_symlink()
        || cm.len() as usize > MAX_EFS_METADATA_BYTES
    {
        return Err(PluginError::UnsupportedInput(
            "$EFS companion is not a bounded regular file".into(),
        ));
    }
    let mut bytes = Vec::with_capacity(cm.len() as usize);
    File::open(companion)?.read_to_end(&mut bytes)?;
    let entries = parse_ddfs(&bytes).map_err(|e| PluginError::Recovery(e.to_string()))?;
    let candidates: Vec<_> = entries
        .iter()
        .filter(|e| {
            config
                .thumbprint
                .as_ref()
                .is_none_or(|t| *t == e.thumbprint)
        })
        .collect();
    if candidates.len() != 1 {
        return Err(PluginError::Recovery(
            "exactly one DDF must match the requested key identity".into(),
        ));
    }
    let pfx_key = if let Some(password) = config.pfx_password.as_ref() {
        let pfx_path = &input.companions[1];
        if pfx_path.file_name().and_then(|name| name.to_str()) != Some("EFS.pfx") {
            return Err(PluginError::UnsupportedInput(
                "PFX companion must be named exactly EFS.pfx".into(),
            ));
        }
        let metadata = fs::symlink_metadata(pfx_path)?;
        if !metadata.file_type().is_file()
            || metadata.file_type().is_symlink()
            || metadata.len() == 0
            || metadata.len() > MAX_PFX_BYTES as u64
        {
            return Err(PluginError::UnsupportedInput(
                "PFX companion must be a bounded regular file".into(),
            ));
        }
        let mut pfx_bytes = zeroize::Zeroizing::new(Vec::with_capacity(metadata.len() as usize));
        File::open(pfx_path)?
            .take(MAX_PFX_BYTES as u64 + 1)
            .read_to_end(&mut pfx_bytes)?;
        if pfx_bytes.len() > MAX_PFX_BYTES {
            return Err(PluginError::UnsupportedInput(
                "PFX companion exceeds maximum allowed size".into(),
            ));
        }
        Some(rsa_pkcs8_for_ddf(
            &pfx_bytes,
            password,
            &candidates[0].thumbprint,
        )?)
    } else {
        None
    };
    let encrypted_key = match (
        config.private_key.as_ref(),
        config.private_key_password.as_ref(),
    ) {
        (Some(pem), Some(password)) => Some(encrypted_pkcs8_to_der(pem, password)?),
        _ => None,
    };
    let private_key = pfx_key
        .as_deref()
        .or(encrypted_key.as_deref())
        .or(config.private_key.as_deref())
        .ok_or_else(|| PluginError::Recovery("private key unavailable".into()))?;
    let fek = unwrap_aes256_fek(
        private_key,
        config.pem && pfx_key.is_none() && encrypted_key.is_none(),
        &candidates[0].encrypted_fek,
    )
    .map_err(|e| PluginError::Recovery(e.to_string()))?;
    let source_path = input
        .metadata
        .get("source_path")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .unwrap_or_else(|| input.staged_path.clone());
    let mut target = OutputTarget::prepare(
        &config.output_directory,
        &input.input_id,
        &source_path,
        config.output_name.as_deref(),
    )?;
    let mut writer = HashingBufWriter::with_capacity(128 * 1024, &mut target.file);
    let result = decrypt_aes256(
        BufReader::with_capacity(128 * 1024, File::open(&input.staged_path)?),
        &mut writer,
        allocation,
        logical_size,
        &fek,
        || cancelled.load(Ordering::Relaxed),
    );
    if let Err(error) = result {
        drop(writer);
        target.discard();
        if cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        return Err(PluginError::Recovery(error.to_string()));
    }
    if cancelled.load(Ordering::Relaxed) {
        drop(writer);
        target.discard();
        return Err(PluginError::Cancelled);
    }
    let digest_bytes = match writer.finish() {
        Ok(bytes) => bytes,
        Err(error) => {
            target.discard();
            return Err(error.into());
        }
    };
    sink.progress(
        allocation,
        Some(allocation),
        "decrypting EFS AES-256 sectors",
    )?;
    let relative_path = target.relative_path.clone();
    let name = target.name.clone();
    let final_path = target.commit()?;
    let digest = hex::encode(digest_bytes);
    let source = input
        .metadata
        .get("source_path")
        .and_then(Value::as_str)
        .unwrap_or_else(|| input.staged_path.to_str().unwrap_or("staged EFS data"))
        .to_owned();
    let mut attributes = Map::new();
    attributes.insert("algorithm".into(), json!("EFS AES-256-CBC"));
    attributes.insert("logical_bytes".into(), json!(logical_size));
    attributes.insert("allocated_ciphertext_bytes".into(), json!(allocation));
    attributes.insert(
        "ddf_thumbprint".into(),
        json!(hex::encode(&candidates[0].thumbprint)),
    );
    attributes.insert("plaintext_sha256".into(), json!(digest.clone()));
    attributes.insert("materialized".into(), json!(true));
    attributes.insert("legacy_desx_supported".into(), json!(false));
    sink.artifact(Artifact {
        artifact_type: "file.decrypted".into(),
        category: "file".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source: source.clone(),
            input_id: input.input_id.clone(),
            operation: "efs_authenticated_key_recovery".into(),
            parser: crate::PLUGIN_ID.into(),
            parser_version: crate::PLUGIN_VERSION.into(),
        },
        sensitivity: "restricted".into(),
    })?;
    sink.derived_file(DerivedFile {
        path: final_path,
        relative_path,
        name,
        relationship: "decrypted_copy".into(),
        parent_container: source,
        size: logical_size,
        sha256: digest,
    })?;
    Ok(RecoveryStats {
        artifacts: 1,
        derived_files: 1,
        warnings: 0,
        ciphertext_bytes: allocation,
        plaintext_bytes: logical_size,
        cancelled: false,
    })
}

fn input_logical_size(input: &InputMessage, config: &RecoveryConfig) -> Result<u64, PluginError> {
    match input.metadata.get("logical_size") {
        Some(value) => value
            .as_u64()
            .filter(|size| *size <= 2 * 1024 * 1024 * 1024)
            .ok_or_else(|| {
                PluginError::UnsupportedInput(
                    "metadata.logical_size must be an unsigned integer no larger than 2 GiB".into(),
                )
            }),
        None => config.logical_size.ok_or_else(|| {
            PluginError::UnsupportedInput(
                "metadata.logical_size is required when config.logicalSize is absent".into(),
            )
        }),
    }
}

struct HashingBufWriter<W: Write> {
    inner: BufWriter<W>,
    hasher: Sha256,
}

impl<W: Write> HashingBufWriter<W> {
    fn with_capacity(capacity: usize, inner: W) -> Self {
        Self {
            inner: BufWriter::with_capacity(capacity, inner),
            hasher: Sha256::new(),
        }
    }

    fn finish(mut self) -> std::io::Result<[u8; 32]> {
        self.inner.flush()?;
        Ok(self.hasher.finalize().into())
    }
}

impl<W: Write> Write for HashingBufWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.hasher.update(&buf[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
