use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use aes::{
    Aes128, Aes192, Aes256,
    cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray},
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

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
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn derived_file(&mut self, file: DerivedFile) -> Result<(), PluginError> {
        self.derived_files.push(file);
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }

    fn progress(
        &mut self,
        _completed: u64,
        _total: Option<u64>,
        _message: &str,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

enum AesCipher {
    Aes128(Aes128),
    Aes192(Aes192),
    Aes256(Aes256),
}

impl AesCipher {
    fn new(key: &[u8]) -> Result<Self, PluginError> {
        match key.len() {
            16 => Ok(Self::Aes128(Aes128::new_from_slice(key).map_err(|_| {
                PluginError::InvalidConfig("invalid AES-128 key length".into())
            })?)),
            24 => Ok(Self::Aes192(Aes192::new_from_slice(key).map_err(|_| {
                PluginError::InvalidConfig("invalid AES-192 key length".into())
            })?)),
            32 => Ok(Self::Aes256(Aes256::new_from_slice(key).map_err(|_| {
                PluginError::InvalidConfig("invalid AES-256 key length".into())
            })?)),
            _ => Err(PluginError::InvalidConfig("invalid AES key length".into())),
        }
    }

    fn decrypt(&self, block: &mut [u8; 16]) {
        let block = GenericArray::from_mut_slice(block);
        match self {
            Self::Aes128(cipher) => cipher.decrypt_block(block),
            Self::Aes192(cipher) => cipher.decrypt_block(block),
            Self::Aes256(cipher) => cipher.decrypt_block(block),
        }
    }
}

pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<RecoveryStats, PluginError> {
    check_cancelled(&cancelled)?;
    let metadata = fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(PluginError::UnsupportedInput(
            "staged_path must be a regular non-symlink file".into(),
        ));
    }
    let ciphertext_size = metadata.len();
    if ciphertext_size > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: ciphertext_size,
            limit: config.max_input_bytes,
        });
    }
    if ciphertext_size == 0 || ciphertext_size % 16 != 0 {
        return Err(PluginError::InvalidCiphertextLength);
    }

    let mut target = OutputTarget::prepare(
        &config.output_directory,
        &input.input_id,
        &input.staged_path,
        config.output_name.as_deref(),
    )?;
    let result = decrypt_to_target(
        &input.staged_path,
        ciphertext_size,
        config,
        &cancelled,
        sink,
        &mut target,
    );
    let decrypted = match result {
        Ok(value) => value,
        Err(error) => {
            target.discard();
            return Err(error);
        }
    };

    if let Some(expected) = config.expected_plaintext_sha256 {
        if decrypted.plaintext_digest != expected {
            target.discard();
            return Err(PluginError::DigestMismatch);
        }
    }
    if let Err(error) = check_cancelled(&cancelled) {
        target.discard();
        return Err(error);
    }

    let relative_path = target.relative_path.clone();
    let name = target.name.clone();
    let final_path = target.commit()?;
    let source = source_label(input);
    let plaintext_sha256 = hex::encode(decrypted.plaintext_digest);
    let ciphertext_sha256 = hex::encode(decrypted.ciphertext_digest);
    let verified_digest = config.has_expected_digest();
    let mut attributes = Map::new();
    attributes.insert(
        "algorithm".into(),
        json!(format!("AES-{}-CBC", config.key_bits())),
    );
    attributes.insert("padding".into(), json!("PKCS7"));
    attributes.insert("ciphertext_bytes".into(), json!(ciphertext_size));
    attributes.insert("plaintext_bytes".into(), json!(decrypted.plaintext_bytes));
    attributes.insert("ciphertext_sha256".into(), json!(ciphertext_sha256));
    attributes.insert("plaintext_sha256".into(), json!(plaintext_sha256.clone()));
    attributes.insert("materialized".into(), json!(true));
    attributes.insert("authentication".into(), json!("none"));
    attributes.insert(
        "validation".into(),
        json!(if verified_digest {
            "pkcs7_and_expected_sha256"
        } else {
            "pkcs7_only"
        }),
    );
    attributes.insert("expected_sha256_matched".into(), json!(verified_digest));
    attributes.insert("derived_name".into(), json!(name));

    sink.artifact(Artifact {
        artifact_type: "file.decrypted".into(),
        category: "file".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source: source.clone(),
            input_id: input.input_id.clone(),
            operation: "analyst_configured_decryption".into(),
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
        size: decrypted.plaintext_bytes,
        sha256: plaintext_sha256,
    })?;
    let warnings = if verified_digest {
        0
    } else {
        sink.warning(Warning {
            code: "UNAUTHENTICATED_CBC".into(),
            message: "AES-CBC has no authentication; valid PKCS7 padding alone does not prove that the analyst-supplied key and IV are correct. Supply expectedPlaintextSha256 for deterministic verification.".into(),
        })?;
        1
    };

    Ok(RecoveryStats {
        artifacts: 1,
        derived_files: 1,
        warnings,
        ciphertext_bytes: ciphertext_size,
        plaintext_bytes: decrypted.plaintext_bytes,
        cancelled: false,
    })
}

struct Decrypted {
    ciphertext_digest: [u8; 32],
    plaintext_digest: [u8; 32],
    plaintext_bytes: u64,
}

fn decrypt_to_target(
    path: &Path,
    ciphertext_size: u64,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    target: &mut OutputTarget,
) -> Result<Decrypted, PluginError> {
    const CHUNK_BLOCKS: usize = 4_096; // 64 KiB per chunk (16 chunks = 1 MiB progress interval)
    const CHUNK_BYTES: usize = CHUNK_BLOCKS * 16;

    let cipher = AesCipher::new(&config.key)?;
    let mut reader = File::open(path)?;
    let mut previous = config.iv;
    let mut ciphertext_hasher = Sha256::new();
    let mut plaintext_hasher = Sha256::new();
    let block_count = ciphertext_size / 16;
    let mut plaintext_bytes = 0_u64;
    let mut blocks_done = 0_u64;
    let mut buffer = vec![0_u8; CHUNK_BYTES.min(ciphertext_size as usize)];

    while blocks_done < block_count {
        check_cancelled(cancelled)?;
        let chunk_blocks = ((block_count - blocks_done) as usize).min(CHUNK_BLOCKS);
        let chunk_len = chunk_blocks * 16;
        let chunk = &mut buffer[..chunk_len];
        reader.read_exact(chunk)?;
        ciphertext_hasher.update(&*chunk);

        for block in chunk.chunks_exact_mut(16) {
            let mut ciphertext = [0_u8; 16];
            ciphertext.copy_from_slice(block);
            let block_arr: &mut [u8; 16] = block.try_into().expect("16-byte AES block");
            cipher.decrypt(block_arr);
            for (byte, chain) in block_arr.iter_mut().zip(previous) {
                *byte ^= chain;
            }
            previous = ciphertext;
        }

        blocks_done += chunk_blocks as u64;
        let write_length = if blocks_done == block_count {
            let last_block: &[u8; 16] = chunk[chunk_len - 16..chunk_len]
                .try_into()
                .expect("16-byte AES block");
            (chunk_len - 16) + validate_pkcs7(last_block)?
        } else {
            chunk_len
        };
        let next_size = plaintext_bytes.checked_add(write_length as u64).ok_or(
            PluginError::OutputTooLarge {
                actual: u64::MAX,
                limit: config.max_output_bytes,
            },
        )?;
        if next_size > config.max_output_bytes {
            return Err(PluginError::OutputTooLarge {
                actual: next_size,
                limit: config.max_output_bytes,
            });
        }
        target.file.write_all(&chunk[..write_length])?;
        plaintext_hasher.update(&chunk[..write_length]);
        plaintext_bytes = next_size;

        if blocks_done == block_count || blocks_done % 65_536 == 0 {
            sink.progress(
                blocks_done * 16,
                Some(ciphertext_size),
                "decrypting AES-CBC ciphertext",
            )?;
        }
    }
    check_cancelled(cancelled)?;
    Ok(Decrypted {
        ciphertext_digest: ciphertext_hasher.finalize().into(),
        plaintext_digest: plaintext_hasher.finalize().into(),
        plaintext_bytes,
    })
}

fn validate_pkcs7(block: &[u8; 16]) -> Result<usize, PluginError> {
    let padding = block[15] as usize;
    if !(1..=16).contains(&padding)
        || !block[16 - padding..]
            .iter()
            .all(|value| *value as usize == padding)
    {
        return Err(PluginError::InvalidPadding);
    }
    Ok(16 - padding)
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn source_label(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .and_then(Value::as_str)
        .unwrap_or_else(|| input.staged_path.to_str().unwrap_or("staged input"))
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::validate_pkcs7;

    #[test]
    fn validates_full_and_partial_pkcs7_blocks() {
        assert_eq!(validate_pkcs7(&[16_u8; 16]).unwrap(), 0);
        let mut block = [0_u8; 16];
        block[13..].fill(3);
        assert_eq!(validate_pkcs7(&block).unwrap(), 13);
        block[14] = 2;
        assert!(validate_pkcs7(&block).is_err());
    }
}
