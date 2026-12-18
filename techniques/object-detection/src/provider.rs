use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
    thread,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use sha2::{Digest, Sha256};

use crate::{
    image_input::check_cancelled,
    model::{
        Detection, PROVIDER_PROTOCOL, ParseConfig, PluginError, PreparedImage, ProviderConfig,
        ProviderImageRequest, ProviderImageResult, ProviderMetadata, ProviderRequest,
        ProviderResponse, VerifiedModel,
    },
};

const HASH_CHUNK_BYTES: usize = 1024 * 1024;
const MAX_PROVIDER_OUTPUT_BYTES: usize = (isize::MAX - 1) as usize;
const MAX_PROVIDER_STDERR_BYTES: usize = 64 * 1024;

pub trait DetectionProvider: Send {
    fn metadata(&self) -> &ProviderMetadata;

    fn detect_batch(
        &mut self,
        model: &VerifiedModel,
        images: &[PreparedImage],
        cancelled: Arc<AtomicBool>,
        timeout: Duration,
    ) -> Result<Vec<ProviderImageResult>, PluginError>;
}

pub fn build_runtime(
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
) -> Result<(VerifiedModel, Box<dyn DetectionProvider>), PluginError> {
    check_cancelled(&cancelled)?;
    match &config.provider {
        ProviderConfig::Command {
            name,
            version,
            executable,
            executable_sha256,
            args,
        } => {
            let model_path = config.model.path.as_ref().ok_or_else(|| {
                PluginError::InvalidConfig("model.path is required for the command provider".into())
            })?;
            let model_hash = sha256_file(model_path, config.max_model_bytes, "model", &cancelled)?;
            verify_hash("model", &config.model.sha256, &model_hash)?;
            let executable_hash = sha256_file(
                executable,
                512 * 1024 * 1024,
                "provider executable",
                &cancelled,
            )?;
            verify_hash("provider executable", executable_sha256, &executable_hash)?;
            let provider = CommandProvider {
                metadata: ProviderMetadata {
                    kind: "command".into(),
                    name: name.clone(),
                    version: version.clone(),
                    executable_sha256: Some(executable_hash),
                },
                executable: executable.clone(),
                args: args.clone(),
            };
            Ok((
                VerifiedModel {
                    spec: config.model.clone(),
                    hash_verified: true,
                },
                Box::new(provider),
            ))
        }
        ProviderConfig::DeterministicTest { .. } => Ok((
            VerifiedModel {
                spec: config.model.clone(),
                hash_verified: false,
            },
            Box::new(DeterministicTestProvider::new()),
        )),
    }
}

fn verify_hash(subject: &str, expected: &str, observed: &str) -> Result<(), PluginError> {
    if expected.eq_ignore_ascii_case(observed) {
        Ok(())
    } else {
        Err(PluginError::HashMismatch {
            subject: subject.into(),
            expected: expected.to_ascii_lowercase(),
            observed: observed.into(),
        })
    }
}

pub fn sha256_file(
    path: &Path,
    maximum_bytes: u64,
    subject: &str,
    cancelled: &AtomicBool,
) -> Result<String, PluginError> {
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(PluginError::InvalidConfig(format!(
            "{subject} path {} is not a regular local file",
            path.display()
        )));
    }
    if metadata.len() > maximum_bytes {
        if subject == "model" {
            return Err(PluginError::ModelTooLarge {
                actual: metadata.len(),
                limit: maximum_bytes,
            });
        }
        return Err(PluginError::InvalidConfig(format!(
            "{subject} exceeds its {maximum_bytes} byte limit"
        )));
    }
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; HASH_CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        check_cancelled(cancelled)?;
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total = total.saturating_add(count as u64);
        if total > maximum_bytes {
            return Err(PluginError::InvalidConfig(format!(
                "{subject} grew beyond its byte limit while hashing"
            )));
        }
        hasher.update(&buffer[..count]);
    }
    if total != metadata.len() {
        return Err(PluginError::InvalidConfig(format!(
            "{subject} changed size while hashing"
        )));
    }
    Ok(hex::encode(hasher.finalize()))
}

struct CommandProvider {
    metadata: ProviderMetadata,
    executable: std::path::PathBuf,
    args: Vec<String>,
}

impl DetectionProvider for CommandProvider {
    fn metadata(&self) -> &ProviderMetadata {
        &self.metadata
    }

    fn detect_batch(
        &mut self,
        model: &VerifiedModel,
        images: &[PreparedImage],
        cancelled: Arc<AtomicBool>,
        timeout: Duration,
    ) -> Result<Vec<ProviderImageResult>, PluginError> {
        check_cancelled(&cancelled)?;
        let request = ProviderRequest {
            protocol: PROVIDER_PROTOCOL,
            model: &model.spec,
            images: images
                .iter()
                .map(|image| ProviderImageRequest {
                    input_id: &image.input.input_id,
                    width: image.inference.width,
                    height: image.inference.height,
                    pixel_format: "rgb8",
                    rgb_base64: BASE64.encode(&image.rgb),
                })
                .collect(),
        };
        let mut encoded = serde_json::to_vec(&request)?;
        encoded.push(b'\n');

        let mut command = Command::new(&self.executable);
        command
            .args(&self.args)
            .env_clear()
            .env("MARTYRDOM_PROVIDER_PROTOCOL", PROVIDER_PROTOCOL)
            .env("MARTYRDOM_NETWORK_POLICY", "deny")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|error| {
            PluginError::Provider(format!(
                "failed to start configured local provider {}: {error}",
                self.executable.display()
            ))
        })?;
        let mut stdin = child.stdin.take().ok_or_else(|| {
            PluginError::Provider("configured provider stdin was not piped".into())
        })?;
        let stdout = child.stdout.take().ok_or_else(|| {
            PluginError::Provider("configured provider stdout was not piped".into())
        })?;
        let stderr = child.stderr.take().ok_or_else(|| {
            PluginError::Provider("configured provider stderr was not piped".into())
        })?;
        let writer = thread::spawn(move || -> std::io::Result<()> {
            stdin.write_all(&encoded)?;
            stdin.flush()
        });
        let stdout_reader = thread::spawn(move || read_limited(stdout, MAX_PROVIDER_OUTPUT_BYTES));
        let stderr_reader = thread::spawn(move || read_limited(stderr, MAX_PROVIDER_STDERR_BYTES));

        let deadline = Instant::now() + timeout;
        let status = loop {
            if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = child.kill();
                let _ = child.wait();
                join_writer(writer)?;
                let _ = join_reader(stdout_reader, "stdout");
                let _ = join_reader(stderr_reader, "stderr");
                return Err(PluginError::Cancelled);
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                join_writer(writer)?;
                let _ = join_reader(stdout_reader, "stdout");
                let _ = join_reader(stderr_reader, "stderr");
                return Err(PluginError::ProviderTimeout(timeout));
            }
            match child.try_wait()? {
                Some(status) => break status,
                None => thread::sleep(Duration::from_millis(10)),
            }
        };
        join_writer(writer)?;
        let stdout = join_reader(stdout_reader, "stdout")?;
        let stderr = join_reader(stderr_reader, "stderr")?;
        if !status.success() {
            return Err(PluginError::Provider(format!(
                "configured provider exited with {status}: {}",
                bounded_text(&stderr)
            )));
        }
        let response: ProviderResponse = serde_json::from_slice(&stdout).map_err(|error| {
            PluginError::MalformedProvider(format!("response is not valid bounded JSON: {error}"))
        })?;
        validate_response(&response, &self.metadata, images)?;
        Ok(response.results)
    }
}

fn join_writer(handle: thread::JoinHandle<std::io::Result<()>>) -> Result<(), PluginError> {
    match handle.join() {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) if matches!(error.kind(), std::io::ErrorKind::BrokenPipe) => Ok(()),
        Ok(Err(error)) => Err(PluginError::Io(error)),
        Err(_) => Err(PluginError::Provider(
            "provider request writer panicked".into(),
        )),
    }
}

fn join_reader(
    handle: thread::JoinHandle<std::io::Result<Vec<u8>>>,
    stream: &str,
) -> Result<Vec<u8>, PluginError> {
    match handle.join() {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(error)) => Err(PluginError::Provider(format!(
            "provider {stream} read failed: {error}"
        ))),
        Err(_) => Err(PluginError::Provider(format!(
            "provider {stream} reader panicked"
        ))),
    }
}

fn read_limited(mut reader: impl Read, limit: usize) -> std::io::Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut buffer = [0; 16 * 1024];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        if output.len().saturating_add(count) > limit {
            return Err(std::io::Error::other(format!(
                "stream exceeded {limit} bytes"
            )));
        }
        output.extend_from_slice(&buffer[..count]);
    }
    Ok(output)
}

fn bounded_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .trim()
        .chars()
        .take(2_000)
        .collect()
}

fn validate_response(
    response: &ProviderResponse,
    expected_provider: &ProviderMetadata,
    images: &[PreparedImage],
) -> Result<(), PluginError> {
    if response.protocol != PROVIDER_PROTOCOL {
        return Err(PluginError::MalformedProvider(format!(
            "unsupported protocol {:?}",
            response.protocol
        )));
    }
    if response.provider.name != expected_provider.name
        || response.provider.version != expected_provider.version
    {
        return Err(PluginError::MalformedProvider(
            "provider response identity does not match configured identity".into(),
        ));
    }
    let expected = images
        .iter()
        .map(|image| image.input.input_id.as_str())
        .collect::<BTreeSet<_>>();
    let actual = response
        .results
        .iter()
        .map(|result| result.input_id.as_str())
        .collect::<BTreeSet<_>>();
    if actual.len() != response.results.len() || actual != expected {
        return Err(PluginError::MalformedProvider(
            "provider must return exactly one unique result for every input".into(),
        ));
    }
    Ok(())
}

struct DeterministicTestProvider {
    metadata: ProviderMetadata,
}

impl DeterministicTestProvider {
    fn new() -> Self {
        Self {
            metadata: ProviderMetadata {
                kind: "deterministic-test".into(),
                name: "martyrdom-deterministic-test-provider".into(),
                version: "1".into(),
                executable_sha256: None,
            },
        }
    }
}

impl DetectionProvider for DeterministicTestProvider {
    fn metadata(&self) -> &ProviderMetadata {
        &self.metadata
    }

    fn detect_batch(
        &mut self,
        model: &VerifiedModel,
        images: &[PreparedImage],
        cancelled: Arc<AtomicBool>,
        _timeout: Duration,
    ) -> Result<Vec<ProviderImageResult>, PluginError> {
        let label = model
            .spec
            .labels
            .first()
            .cloned()
            .unwrap_or_else(|| "deterministic-test-object".into());
        images
            .iter()
            .map(|image| {
                check_cancelled(&cancelled)?;
                let first = image.rgb.first().copied().unwrap_or_default();
                let detections = if first % 2 == 0 {
                    vec![Detection {
                        label: label.clone(),
                        confidence: 0.875,
                        bounding_box: crate::model::BoundingBox {
                            x: 0.125,
                            y: 0.25,
                            width: 0.5,
                            height: 0.5,
                        },
                        classifier_id: Some("deterministic-even-first-byte".into()),
                    }]
                } else {
                    Vec::new()
                };
                Ok(ProviderImageResult {
                    input_id: image.input.input_id.clone(),
                    detections,
                })
            })
            .collect()
    }
}

pub fn results_by_input(results: Vec<ProviderImageResult>) -> BTreeMap<String, Vec<Detection>> {
    results
        .into_iter()
        .map(|result| (result.input_id, result.detections))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use tempfile::NamedTempFile;

    use super::*;

    #[test]
    fn hashes_local_files_with_the_standard_digest() {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(b"abc").unwrap();
        let digest = sha256_file(file.path(), 10, "fixture", &AtomicBool::new(false)).unwrap();
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
