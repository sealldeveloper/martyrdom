use std::{
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::Duration,
};

use image::{ColorType, ImageFormat};
use postmortem_object_detection::{
    BoundingBox, Detection, DetectionEngine, DetectionProvider, InputMessage, ModelSpec,
    ParseConfig, PluginError, PreparedImage, ProviderImageResult, ProviderMetadata, VerifiedModel,
    sha256_file,
};
use serde_json::{Map, json};
use tempfile::{NamedTempFile, TempDir};

const TEST_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn config(extra: serde_json::Value) -> ParseConfig {
    let mut value = json!({
        "enabled": true,
        "provider": {"kind":"deterministic-test", "allowTestProvider":true},
        "model": {
            "id":"fixture.detector",
            "version":"2026.1",
            "sha256":TEST_HASH,
            "capabilities":["object-detection", "normalized-bounding-boxes"],
            "labels":["fixture-object"]
        }
    });
    if let (Some(target), Some(source)) = (value.as_object_mut(), extra.as_object()) {
        target.extend(source.clone());
    }
    ParseConfig::from_json(&value).unwrap()
}

fn image_file(width: u32, height: u32, first: u8) -> (TempDir, std::path::PathBuf) {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("fixture.png");
    let mut pixels = vec![4u8; width as usize * height as usize * 3];
    pixels[0] = first;
    image::save_buffer_with_format(
        &path,
        &pixels,
        width,
        height,
        ColorType::Rgb8,
        ImageFormat::Png,
    )
    .unwrap();
    (directory, path)
}

fn input(path: std::path::PathBuf, id: &str) -> InputMessage {
    InputMessage {
        input_id: id.into(),
        object_id: Some(json!(42)),
        staged_path: path,
        companions: Vec::new(),
        metadata: Map::from_iter([("source_path".into(), json!("Pictures/evidence.png"))]),
    }
}

#[test]
fn disabled_by_default_requires_explicit_analyst_action() {
    let error = ParseConfig::from_json(&json!({})).unwrap_err();
    assert!(matches!(error, PluginError::Disabled));
    assert_eq!(error.code(), "DISABLED");
}

#[test]
fn model_capabilities_are_explicit_and_required() {
    let error = ParseConfig::from_json(&json!({
        "enabled":true,
        "provider":{"kind":"deterministic-test", "allowTestProvider":true},
        "model":{
            "id":"fixture", "version":"1", "sha256":TEST_HASH,
            "capabilities":["object-detection"]
        }
    }))
    .unwrap_err();
    assert!(error.to_string().contains("normalized-bounding-boxes"));
}

#[test]
fn deterministic_provider_emits_normalized_detection_with_full_provenance() {
    let (_directory, path) = image_file(20, 10, 2);
    let parsed = config(json!({}));
    let mut engine = DetectionEngine::new(parsed, Arc::new(AtomicBool::new(false))).unwrap();
    let outcomes = engine.process_batch(
        vec![input(path, "image-1")],
        Arc::new(AtomicBool::new(false)),
    );
    assert_eq!(outcomes.len(), 1);
    let outcome = &outcomes[0];
    assert!(outcome.error.is_none());
    assert_eq!(outcome.stats.detections, 1);
    assert_eq!(outcome.artifacts.len(), 1);
    let artifact = &outcome.artifacts[0];
    assert_eq!(artifact.artifact_type, "media.object.detection");
    assert_eq!(artifact.attributes["label"], "fixture-object");
    assert_eq!(artifact.attributes["bounding_box"]["x"], 0.125);
    assert_eq!(
        artifact.attributes["bounding_box"]["original_pixels"]["width"],
        10
    );
    assert_eq!(artifact.provenance.source, "Pictures/evidence.png");
    assert_eq!(artifact.provenance.model_sha256, TEST_HASH);
    assert!(!artifact.provenance.model_hash_verified);
    assert_eq!(artifact.provenance.provider_kind, "deterministic-test");
    assert!(!artifact.provenance.orientation_applied);
}

#[test]
fn image_is_aspect_resized_before_inference() {
    let (_directory, path) = image_file(80, 40, 2);
    let parsed = config(json!({"maxInferenceDimension":32}));
    let mut engine = DetectionEngine::new(parsed, Arc::new(AtomicBool::new(false))).unwrap();
    let outcome = engine
        .process_batch(
            vec![input(path, "resized")],
            Arc::new(AtomicBool::new(false)),
        )
        .remove(0);
    assert!(outcome.stats.resized);
    assert_eq!(
        outcome.artifacts[0].provenance.inference_dimensions.width,
        32
    );
    assert_eq!(
        outcome.artifacts[0].provenance.inference_dimensions.height,
        16
    );
    assert_eq!(
        outcome.artifacts[0].provenance.resize_method,
        "triangle-preserve-aspect"
    );
}

#[test]
fn decompression_bomb_dimensions_are_rejected_before_decode() {
    let (_directory, path) = image_file(20, 20, 2);
    let parsed = config(json!({"maxPixels":100}));
    let mut engine = DetectionEngine::new(parsed, Arc::new(AtomicBool::new(false))).unwrap();
    let outcome = engine
        .process_batch(vec![input(path, "large")], Arc::new(AtomicBool::new(false)))
        .remove(0);
    assert_eq!(outcome.error.unwrap().code, "PIXEL_LIMIT");
}

#[test]
fn cancellation_is_checked_before_image_io() {
    let (_directory, path) = image_file(2, 2, 2);
    let parsed = config(json!({}));
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut engine = DetectionEngine::new(parsed, Arc::new(AtomicBool::new(false))).unwrap();
    let outcome = engine
        .process_batch(vec![input(path, "cancelled")], cancelled)
        .remove(0);
    assert_eq!(outcome.error.unwrap().code, "CANCELLED");
}

struct RecordingProvider {
    metadata: ProviderMetadata,
    calls: Arc<Mutex<Vec<usize>>>,
    invalid_box: bool,
}

impl DetectionProvider for RecordingProvider {
    fn metadata(&self) -> &ProviderMetadata {
        &self.metadata
    }

    fn detect_batch(
        &mut self,
        _model: &VerifiedModel,
        images: &[PreparedImage],
        _cancelled: Arc<AtomicBool>,
        _timeout: Duration,
    ) -> Result<Vec<ProviderImageResult>, PluginError> {
        self.calls.lock().unwrap().push(images.len());
        Ok(images
            .iter()
            .map(|image| ProviderImageResult {
                input_id: image.input.input_id.clone(),
                detections: vec![Detection {
                    label: "fixture-object".into(),
                    confidence: 0.9,
                    bounding_box: if self.invalid_box {
                        BoundingBox {
                            x: 0.8,
                            y: 0.0,
                            width: 0.5,
                            height: 0.5,
                        }
                    } else {
                        BoundingBox {
                            x: 0.0,
                            y: 0.0,
                            width: 1.0,
                            height: 1.0,
                        }
                    },
                    classifier_id: None,
                }],
            })
            .collect())
    }
}

fn injected_engine(
    parsed: ParseConfig,
    calls: Arc<Mutex<Vec<usize>>>,
    invalid_box: bool,
) -> DetectionEngine {
    let model = VerifiedModel {
        spec: ModelSpec {
            id: "fixture.detector".into(),
            version: "2026.1".into(),
            sha256: TEST_HASH.into(),
            path: None,
            capabilities: vec![
                "object-detection".into(),
                "normalized-bounding-boxes".into(),
            ],
            labels: vec!["fixture-object".into()],
        },
        hash_verified: true,
    };
    DetectionEngine::from_parts(
        parsed,
        model,
        Box::new(RecordingProvider {
            metadata: ProviderMetadata {
                kind: "test".into(),
                name: "recording".into(),
                version: "1".into(),
                executable_sha256: None,
            },
            calls,
            invalid_box,
        }),
    )
}

#[test]
fn batches_multiple_images_in_one_provider_call() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let parsed = config(json!({"batchSize":4}));
    let mut engine = injected_engine(parsed, calls.clone(), false);
    let mut directories = Vec::new();
    let mut inputs = Vec::new();
    for index in 0..3 {
        let (directory, path) = image_file(4, 4, 2);
        directories.push(directory);
        inputs.push(input(path, &format!("image-{index}")));
    }
    let outcomes = engine.process_batch(inputs, Arc::new(AtomicBool::new(false)));
    assert_eq!(outcomes.len(), 3);
    assert_eq!(*calls.lock().unwrap(), vec![3]);
    assert!(outcomes.iter().all(|outcome| outcome.error.is_none()));
}

#[test]
fn duplicate_batch_ids_fail_before_provider_inference() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let parsed = config(json!({"batchSize":4}));
    let mut engine = injected_engine(parsed, calls.clone(), false);
    let (first_directory, first_path) = image_file(4, 4, 2);
    let (second_directory, second_path) = image_file(4, 4, 2);
    let _keep_alive = (first_directory, second_directory);
    let outcomes = engine.process_batch(
        vec![
            input(first_path, "duplicate"),
            input(second_path, "duplicate"),
        ],
        Arc::new(AtomicBool::new(false)),
    );
    assert_eq!(outcomes.len(), 1);
    assert_eq!(
        outcomes[0].error.as_ref().unwrap().code,
        "UNSUPPORTED_INPUT"
    );
    assert!(calls.lock().unwrap().is_empty());
}

#[test]
fn invalid_provider_boxes_fail_closed() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let parsed = config(json!({}));
    let mut engine = injected_engine(parsed, calls, true);
    let (_directory, path) = image_file(4, 4, 2);
    let outcome = engine
        .process_batch(
            vec![input(path, "bad-box")],
            Arc::new(AtomicBool::new(false)),
        )
        .remove(0);
    assert_eq!(outcome.error.unwrap().code, "MALFORMED_PROVIDER_RESPONSE");
}

#[cfg(unix)]
#[test]
fn command_provider_verifies_files_and_uses_the_local_contract() {
    use std::{fs, os::unix::fs::PermissionsExt};

    let directory = TempDir::new().unwrap();
    let model_path = directory.path().join("model.bin");
    fs::write(&model_path, b"local model bytes").unwrap();
    let provider_path = directory.path().join("provider.sh");
    fs::write(
        &provider_path,
        concat!(
            "#!/bin/sh\n",
            "/bin/cat >/dev/null\n",
            "printf '%s\\n' '{\"protocol\":\"postmortem.object-detection-provider/v1\",",
            "\"provider\":{\"name\":\"fixture-local\",\"version\":\"1\"},",
            "\"results\":[{\"inputId\":\"image-command\",\"detections\":[{",
            "\"label\":\"fixture-object\",\"confidence\":0.75,",
            "\"boundingBox\":{\"x\":0.0,\"y\":0.0,\"width\":1.0,\"height\":1.0}}]}]}'\n"
        ),
    )
    .unwrap();
    let mut permissions = fs::metadata(&provider_path).unwrap().permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(&provider_path, permissions).unwrap();
    let model_hash = sha256_file(&model_path, 1024, "model", &AtomicBool::new(false)).unwrap();
    let provider_hash = sha256_file(
        &provider_path,
        1024 * 1024,
        "provider",
        &AtomicBool::new(false),
    )
    .unwrap();
    let parsed = ParseConfig::from_json(&json!({
        "enabled":true,
        "provider":{
            "kind":"command", "name":"fixture-local", "version":"1",
            "executable":provider_path, "executableSha256":provider_hash
        },
        "model":{
            "id":"fixture", "version":"1", "sha256":model_hash,
            "path":model_path,
            "capabilities":["object-detection", "normalized-bounding-boxes"],
            "labels":["fixture-object"]
        }
    }))
    .unwrap();
    let mut engine = DetectionEngine::new(parsed, Arc::new(AtomicBool::new(false))).unwrap();
    let (_image_directory, image_path) = image_file(4, 4, 2);
    let outcome = engine
        .process_batch(
            vec![input(image_path, "image-command")],
            Arc::new(AtomicBool::new(false)),
        )
        .remove(0);
    assert!(outcome.error.is_none(), "{:?}", outcome.error);
    assert_eq!(outcome.artifacts.len(), 1);
    assert!(outcome.artifacts[0].provenance.model_hash_verified);
    assert_eq!(
        outcome.artifacts[0].provenance.provider_name,
        "fixture-local"
    );
    assert!(
        outcome.artifacts[0]
            .provenance
            .provider_executable_sha256
            .is_some()
    );
}

#[test]
fn command_provider_requires_local_absolute_paths_and_hashes() {
    let file = NamedTempFile::new().unwrap();
    let error = ParseConfig::from_json(&json!({
        "enabled":true,
        "provider":{
            "kind":"command", "name":"fixture", "version":"1",
            "executable":"relative/provider", "executableSha256":TEST_HASH
        },
        "model":{
            "id":"fixture", "version":"1", "sha256":TEST_HASH,
            "path":file.path(),
            "capabilities":["object-detection", "normalized-bounding-boxes"]
        }
    }))
    .unwrap_err();
    assert!(error.to_string().contains("absolute local path"));
}
