use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::AtomicBool},
};

use serde_json::{Map, Value, json};

use crate::{
    image_input::prepare_image,
    model::{
        Artifact, BoundingBox, Detection, Dimensions, InputMessage, PLUGIN_ID, PLUGIN_VERSION,
        ParseConfig, ParseStats, PluginError, Provenance, ProviderMetadata, VerifiedModel, Warning,
    },
    provider::{DetectionProvider, build_runtime, results_by_input},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutcomeError {
    pub code: String,
    pub message: String,
    pub recoverable: bool,
}

impl From<&PluginError> for OutcomeError {
    fn from(error: &PluginError) -> Self {
        Self {
            code: error.code().into(),
            message: error.to_string(),
            recoverable: error.recoverable(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct InputOutcome {
    pub input_id: String,
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub stats: ParseStats,
    pub error: Option<OutcomeError>,
}

impl InputOutcome {
    fn failed(input_id: String, error: &PluginError) -> Self {
        Self {
            input_id,
            artifacts: Vec::new(),
            warnings: Vec::new(),
            stats: ParseStats::default(),
            error: Some(error.into()),
        }
    }
}

pub struct DetectionEngine {
    config: ParseConfig,
    model: VerifiedModel,
    model_sha256_lower: String,
    allowed_labels: BTreeSet<String>,
    provider: Box<dyn DetectionProvider>,
}

impl DetectionEngine {
    pub fn new(config: ParseConfig, cancelled: Arc<AtomicBool>) -> Result<Self, PluginError> {
        let (model, provider) = build_runtime(&config, cancelled)?;
        Ok(Self::from_parts(config, model, provider))
    }

    pub fn from_parts(
        config: ParseConfig,
        model: VerifiedModel,
        provider: Box<dyn DetectionProvider>,
    ) -> Self {
        let model_sha256_lower = model.spec.sha256.to_ascii_lowercase();
        let allowed_labels = model.spec.labels.iter().cloned().collect();
        Self {
            config,
            model,
            model_sha256_lower,
            allowed_labels,
            provider,
        }
    }

    pub fn batch_size(&self) -> usize {
        self.config.batch_size
    }

    pub fn process_batch(
        &mut self,
        inputs: Vec<InputMessage>,
        cancelled: Arc<AtomicBool>,
    ) -> Vec<InputOutcome> {
        let duplicate_ids = {
            let mut counts = BTreeMap::new();
            for input in &inputs {
                *counts.entry(input.input_id.as_str()).or_insert(0usize) += 1;
            }
            counts
                .into_iter()
                .filter_map(|(input_id, count)| (count > 1).then_some(input_id.to_owned()))
                .collect::<BTreeSet<_>>()
        };
        let mut outcomes = BTreeMap::new();
        let mut seen = BTreeSet::new();
        let mut prepared = Vec::new();
        for input in inputs {
            let input_id = input.input_id.clone();
            seen.insert(input_id.clone());
            if duplicate_ids.contains(&input_id) {
                let error = PluginError::UnsupportedInput(
                    "input IDs must be unique within one inference batch".into(),
                );
                outcomes
                    .entry(input_id.clone())
                    .or_insert_with(|| InputOutcome::failed(input_id, &error));
                continue;
            }
            match prepare_image(&input, &self.config, &cancelled) {
                Ok(image) if image.rgb.len() as u64 <= self.config.max_batch_rgb_bytes => {
                    prepared.push(image)
                }
                Ok(image) => {
                    let error = PluginError::MemoryLimit {
                        actual: image.rgb.len() as u64,
                        limit: self.config.max_batch_rgb_bytes,
                    };
                    outcomes.insert(input_id.clone(), InputOutcome::failed(input_id, &error));
                }
                Err(error) => {
                    outcomes.insert(input_id.clone(), InputOutcome::failed(input_id, &error));
                }
            }
        }

        let mut start = 0;
        while start < prepared.len() {
            let mut end = start;
            let mut bytes = 0u64;
            while end < prepared.len() {
                let next = prepared[end].rgb.len() as u64;
                if end > start && bytes.saturating_add(next) > self.config.max_batch_rgb_bytes {
                    break;
                }
                bytes = bytes.saturating_add(next);
                end += 1;
            }
            self.process_prepared_chunk(&prepared[start..end], cancelled.clone(), &mut outcomes);
            start = end;
        }

        seen.into_iter()
            .filter_map(|input_id| outcomes.remove(&input_id))
            .collect()
    }

    fn process_prepared_chunk(
        &mut self,
        images: &[crate::model::PreparedImage],
        cancelled: Arc<AtomicBool>,
        outcomes: &mut BTreeMap<String, InputOutcome>,
    ) {
        let provider_metadata = self.provider.metadata().clone();
        let results = match self.provider.detect_batch(
            &self.model,
            images,
            cancelled,
            self.config.provider_timeout,
        ) {
            Ok(results) => results_by_input(results),
            Err(error) => {
                for image in images {
                    outcomes.insert(
                        image.input.input_id.clone(),
                        InputOutcome::failed(image.input.input_id.clone(), &error),
                    );
                }
                return;
            }
        };
        for image in images {
            let input_id = image.input.input_id.clone();
            let Some(detections) = results.get(&input_id) else {
                let error = PluginError::MalformedProvider(format!(
                    "provider omitted result for input {input_id:?}"
                ));
                outcomes.insert(input_id.clone(), InputOutcome::failed(input_id, &error));
                continue;
            };
            match self.build_outcome(image, detections, &provider_metadata) {
                Ok(outcome) => {
                    outcomes.insert(input_id, outcome);
                }
                Err(error) => {
                    outcomes.insert(input_id.clone(), InputOutcome::failed(input_id, &error));
                }
            }
        }
    }

    fn build_outcome(
        &self,
        image: &crate::model::PreparedImage,
        detections: &[Detection],
        provider: &ProviderMetadata,
    ) -> Result<InputOutcome, PluginError> {
        if detections.len() > self.config.max_detections_per_image {
            return Err(PluginError::MalformedProvider(format!(
                "provider returned {} detections, exceeding maxDetectionsPerImage={}",
                detections.len(),
                self.config.max_detections_per_image
            )));
        }
        let mut retained = Vec::new();
        for detection in detections {
            validate_detection(detection, &self.allowed_labels)?;
            if detection.confidence >= self.config.minimum_confidence {
                retained.push(detection);
            }
        }
        retained.sort_by(|left, right| {
            right
                .confidence
                .total_cmp(&left.confidence)
                .then_with(|| left.label.cmp(&right.label))
                .then_with(|| left.bounding_box.x.total_cmp(&right.bounding_box.x))
        });
        let model_json = json!({
            "id": self.model.spec.id,
            "version": self.model.spec.version,
            "sha256": self.model_sha256_lower,
            "hash_verified": self.model.hash_verified,
            "capabilities": self.model.spec.capabilities,
        });
        let provider_json = json!(provider);
        let artifacts = retained
            .into_iter()
            .map(|detection| self.artifact(image, detection, provider, &model_json, &provider_json))
            .collect::<Vec<_>>();
        Ok(InputOutcome {
            input_id: image.input.input_id.clone(),
            warnings: Vec::new(),
            stats: ParseStats {
                artifacts: artifacts.len() as u64,
                warnings: 0,
                bytes_read: image.bytes_read,
                detections: artifacts.len() as u64,
                resized: image.original != image.inference,
            },
            artifacts,
            error: None,
        })
    }

    fn artifact(
        &self,
        image: &crate::model::PreparedImage,
        detection: &Detection,
        provider: &ProviderMetadata,
        model_json: &Value,
        provider_json: &Value,
    ) -> Artifact {
        let mut attributes = Map::new();
        attributes.insert("source_path".into(), Value::String(image.source.clone()));
        if let Some(object_id) = &image.input.object_id {
            attributes.insert("source_object_id".into(), object_id.clone());
        }
        attributes.insert("label".into(), Value::String(detection.label.clone()));
        attributes.insert("confidence".into(), json!(detection.confidence));
        attributes.insert(
            "bounding_box".into(),
            bounding_box_value(&detection.bounding_box, image.original),
        );
        attributes.insert("original_width_px".into(), json!(image.original.width));
        attributes.insert("original_height_px".into(), json!(image.original.height));
        attributes.insert("inference_width_px".into(), json!(image.inference.width));
        attributes.insert("inference_height_px".into(), json!(image.inference.height));
        attributes.insert("model".into(), model_json.clone());
        attributes.insert("provider".into(), provider_json.clone());
        if let Some(classifier_id) = &detection.classifier_id {
            attributes.insert("classifier_id".into(), Value::String(classifier_id.clone()));
        }
        Artifact {
            artifact_type: "media.object.detection".into(),
            category: "objects_detected".into(),
            timestamp: None,
            attributes,
            provenance: Provenance {
                source: image.source.clone(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                model_id: self.model.spec.id.clone(),
                model_version: self.model.spec.version.clone(),
                model_sha256: self.model_sha256_lower.clone(),
                model_hash_verified: self.model.hash_verified,
                provider_name: provider.name.clone(),
                provider_version: provider.version.clone(),
                provider_kind: provider.kind.clone(),
                provider_executable_sha256: provider.executable_sha256.clone(),
                coordinate_space: "normalized-top-left".into(),
                original_dimensions: image.original,
                inference_dimensions: image.inference,
                resize_method: if image.original == image.inference {
                    "none".into()
                } else {
                    "triangle-preserve-aspect".into()
                },
                orientation_applied: false,
            },
            sensitivity: "private".into(),
        }
    }
}

fn validate_detection(
    detection: &Detection,
    allowed_labels: &BTreeSet<String>,
) -> Result<(), PluginError> {
    if detection.label.trim() != detection.label
        || detection.label.is_empty()
        || detection.label.len() > 128
        || detection.label.chars().any(char::is_control)
    {
        return Err(PluginError::MalformedProvider(
            "detection label is empty, too long, or contains control characters".into(),
        ));
    }
    if !allowed_labels.is_empty() && !allowed_labels.contains(&detection.label) {
        return Err(PluginError::MalformedProvider(format!(
            "detection label {:?} is not declared by the configured model",
            detection.label
        )));
    }
    if !detection.confidence.is_finite() || !(0.0..=1.0).contains(&detection.confidence) {
        return Err(PluginError::MalformedProvider(
            "detection confidence must be finite and between 0 and 1".into(),
        ));
    }
    validate_bounding_box(&detection.bounding_box)?;
    if detection.classifier_id.as_ref().is_some_and(|value| {
        value.is_empty() || value.len() > 160 || value.chars().any(char::is_control)
    }) {
        return Err(PluginError::MalformedProvider(
            "classifierId is empty, too long, or contains control characters".into(),
        ));
    }
    Ok(())
}

fn validate_bounding_box(bbox: &BoundingBox) -> Result<(), PluginError> {
    let values = [bbox.x, bbox.y, bbox.width, bbox.height];
    if values.iter().any(|value| !value.is_finite())
        || bbox.x < 0.0
        || bbox.y < 0.0
        || bbox.width <= 0.0
        || bbox.height <= 0.0
        || bbox.x + bbox.width > 1.000_001
        || bbox.y + bbox.height > 1.000_001
    {
        return Err(PluginError::MalformedProvider(
            "bounding box must be a finite positive normalized rectangle within the image".into(),
        ));
    }
    Ok(())
}

fn bounding_box_value(bbox: &BoundingBox, dimensions: Dimensions) -> Value {
    json!({
        "x": bbox.x,
        "y": bbox.y,
        "width": bbox.width,
        "height": bbox.height,
        "coordinate_space": "normalized-top-left",
        "original_pixels": {
            "left": (bbox.x * dimensions.width as f32).round() as u32,
            "top": (bbox.y * dimensions.height as f32).round() as u32,
            "width": (bbox.width * dimensions.width as f32).round() as u32,
            "height": (bbox.height * dimensions.height as f32).round() as u32,
        }
    })
}
