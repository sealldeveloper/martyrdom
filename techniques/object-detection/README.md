# Object Detection technique

`postmortem-object-detection` is an isolated `postmortem.plugin/v1` image-object detection worker. It is provider-neutral, local-only, and **disabled unless an analyst explicitly supplies `enabled: true`, a local provider, and exact model metadata**. It never downloads a model, opens a network connection, executes evidence, or writes into evidence.

## Autopsy behavior reproduced

Autopsy 4.23 documents Object Detection as an experimental ingest module that:

- uses user-provided OpenCV XML classifiers;
- does not create or train classifiers;
- warns when classifiers are missing;
- examines images during ingest; and
- places matching files under **Objects Detected**, grouped by the classifier that matched.

Postmortem preserves that forensic workflow without coupling the result schema to OpenCV cascade XML. Each accepted detection is a `media.object.detection` artifact whose `label`/`classifier_id` fields can drive the equivalent grouped result tree.

Official baseline: <https://sleuthkit.org/autopsy/docs/user-docs/4.23.0/object_detection_page.html>

## Deliberate safety defaults

- The start configuration defaults to disabled. An empty configuration produces `DISABLED` and no `ready` frame.
- The manifest declares `network: false`; this crate has no HTTP/network dependency or model-download path.
- Production inference requires an explicitly configured **absolute local executable**, an explicitly configured **absolute local model path**, and expected SHA-256 values for both.
- Both files are hashed before the worker becomes ready. A mismatch fails closed.
- The provider is launched directly, never through a shell. Its environment is cleared and receives `POSTMORTEM_NETWORK_POLICY=deny` as a contract marker.
- The coordinator/packager must additionally deny network access at the OS sandbox boundary. A child process cannot prove its own network isolation.
- The deterministic provider exists only for repeatable tests and requires the conspicuous `allowTestProvider: true` setting. Its artifacts record `modelHashVerified: false` and must not be treated as analytical evidence.

## Image processing bounds

Supported decoders are JPEG, PNG, GIF (first frame), BMP, TIFF, and WebP. Selection uses MIME/extension for scheduling, but the worker identifies the actual decoder from file bytes.

Before inference the worker:

1. verifies a regular staged file and a bounded compressed size;
2. reads it in cancellable chunks;
3. reads dimensions before full pixel decode;
4. rejects zero, extreme-edge, or over-budget dimensions;
5. decodes one image with a hard pixel budget;
6. applies a bounded, aspect-preserving triangle resize; and
7. retains only RGB8 inference data under a separate batch-memory budget.

Defaults and hard ceilings:

| Bound | Default | Hard ceiling |
|---|---:|---:|
| Compressed input | 64 MiB | 256 MiB |
| Model file | 1 GiB | 4 GiB |
| Decoded pixels | 25 million | 100 million |
| Inference edge | 1024 px | 4096 px |
| Input count per batch | 4 | 16 |
| RGB bytes per provider batch | 64 MiB | 256 MiB |
| Detections per image | 100 | 1000 |
| Provider deadline | 60 s | 300 s |
| Provider stdout | 4 MiB | fixed |
| Provider stderr | 64 KiB | fixed |

Large configured batches are split again by actual RGB bytes. Cancellation is checked while hashing, reading, before/after decoding, between images, and while waiting on a provider; a cancelled or timed-out command provider is killed.

`image` decoder allocations and a native/provider runtime still need an OS-level process memory limit. The manifest requests 1024 MiB for that coordinator sandbox.

## Normalized evidence model

One artifact is emitted per retained detection. A no-match image completes successfully with zero artifacts, matching Autopsy's result behavior.

Each artifact contains:

- label, confidence, and optional classifier ID;
- a finite top-left-origin normalized bounding box (`x`, `y`, `width`, `height` in `[0,1]`);
- the corresponding rounded original-pixel rectangle;
- original and inference dimensions;
- model ID, version, capabilities, SHA-256, and whether that hash was verified from a local file;
- provider kind, name, version, and verified executable SHA-256 where applicable;
- parser/version/source provenance; and
- resize method and the explicit fact that EXIF orientation was not applied.

Provider output fails closed if it has unknown/missing input IDs, duplicate results, undeclared labels, non-finite values, out-of-image boxes, excessive detections, or an identity/protocol mismatch. Detections below `minimumConfidence` are valid but are not retained.

## Local command-provider contract

The worker sends one bounded JSON document on stdin, then closes stdin:

```json
{
  "protocol": "postmortem.object-detection-provider/v1",
  "model": {
    "id": "org.example.detector",
    "version": "2026.04",
    "sha256": "<64 hex characters>",
    "path": "/opt/postmortem/models/detector.onnx",
    "capabilities": ["object-detection", "normalized-bounding-boxes"],
    "labels": ["vehicle", "person"]
  },
  "images": [{
    "inputId": "file-42",
    "width": 1024,
    "height": 683,
    "pixelFormat": "rgb8",
    "rgbBase64": "..."
  }]
}
```

The executable must return one bounded JSON document on stdout:

```json
{
  "protocol": "postmortem.object-detection-provider/v1",
  "provider": {"name": "onnx-local", "version": "1.2.0"},
  "results": [{
    "inputId": "file-42",
    "detections": [{
      "label": "vehicle",
      "confidence": 0.94,
      "boundingBox": {"x": 0.1, "y": 0.2, "width": 0.5, "height": 0.4},
      "classifierId": "vehicles-v3"
    }]
  }]
}
```

Exactly one result is required for every input, including images with no detections.

### Worker start example

```json
{
  "type": "start",
  "protocol": "postmortem.plugin/v1",
  "run_id": "objects-2026-04-01",
  "config": {
    "enabled": true,
    "provider": {
      "kind": "command",
      "name": "onnx-local",
      "version": "1.2.0",
      "executable": "/opt/postmortem/providers/onnx-local",
      "executableSha256": "<provider executable SHA-256>",
      "args": []
    },
    "model": {
      "id": "org.example.detector",
      "version": "2026.04",
      "sha256": "<model SHA-256>",
      "path": "/opt/postmortem/models/detector.onnx",
      "capabilities": ["object-detection", "normalized-bounding-boxes"],
      "labels": ["vehicle", "person"]
    },
    "minimumConfidence": 0.5
  }
}
```

## Current integration gaps

- No native OpenCV, ONNX Runtime, TensorFlow Lite, Core ML, DirectML, or CUDA provider is bundled. A deployment must supply and independently review a local provider executable.
- OpenCV cascade XML compatibility is possible through that provider contract but is not implemented in this crate.
- EXIF orientation is deliberately not applied yet; bounding boxes describe the raw decoded pixel matrix and record this in provenance.
- Animated formats use one decoded frame; multi-frame sampling belongs in a separate media-analysis boundary.
- HEIC/HEIF/AVIF and camera RAW decoding are not enabled because the selected pure-Rust decoder set does not provide dependable bounded support for them.
- The API technique catalog, analyst UI, OS sandbox, durable model registry, model-license display, and result-tree grouping still need integration outside this isolated directory.
- Model quality, bias, false-positive rates, label semantics, and fitness for forensic use are properties of the supplied model and must be documented/validated by the deployment. A detection is an analysis result, not proof of an object's real-world presence.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --doc
cargo build --release --all-targets
python3 - <<'PY'
import json, jsonschema
schema = json.load(open('../manifest.schema.json'))
manifest = json.load(open('technique.json'))
jsonschema.Draft202012Validator(schema).validate(manifest)
print('manifest valid')
PY
```
