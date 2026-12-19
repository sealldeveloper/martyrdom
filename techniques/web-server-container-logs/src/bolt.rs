//! Pure-Rust read-only BoltDB / bbolt parser for `containerd` `meta.db`.
//!
//! Validates dual meta pages (`0xED0CDAED` magic, version 2, FNV-1a checksum, higher `txid`),
//! traverses branch (`0x01`) and leaf (`0x02`) pages (including inline sub-buckets) with
//! visited-page cycle detection and bounded depth/record limits, and extracts containerd
//! `v1/<namespace>/{containers,images,snapshots,leases}` metadata into `server.container_record`.

use crate::{
    Artifact, ArtifactSink, ParseStats, PluginError, build_provenance, check_cancelled, opt_str,
    sanitize_bounded, time,
};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    sync::atomic::AtomicBool,
};

pub const BOLT_MAGIC: u32 = 0xED0C_DAED;
pub const BOLT_VERSION: u32 = 2;

pub const FLAG_BRANCH: u16 = 0x01;
pub const FLAG_LEAF: u16 = 0x02;
pub const FLAG_META: u16 = 0x04;
pub const LEAF_FLAG_BUCKET: u32 = 0x01;

const PAGE_HEADER_SIZE: usize = 16;
const META_PAYLOAD_SIZE: usize = 64;
const BRANCH_ELEM_SIZE: usize = 16;
const LEAF_ELEM_SIZE: usize = 16;
const BUCKET_HEADER_SIZE: usize = 16;

const MIN_PAGE_SIZE: usize = 512;
const MAX_PAGE_SIZE: usize = 65_536;
const MAX_BTREE_DEPTH: usize = 32;
const MAX_BUCKET_DEPTH: usize = 16;
const MAX_PAGES_VISITED: usize = 65_536;
const MAX_ENTRIES_PER_BUCKET: usize = 100_000;
const MAX_LABELS: usize = 128;

#[derive(Debug, Clone, Copy)]
pub struct BoltMeta {
    pub page_size: usize,
    pub root_pgid: u64,
    pub high_water_pgid: u64,
    pub txid: u64,
    pub checksum_valid: bool,
}

#[derive(Debug, Clone)]
enum BucketValue<'a> {
    Bytes(&'a [u8]),
    OutOfLineBucket { root: u64 },
    InlineBucket { page_bytes: &'a [u8] },
}

struct BoltDb<'a> {
    data: &'a [u8],
    meta: BoltMeta,
    pages_visited: usize,
    warnings: u64,
}

/// Parse a containerd `meta.db` BoltDB image and emit `server.container_record` artifacts.
#[allow(clippy::too_many_arguments)]
pub fn parse_containerd_meta_db(
    data: &[u8],
    max_records: usize,
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let meta = select_active_meta(data)?;
    let mut db = BoltDb {
        data,
        meta,
        pages_visited: 0,
        warnings: 0,
    };

    let mut stats = ParseStats {
        bytes_read: data.len() as u64,
        ..Default::default()
    };

    let root_entries = db.read_bucket_out_of_line(meta.root_pgid, 0, cancelled)?;
    // Locate `v1` top-level bucket (containerd metadata schema v1).
    let mut found_v1 = false;
    for (k, v) in root_entries {
        check_cancelled(cancelled)?;
        if k == b"v1" {
            found_v1 = true;
            let ns_entries = db.read_sub_bucket(v, 1, cancelled)?;
            for (ns_key, ns_val) in ns_entries {
                check_cancelled(cancelled)?;
                let namespace = sanitize_bounded(&String::from_utf8_lossy(&ns_key), 128);
                if namespace.is_empty() {
                    continue;
                }
                let ns_children = match ns_val {
                    BucketValue::OutOfLineBucket { .. } | BucketValue::InlineBucket { .. } => {
                        db.read_sub_bucket(ns_val, 2, cancelled)?
                    }
                    BucketValue::Bytes(_) => continue,
                };
                parse_namespace_bucket(
                    &mut db,
                    &namespace,
                    ns_children,
                    max_records,
                    source,
                    input_id,
                    sha256,
                    cancelled,
                    sink,
                    &mut stats,
                )?;
            }
        }
    }

    if !found_v1 {
        stats.warnings = stats.warnings.saturating_add(1);
    }
    stats.warnings = stats.warnings.saturating_add(db.warnings);
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn parse_namespace_bucket<'a>(
    db: &mut BoltDb<'a>,
    namespace: &str,
    ns_children: Vec<(&'a [u8], BucketValue<'a>)>,
    max_records: usize,
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let mut ns_labels: BTreeMap<String, String> = BTreeMap::new();
    let mut containers_val = None;
    let mut images_val = None;
    let mut snapshots_val = None;
    let mut leases_val = None;

    for (k, v) in ns_children {
        match k {
            b"labels" => {
                ns_labels = read_labels_bucket(db, v, 3, cancelled)?;
            }
            b"containers" => containers_val = Some(v),
            b"images" => images_val = Some(v),
            b"snapshots" => snapshots_val = Some(v),
            b"leases" => leases_val = Some(v),
            _ => {}
        }
    }

    // Emit namespace record when namespace has labels or no child buckets.
    let has_children = containers_val.is_some()
        || images_val.is_some()
        || snapshots_val.is_some()
        || leases_val.is_some();
    if !ns_labels.is_empty() || !has_children {
        emit_bolt_record(
            BoltRecord {
                record_type: "namespace",
                namespace,
                name: Some(namespace.to_owned()),
                container_id: None,
                image: None,
                container_runtime: None,
                digest: None,
                media_type: None,
                size: None,
                snapshotter: None,
                parent: None,
                created_at: None,
                updated_at: None,
                labels: ns_labels,
                bucket_path: format!("v1/{namespace}"),
            },
            db.meta,
            max_records,
            source,
            input_id,
            sha256,
            sink,
            stats,
        )?;
    }

    if let Some(cv) = containers_val {
        let entries = db.read_sub_bucket(cv, 3, cancelled)?;
        for (cid_bytes, val) in entries {
            check_cancelled(cancelled)?;
            let cid = sanitize_bounded(&String::from_utf8_lossy(cid_bytes), 256);
            if cid.is_empty() {
                continue;
            }
            let rec = parse_container_entry(db, namespace, &cid, val, cancelled)?;
            emit_bolt_record(rec, db.meta, max_records, source, input_id, sha256, sink, stats)?;
        }
    }

    if let Some(iv) = images_val {
        let entries = db.read_sub_bucket(iv, 3, cancelled)?;
        for (img_bytes, val) in entries {
            check_cancelled(cancelled)?;
            let img_name = sanitize_bounded(&String::from_utf8_lossy(img_bytes), 512);
            if img_name.is_empty() {
                continue;
            }
            let rec = parse_image_entry(db, namespace, &img_name, val, cancelled)?;
            emit_bolt_record(rec, db.meta, max_records, source, input_id, sha256, sink, stats)?;
        }
    }

    if let Some(sv) = snapshots_val {
        let snap_entries = db.read_sub_bucket(sv, 3, cancelled)?;
        for (snap_k, snap_v) in snap_entries {
            check_cancelled(cancelled)?;
            let key_str = sanitize_bounded(&String::from_utf8_lossy(snap_k), 256);
            if key_str.is_empty() {
                continue;
            }
            match snap_v {
                BucketValue::Bytes(raw) => {
                    let rec = parse_snapshot_leaf(namespace, None, &key_str, raw);
                    emit_bolt_record(
                        rec, db.meta, max_records, source, input_id, sha256, sink, stats,
                    )?;
                }
                BucketValue::OutOfLineBucket { .. } | BucketValue::InlineBucket { .. } => {
                    let children = db.read_sub_bucket(snap_v, 4, cancelled)?;
                    // Determine if this bucket is a snapshotter bucket (contains sub-buckets for snapshot keys)
                    // or directly a snapshot bucket (contains `name`/`parent`/`createdat`).
                    let looks_like_direct_snapshot = children.iter().any(|(ck, _)| {
                        matches!(*ck, b"name" | b"parent" | b"createdat" | b"updatedat")
                    });
                    if looks_like_direct_snapshot {
                        let rec = parse_snapshot_bucket(
                            db,
                            namespace,
                            None,
                            &key_str,
                            children,
                            cancelled,
                        )?;
                        emit_bolt_record(
                            rec, db.meta, max_records, source, input_id, sha256, sink, stats,
                        )?;
                    } else {
                        // Two-level containerd layout: `v1/<ns>/snapshots/<snapshotter>/<snapshot_key>`
                        let snapshotter = key_str;
                        for (sk, sv_inner) in children {
                            check_cancelled(cancelled)?;
                            let snap_name = sanitize_bounded(&String::from_utf8_lossy(sk), 256);
                            if snap_name.is_empty() {
                                continue;
                            }
                            let rec = match sv_inner {
                                BucketValue::Bytes(raw) => parse_snapshot_leaf(
                                    namespace,
                                    Some(&snapshotter),
                                    &snap_name,
                                    raw,
                                ),
                                BucketValue::OutOfLineBucket { .. }
                                | BucketValue::InlineBucket { .. } => {
                                    let grand = db.read_sub_bucket(sv_inner, 5, cancelled)?;
                                    parse_snapshot_bucket(
                                        db,
                                        namespace,
                                        Some(&snapshotter),
                                        &snap_name,
                                        grand,
                                        cancelled,
                                    )?
                                }
                            };
                            emit_bolt_record(
                                rec, db.meta, max_records, source, input_id, sha256, sink, stats,
                            )?;
                        }
                    }
                }
            }
        }
    }

    if let Some(lv) = leases_val {
        let lease_entries = db.read_sub_bucket(lv, 3, cancelled)?;
        for (lk, lv_inner) in lease_entries {
            check_cancelled(cancelled)?;
            let lease_id = sanitize_bounded(&String::from_utf8_lossy(lk), 256);
            if lease_id.is_empty() {
                continue;
            }
            let rec = parse_lease_entry(db, namespace, &lease_id, lv_inner, cancelled)?;
            emit_bolt_record(rec, db.meta, max_records, source, input_id, sha256, sink, stats)?;
        }
    }

    Ok(())
}

struct BoltRecord<'n> {
    record_type: &'static str,
    namespace: &'n str,
    name: Option<String>,
    container_id: Option<String>,
    image: Option<String>,
    container_runtime: Option<String>,
    digest: Option<String>,
    media_type: Option<String>,
    size: Option<u64>,
    snapshotter: Option<String>,
    parent: Option<String>,
    created_at: Option<String>,
    updated_at: Option<String>,
    labels: BTreeMap<String, String>,
    bucket_path: String,
}

#[allow(clippy::too_many_arguments)]
fn emit_bolt_record(
    rec: BoltRecord<'_>,
    meta: BoltMeta,
    max_records: usize,
    source: &str,
    input_id: &str,
    sha256: &str,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    if stats.artifacts as usize >= max_records {
        return Err(PluginError::RecordLimit(max_records));
    }

    let ts = rec.updated_at.clone().or_else(|| rec.created_at.clone());
    let mut attrs = Map::new();
    attrs.insert("runtime".into(), json!("containerd"));
    attrs.insert("record_type".into(), json!(rec.record_type));
    attrs.insert("namespace".into(), json!(rec.namespace));
    attrs.insert("container_id".into(), opt_str(rec.container_id.as_deref()));
    attrs.insert("name".into(), opt_str(rec.name.as_deref()));
    attrs.insert("image".into(), opt_str(rec.image.as_deref()));
    attrs.insert(
        "container_runtime".into(),
        opt_str(rec.container_runtime.as_deref()),
    );
    attrs.insert("digest".into(), opt_str(rec.digest.as_deref()));
    attrs.insert("media_type".into(), opt_str(rec.media_type.as_deref()));
    attrs.insert("size".into(), rec.size.map_or(Value::Null, |s| json!(s)));
    attrs.insert("snapshotter".into(), opt_str(rec.snapshotter.as_deref()));
    attrs.insert("parent".into(), opt_str(rec.parent.as_deref()));
    attrs.insert("created_at".into(), opt_str(rec.created_at.as_deref()));
    attrs.insert("updated_at".into(), opt_str(rec.updated_at.as_deref()));
    attrs.insert("labels".into(), json!(rec.labels));
    attrs.insert("bucket_path".into(), json!(rec.bucket_path));
    attrs.insert("bolt_txid".into(), json!(meta.txid));
    attrs.insert("bolt_page_size".into(), json!(meta.page_size));

    let artifact = Artifact {
        artifact_type: "server.container_record".into(),
        category: "system".into(),
        timestamp: ts,
        attributes: attrs,
        provenance: build_provenance(
            source,
            input_id,
            "parse_containerd_meta_db",
            sha256,
            Some(rec.bucket_path),
        ),
        sensitivity: "private".into(),
    };

    sink.artifact(artifact)?;
    stats.artifacts += 1;
    stats.container_records += 1;
    Ok(())
}

fn parse_container_entry<'a, 'n>(
    db: &mut BoltDb<'a>,
    namespace: &'n str,
    cid: &str,
    val: BucketValue<'a>,
    cancelled: &AtomicBool,
) -> Result<BoltRecord<'n>, PluginError> {
    let mut rec = BoltRecord {
        record_type: "container",
        namespace,
        name: Some(cid.to_owned()),
        container_id: Some(cid.to_owned()),
        image: None,
        container_runtime: None,
        digest: None,
        media_type: None,
        size: None,
        snapshotter: None,
        parent: None,
        created_at: None,
        updated_at: None,
        labels: BTreeMap::new(),
        bucket_path: format!("v1/{namespace}/containers/{cid}"),
    };

    match val {
        BucketValue::Bytes(raw) => {
            apply_blob_metadata(&mut rec, raw);
        }
        BucketValue::OutOfLineBucket { .. } | BucketValue::InlineBucket { .. } => {
            let fields = db.read_sub_bucket(val, 4, cancelled)?;
            for (fk, fv) in fields {
                match (fk, fv) {
                    (b"image", BucketValue::Bytes(b)) => {
                        rec.image = non_empty_utf8(b, 512);
                    }
                    (b"snapshotter", BucketValue::Bytes(b)) => {
                        rec.snapshotter = non_empty_utf8(b, 128);
                    }
                    (b"snapshotKey", BucketValue::Bytes(b)) => {
                        rec.parent = non_empty_utf8(b, 256);
                    }
                    (b"createdat", BucketValue::Bytes(b)) => {
                        rec.created_at = decode_bolt_timestamp(b);
                    }
                    (b"updatedat", BucketValue::Bytes(b)) => {
                        rec.updated_at = decode_bolt_timestamp(b);
                    }
                    (b"runtime", BucketValue::Bytes(b)) => {
                        rec.container_runtime =
                            non_empty_utf8(b, 256).or_else(|| extract_first_proto_string(b, 256));
                    }
                    (b"runtime", sub) => {
                        let rt_fields = db.read_sub_bucket(sub, 5, cancelled)?;
                        for (rk, rv) in rt_fields {
                            if rk == b"name" {
                                if let BucketValue::Bytes(b) = rv {
                                    rec.container_runtime = non_empty_utf8(b, 256);
                                }
                            }
                        }
                    }
                    (b"labels", sub) => {
                        rec.labels = read_labels_bucket(db, sub, 5, cancelled)?;
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(rec)
}

fn parse_image_entry<'a, 'n>(
    db: &mut BoltDb<'a>,
    namespace: &'n str,
    img_name: &str,
    val: BucketValue<'a>,
    cancelled: &AtomicBool,
) -> Result<BoltRecord<'n>, PluginError> {
    let mut rec = BoltRecord {
        record_type: "image",
        namespace,
        name: Some(img_name.to_owned()),
        container_id: None,
        image: Some(img_name.to_owned()),
        container_runtime: None,
        digest: None,
        media_type: None,
        size: None,
        snapshotter: None,
        parent: None,
        created_at: None,
        updated_at: None,
        labels: BTreeMap::new(),
        bucket_path: format!("v1/{namespace}/images/{img_name}"),
    };

    match val {
        BucketValue::Bytes(raw) => {
            apply_blob_metadata(&mut rec, raw);
        }
        BucketValue::OutOfLineBucket { .. } | BucketValue::InlineBucket { .. } => {
            let fields = db.read_sub_bucket(val, 4, cancelled)?;
            for (fk, fv) in fields {
                match (fk, fv) {
                    (b"createdat", BucketValue::Bytes(b)) => {
                        rec.created_at = decode_bolt_timestamp(b);
                    }
                    (b"updatedat", BucketValue::Bytes(b)) => {
                        rec.updated_at = decode_bolt_timestamp(b);
                    }
                    (b"digest", BucketValue::Bytes(b)) => {
                        rec.digest = non_empty_utf8(b, 256);
                    }
                    (b"target", BucketValue::Bytes(b)) => {
                        apply_blob_metadata(&mut rec, b);
                    }
                    (b"target", sub) => {
                        let t_fields = db.read_sub_bucket(sub, 5, cancelled)?;
                        for (tk, tv) in t_fields {
                            if let BucketValue::Bytes(b) = tv {
                                match tk {
                                    b"digest" => rec.digest = non_empty_utf8(b, 256),
                                    b"mediatype" => rec.media_type = non_empty_utf8(b, 256),
                                    b"size" => rec.size = decode_bolt_u64(b),
                                    _ => {}
                                }
                            }
                        }
                    }
                    (b"labels", sub) => {
                        rec.labels = read_labels_bucket(db, sub, 5, cancelled)?;
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(rec)
}

fn parse_snapshot_bucket<'a, 'n>(
    db: &mut BoltDb<'a>,
    namespace: &'n str,
    snapshotter: Option<&str>,
    snap_key: &str,
    fields: Vec<(&'a [u8], BucketValue<'a>)>,
    cancelled: &AtomicBool,
) -> Result<BoltRecord<'n>, PluginError> {
    let bucket_path = match snapshotter {
        Some(sn) => format!("v1/{namespace}/snapshots/{sn}/{snap_key}"),
        None => format!("v1/{namespace}/snapshots/{snap_key}"),
    };
    let mut rec = BoltRecord {
        record_type: "snapshot",
        namespace,
        name: Some(snap_key.to_owned()),
        container_id: None,
        image: None,
        container_runtime: None,
        digest: None,
        media_type: None,
        size: None,
        snapshotter: snapshotter.map(str::to_owned),
        parent: None,
        created_at: None,
        updated_at: None,
        labels: BTreeMap::new(),
        bucket_path,
    };

    for (fk, fv) in fields {
        match (fk, fv) {
            (b"name", BucketValue::Bytes(b)) => {
                if let Some(s) = non_empty_utf8(b, 256) {
                    rec.name = Some(s);
                }
            }
            (b"parent", BucketValue::Bytes(b)) => {
                rec.parent = non_empty_utf8(b, 256);
            }
            (b"createdat", BucketValue::Bytes(b)) => {
                rec.created_at = decode_bolt_timestamp(b);
            }
            (b"updatedat", BucketValue::Bytes(b)) => {
                rec.updated_at = decode_bolt_timestamp(b);
            }
            (b"labels", sub) => {
                rec.labels = read_labels_bucket(db, sub, 6, cancelled)?;
            }
            _ => {}
        }
    }

    Ok(rec)
}

fn parse_snapshot_leaf<'a>(
    namespace: &'a str,
    snapshotter: Option<&str>,
    snap_key: &str,
    raw: &[u8],
) -> BoltRecord<'a> {
    let bucket_path = match snapshotter {
        Some(sn) => format!("v1/{namespace}/snapshots/{sn}/{snap_key}"),
        None => format!("v1/{namespace}/snapshots/{snap_key}"),
    };
    let mut rec = BoltRecord {
        record_type: "snapshot",
        namespace,
        name: Some(snap_key.to_owned()),
        container_id: None,
        image: None,
        container_runtime: None,
        digest: None,
        media_type: None,
        size: None,
        snapshotter: snapshotter.map(str::to_owned),
        parent: None,
        created_at: None,
        updated_at: None,
        labels: BTreeMap::new(),
        bucket_path,
    };
    apply_blob_metadata(&mut rec, raw);
    rec
}

fn parse_lease_entry<'a, 'n>(
    db: &mut BoltDb<'a>,
    namespace: &'n str,
    lease_id: &str,
    val: BucketValue<'a>,
    cancelled: &AtomicBool,
) -> Result<BoltRecord<'n>, PluginError> {
    let mut rec = BoltRecord {
        record_type: "lease",
        namespace,
        name: Some(lease_id.to_owned()),
        container_id: None,
        image: None,
        container_runtime: None,
        digest: None,
        media_type: None,
        size: None,
        snapshotter: None,
        parent: None,
        created_at: None,
        updated_at: None,
        labels: BTreeMap::new(),
        bucket_path: format!("v1/{namespace}/leases/{lease_id}"),
    };

    match val {
        BucketValue::Bytes(raw) => {
            apply_blob_metadata(&mut rec, raw);
        }
        BucketValue::OutOfLineBucket { .. } | BucketValue::InlineBucket { .. } => {
            let fields = db.read_sub_bucket(val, 4, cancelled)?;
            for (fk, fv) in fields {
                match (fk, fv) {
                    (b"createdat", BucketValue::Bytes(b)) => {
                        rec.created_at = decode_bolt_timestamp(b);
                    }
                    (b"updatedat", BucketValue::Bytes(b)) => {
                        rec.updated_at = decode_bolt_timestamp(b);
                    }
                    (b"labels", sub) => {
                        rec.labels = read_labels_bucket(db, sub, 5, cancelled)?;
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(rec)
}

fn read_labels_bucket<'a>(
    db: &mut BoltDb<'a>,
    val: BucketValue<'a>,
    depth: usize,
    cancelled: &AtomicBool,
) -> Result<BTreeMap<String, String>, PluginError> {
    let mut labels = BTreeMap::new();
    match val {
        BucketValue::Bytes(raw) => {
            if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(raw) {
                for (k, v) in map.iter().take(MAX_LABELS) {
                    if let Some(vs) = v.as_str() {
                        insert_safe_label(&mut labels, k, vs);
                    }
                }
            }
        }
        BucketValue::OutOfLineBucket { .. } | BucketValue::InlineBucket { .. } => {
            let entries = db.read_sub_bucket(val, depth, cancelled)?;
            for (lk, lv) in entries.into_iter().take(MAX_LABELS) {
                if let BucketValue::Bytes(vb) = lv {
                    if let (Ok(ks), Ok(vs)) = (std::str::from_utf8(lk), std::str::from_utf8(vb)) {
                        insert_safe_label(&mut labels, ks, vs);
                    }
                }
            }
        }
    }
    Ok(labels)
}

fn insert_safe_label(labels: &mut BTreeMap<String, String>, key: &str, val: &str) {
    if labels.len() >= MAX_LABELS {
        return;
    }
    let clean_key = sanitize_bounded(key, 256);
    if clean_key.is_empty() {
        return;
    }
    let clean_val = sanitize_bounded(val, 512);
    labels.insert(clean_key, clean_val);
}

/// Extract metadata from a JSON or protobuf leaf value blob.
fn apply_blob_metadata(rec: &mut BoltRecord<'_>, raw: &[u8]) {
    if raw.is_empty() {
        return;
    }
    let trimmed = raw
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[][..], |idx| &raw[idx..]);
    if trimmed.starts_with(b"{") {
        if let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(trimmed) {
            if rec.image.is_none() {
                rec.image = obj
                    .get("image")
                    .and_then(Value::as_str)
                    .map(|s| sanitize_bounded(s, 512));
            }
            if rec.container_runtime.is_none() {
                rec.container_runtime = obj
                    .get("runtime")
                    .and_then(|r| {
                        r.as_str()
                            .or_else(|| r.get("name").and_then(Value::as_str))
                    })
                    .map(|s| sanitize_bounded(s, 256));
            }
            if rec.digest.is_none() {
                rec.digest = obj
                    .get("digest")
                    .or_else(|| obj.get("target").and_then(|t| t.get("digest")))
                    .and_then(Value::as_str)
                    .map(|s| sanitize_bounded(s, 256));
            }
            if rec.media_type.is_none() {
                rec.media_type = obj
                    .get("mediatype")
                    .or_else(|| obj.get("media_type"))
                    .or_else(|| obj.get("target").and_then(|t| t.get("media_type")))
                    .and_then(Value::as_str)
                    .map(|s| sanitize_bounded(s, 256));
            }
            if rec.created_at.is_none() {
                rec.created_at = obj
                    .get("createdat")
                    .or_else(|| obj.get("created_at"))
                    .and_then(Value::as_str)
                    .and_then(time::parse_rfc3339_utc);
            }
            if rec.updated_at.is_none() {
                rec.updated_at = obj
                    .get("updatedat")
                    .or_else(|| obj.get("updated_at"))
                    .and_then(Value::as_str)
                    .and_then(time::parse_rfc3339_utc);
            }
            if let Some(lmap) = obj.get("labels").and_then(Value::as_object) {
                for (k, v) in lmap.iter().take(MAX_LABELS) {
                    if let Some(vs) = v.as_str() {
                        insert_safe_label(&mut rec.labels, k, vs);
                    }
                }
            }
            return;
        }
    }

    // Bounded protobuf wire-format fallback extraction:
    // Scan top-level length-delimited fields for digests, image refs, runtime names,
    // RFC3339 or protobuf Timestamp sub-messages, and map<string,string> label entries.
    parse_bounded_protobuf_fields(rec, raw, 0);
}

fn parse_bounded_protobuf_fields(rec: &mut BoltRecord<'_>, buf: &[u8], depth: usize) {
    if depth > 4 || buf.len() > 256 * 1024 {
        return;
    }
    let mut pos = 0usize;
    let mut fields_seen = 0usize;
    while pos < buf.len() && fields_seen < 64 {
        fields_seen += 1;
        let Some((tag, next)) = read_varint(buf, pos) else {
            break;
        };
        pos = next;
        let wire_type = (tag & 0x07) as u8;
        let field_num = tag >> 3;
        if field_num == 0 {
            break;
        }
        match wire_type {
            0 => {
                // Varint
                let Some((_, next)) = read_varint(buf, pos) else {
                    break;
                };
                pos = next;
            }
            1 => {
                if pos.checked_add(8).is_none_or(|end| end > buf.len()) {
                    break;
                }
                pos += 8;
            }
            2 => {
                // Length-delimited
                let Some((len_u64, next)) = read_varint(buf, pos) else {
                    break;
                };
                let Ok(len) = usize::try_from(len_u64) else {
                    break;
                };
                let Some(end) = next.checked_add(len) else {
                    break;
                };
                if end > buf.len() {
                    break;
                }
                let slice = &buf[next..end];
                pos = end;

                // Try protobuf Timestamp message
                if let Some(ts) = decode_protobuf_timestamp(slice) {
                    if rec.created_at.is_none() {
                        rec.created_at = Some(ts);
                    } else if rec.updated_at.is_none() {
                        rec.updated_at = Some(ts);
                    }
                    continue;
                }

                // Try UTF-8 string classification
                if let Ok(s) = std::str::from_utf8(slice) {
                    if !s.is_empty() && !s.chars().any(|c| c.is_control() && c != '\t') {
                        if let Some(ts) = time::parse_rfc3339_utc(s) {
                            if rec.created_at.is_none() {
                                rec.created_at = Some(ts);
                            } else if rec.updated_at.is_none() {
                                rec.updated_at = Some(ts);
                            }
                        } else if s.starts_with("sha256:") && rec.digest.is_none() {
                            rec.digest = Some(sanitize_bounded(s, 256));
                        } else if s.starts_with("io.containerd.") && rec.container_runtime.is_none()
                        {
                            rec.container_runtime = Some(sanitize_bounded(s, 256));
                        } else if s.starts_with("application/vnd.") && rec.media_type.is_none() {
                            rec.media_type = Some(sanitize_bounded(s, 256));
                        } else if rec.image.is_none()
                            && (s.contains('/') || s.contains(':'))
                            && !s.contains(' ')
                        {
                            rec.image = Some(sanitize_bounded(s, 512));
                        }
                        continue;
                    }
                }

                // Try map<string, string> entry (field 1 = key, field 2 = value)
                if let Some((k, v)) = decode_protobuf_kv_entry(slice) {
                    insert_safe_label(&mut rec.labels, &k, &v);
                } else {
                    parse_bounded_protobuf_fields(rec, slice, depth + 1);
                }
            }
            5 => {
                if pos.checked_add(4).is_none_or(|end| end > buf.len()) {
                    break;
                }
                pos += 4;
            }
            _ => break,
        }
    }
}

fn extract_first_proto_string(buf: &[u8], max_bytes: usize) -> Option<String> {
    let mut pos = 0;
    while pos < buf.len() {
        let (tag, next) = read_varint(buf, pos)?;
        pos = next;
        let wire = (tag & 0x07) as u8;
        match wire {
            0 => {
                let (_, n) = read_varint(buf, pos)?;
                pos = n;
            }
            1 => pos = pos.checked_add(8)?,
            2 => {
                let (len_u64, n) = read_varint(buf, pos)?;
                let len = usize::try_from(len_u64).ok()?;
                let end = n.checked_add(len)?;
                if end > buf.len() {
                    return None;
                }
                if let Ok(s) = std::str::from_utf8(&buf[n..end]) {
                    if !s.is_empty() && !s.chars().any(char::is_control) {
                        return Some(sanitize_bounded(s, max_bytes));
                    }
                }
                pos = end;
            }
            5 => pos = pos.checked_add(4)?,
            _ => return None,
        }
    }
    None
}

fn decode_protobuf_kv_entry(buf: &[u8]) -> Option<(String, String)> {
    let mut pos = 0;
    let mut key = None;
    let mut val = None;
    while pos < buf.len() {
        let (tag, next) = read_varint(buf, pos)?;
        let field = tag >> 3;
        let wire = (tag & 0x07) as u8;
        if wire != 2 {
            return None;
        }
        let (len_u64, start) = read_varint(buf, next)?;
        let len = usize::try_from(len_u64).ok()?;
        let end = start.checked_add(len)?;
        if end > buf.len() {
            return None;
        }
        let s = std::str::from_utf8(&buf[start..end]).ok()?;
        if s.chars().any(char::is_control) {
            return None;
        }
        match field {
            1 => key = Some(s.to_owned()),
            2 => val = Some(s.to_owned()),
            _ => return None,
        }
        pos = end;
    }
    let k = key?;
    let v = val?;
    if k.is_empty() {
        return None;
    }
    Some((k, v))
}

fn decode_bolt_timestamp(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    if let Some(ts) = time::parse_go_time_binary(bytes) {
        return Some(ts);
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        if let Some(ts) = time::parse_rfc3339_utc(s) {
            return Some(ts);
        }
        if let Some(ts) = time::parse_epoch_decimal(s) {
            return Some(ts);
        }
    }
    decode_protobuf_timestamp(bytes)
}

fn decode_protobuf_timestamp(buf: &[u8]) -> Option<String> {
    if buf.is_empty() || buf.len() > 24 {
        return None;
    }
    let mut pos = 0;
    let mut seconds: Option<i64> = None;
    let mut nanos: u32 = 0;
    while pos < buf.len() {
        let (tag, next) = read_varint(buf, pos)?;
        let field = tag >> 3;
        let wire = (tag & 0x07) as u8;
        if wire != 0 {
            return None;
        }
        let (val, end) = read_varint(buf, next)?;
        match field {
            1 => seconds = Some(val as i64),
            2 => nanos = u32::try_from(val).ok()?,
            _ => return None,
        }
        pos = end;
    }
    let secs = seconds?;
    // Require plausible post-2000 Unix epoch so small varint pairs aren't misread as timestamps.
    if !(946_684_800..=4_102_444_800).contains(&secs) {
        return None;
    }
    time::format_unix_utc(secs, nanos)
}

fn decode_bolt_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        if let Ok(n) = s.trim().parse::<u64>() {
            return Some(n);
        }
    }
    if bytes.len() == 8 {
        let mut arr = [0u8; 8];
        arr.copy_from_slice(bytes);
        return Some(u64::from_be_bytes(arr));
    }
    // Containerd stores target size using Go `binary.PutVarint` (zigzag signed varint).
    if let Some((raw, end)) = read_varint(bytes, 0) {
        if end == bytes.len() {
            let signed = ((raw >> 1) as i64) ^ (-((raw & 1) as i64));
            if signed >= 0 {
                return Some(signed as u64);
            }
        }
    }
    None
}

fn read_varint(buf: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    for _ in 0..10 {
        let &byte = buf.get(pos)?;
        pos += 1;
        result |= ((byte & 0x7F) as u64).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some((result, pos));
        }
        shift += 7;
    }
    None
}

fn non_empty_utf8(bytes: &[u8], max_bytes: usize) -> Option<String> {
    let s = std::str::from_utf8(bytes).ok()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(sanitize_bounded(s, max_bytes))
    }
}

/// FNV-1a 64-bit hash used by BoltDB / bbolt to checksum the 56-byte meta payload.
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Parse and validate both BoltDB meta pages (page 0 & page 1), selecting the valid one with the higher `txid`.
pub fn select_active_meta(data: &[u8]) -> Result<BoltMeta, PluginError> {
    if data.len() < PAGE_HEADER_SIZE + META_PAYLOAD_SIZE {
        return Err(PluginError::Malformed);
    }

    let meta0 = parse_meta_page_at(data, 0);
    let mut candidates = Vec::new();
    if let Some(m0) = meta0 {
        candidates.push(m0);
        if let Some(m1) = parse_meta_page_at(data, m0.page_size) {
            if m1.page_size == m0.page_size {
                candidates.push(m1);
            }
        }
    } else {
        // Page 0 failed; probe standard page sizes for page 1.
        for &ps in &[4096usize, 8192, 16384, 32768, 65536] {
            if let Some(m1) = parse_meta_page_at(data, ps) {
                if m1.page_size == ps {
                    candidates.push(m1);
                    break;
                }
            }
        }
    }

    if candidates.is_empty() {
        return Err(PluginError::Malformed);
    }

    // Prefer checksum-verified meta pages; among valid candidates pick the highest `txid`.
    let any_verified = candidates.iter().any(|m| m.checksum_valid);
    candidates
        .into_iter()
        .filter(|m| !any_verified || m.checksum_valid)
        .max_by_key(|m| m.txid)
        .ok_or(PluginError::Malformed)
}

fn parse_meta_page_at(data: &[u8], offset: usize) -> Option<BoltMeta> {
    let end = offset.checked_add(PAGE_HEADER_SIZE + META_PAYLOAD_SIZE)?;
    let slice = data.get(offset..end)?;
    let flags = read_u16_le(slice, 8)?;
    if flags & FLAG_META == 0 {
        return None;
    }

    let meta = &slice[PAGE_HEADER_SIZE..];
    let magic = read_u32_le(meta, 0)?;
    if magic != BOLT_MAGIC {
        return None;
    }
    let version = read_u32_le(meta, 4)?;
    if version != BOLT_VERSION {
        return None;
    }
    let page_size = read_u32_le(meta, 8)? as usize;
    if !(MIN_PAGE_SIZE..=MAX_PAGE_SIZE).contains(&page_size) || !page_size.is_power_of_two() {
        return None;
    }

    let root_pgid = read_u64_le(meta, 16)?;
    let high_water_pgid = read_u64_le(meta, 40)?;
    let txid = read_u64_le(meta, 48)?;
    let stored_checksum = read_u64_le(meta, 56)?;

    let computed = fnv1a_64(&meta[0..56]);
    let checksum_valid = if stored_checksum == computed {
        true
    } else if stored_checksum == 0 {
        false
    } else {
        // Explicit checksum mismatch -> corrupt meta page.
        return None;
    };

    // Validate root page falls within the file image.
    let root_offset = (root_pgid as usize).checked_mul(page_size)?;
    if root_pgid < 2 || root_offset.checked_add(PAGE_HEADER_SIZE)? > data.len() {
        return None;
    }

    Some(BoltMeta {
        page_size,
        root_pgid,
        high_water_pgid,
        txid,
        checksum_valid,
    })
}

impl<'a> BoltDb<'a> {
    fn page_slice(&self, pgid: u64) -> Option<&'a [u8]> {
        let ps = self.meta.page_size;
        let offset = usize::try_from(pgid).ok()?.checked_mul(ps)?;
        let header = self.data.get(offset..offset.checked_add(PAGE_HEADER_SIZE)?)?;
        let overflow = read_u32_le(header, 12)? as usize;
        let span_pages = 1usize.checked_add(overflow)?;
        let span_bytes = span_pages.checked_mul(ps)?;
        let end = offset.checked_add(span_bytes)?;
        self.data.get(offset..end)
    }

    fn read_sub_bucket(
        &mut self,
        val: BucketValue<'a>,
        bucket_depth: usize,
        cancelled: &AtomicBool,
    ) -> Result<Vec<(&'a [u8], BucketValue<'a>)>, PluginError> {
        if bucket_depth > MAX_BUCKET_DEPTH {
            self.warnings += 1;
            return Ok(Vec::new());
        }
        match val {
            BucketValue::Bytes(_) => Ok(Vec::new()),
            BucketValue::OutOfLineBucket { root } => {
                self.read_bucket_out_of_line(root, bucket_depth, cancelled)
            }
            BucketValue::InlineBucket { page_bytes } => {
                let mut entries = Vec::new();
                self.parse_leaf_page(page_bytes, &mut entries);
                Ok(entries)
            }
        }
    }

    fn read_bucket_out_of_line(
        &mut self,
        root_pgid: u64,
        bucket_depth: usize,
        cancelled: &AtomicBool,
    ) -> Result<Vec<(&'a [u8], BucketValue<'a>)>, PluginError> {
        if bucket_depth > MAX_BUCKET_DEPTH {
            self.warnings += 1;
            return Ok(Vec::new());
        }
        let mut entries = Vec::new();
        let mut visited = HashSet::new();
        self.walk_btree_page(root_pgid, 0, &mut visited, &mut entries, cancelled)?;
        Ok(entries)
    }

    fn walk_btree_page(
        &mut self,
        pgid: u64,
        btree_depth: usize,
        visited: &mut HashSet<u64>,
        out: &mut Vec<(&'a [u8], BucketValue<'a>)>,
        cancelled: &AtomicBool,
    ) -> Result<(), PluginError> {
        check_cancelled(cancelled)?;
        if btree_depth > MAX_BTREE_DEPTH || self.pages_visited >= MAX_PAGES_VISITED {
            self.warnings += 1;
            return Ok(());
        }
        if !visited.insert(pgid) {
            // Cycle detected in B+tree page graph.
            self.warnings += 1;
            return Ok(());
        }
        self.pages_visited += 1;

        let Some(page) = self.page_slice(pgid) else {
            self.warnings += 1;
            return Ok(());
        };
        let Some(flags) = read_u16_le(page, 8) else {
            self.warnings += 1;
            return Ok(());
        };
        let Some(count) = read_u16_le(page, 10) else {
            self.warnings += 1;
            return Ok(());
        };

        if flags & FLAG_BRANCH != 0 {
            let count_usize = count as usize;
            let table_end = PAGE_HEADER_SIZE.saturating_add(count_usize.saturating_mul(BRANCH_ELEM_SIZE));
            if table_end > page.len() {
                self.warnings += 1;
                return Ok(());
            }
            for i in 0..count_usize {
                let elem_off = PAGE_HEADER_SIZE + i * BRANCH_ELEM_SIZE;
                let Some(child_pgid) = read_u64_le(page, elem_off + 8) else {
                    self.warnings += 1;
                    continue;
                };
                self.walk_btree_page(child_pgid, btree_depth + 1, visited, out, cancelled)?;
                if out.len() >= MAX_ENTRIES_PER_BUCKET {
                    break;
                }
            }
        } else if flags & FLAG_LEAF != 0 {
            self.parse_leaf_page(page, out);
        } else {
            self.warnings += 1;
        }

        Ok(())
    }

    fn parse_leaf_page(&mut self, page: &'a [u8], out: &mut Vec<(&'a [u8], BucketValue<'a>)>) {
        let Some(flags) = read_u16_le(page, 8) else {
            self.warnings += 1;
            return;
        };
        if flags & FLAG_LEAF == 0 {
            self.warnings += 1;
            return;
        }
        let Some(count) = read_u16_le(page, 10) else {
            self.warnings += 1;
            return;
        };
        let count_usize = count as usize;
        let table_end = PAGE_HEADER_SIZE.saturating_add(count_usize.saturating_mul(LEAF_ELEM_SIZE));
        if table_end > page.len() {
            self.warnings += 1;
            return;
        }

        for i in 0..count_usize {
            if out.len() >= MAX_ENTRIES_PER_BUCKET {
                break;
            }
            let elem_off = PAGE_HEADER_SIZE + i * LEAF_ELEM_SIZE;
            let Some(elem_flags) = read_u32_le(page, elem_off) else {
                self.warnings += 1;
                continue;
            };
            let Some(pos) = read_u32_le(page, elem_off + 4) else {
                self.warnings += 1;
                continue;
            };
            let Some(ksize) = read_u32_le(page, elem_off + 8) else {
                self.warnings += 1;
                continue;
            };
            let Some(vsize) = read_u32_le(page, elem_off + 12) else {
                self.warnings += 1;
                continue;
            };

            let Some(k_start) = elem_off.checked_add(pos as usize) else {
                self.warnings += 1;
                continue;
            };
            let Some(k_end) = k_start.checked_add(ksize as usize) else {
                self.warnings += 1;
                continue;
            };
            let Some(v_end) = k_end.checked_add(vsize as usize) else {
                self.warnings += 1;
                continue;
            };
            let Some(key) = page.get(k_start..k_end) else {
                self.warnings += 1;
                continue;
            };
            let Some(val) = page.get(k_end..v_end) else {
                self.warnings += 1;
                continue;
            };

            if elem_flags & LEAF_FLAG_BUCKET != 0 {
                if val.len() < BUCKET_HEADER_SIZE {
                    self.warnings += 1;
                    continue;
                }
                let Some(root) = read_u64_le(val, 0) else {
                    self.warnings += 1;
                    continue;
                };
                if root != 0 {
                    out.push((key, BucketValue::OutOfLineBucket { root }));
                } else if val.len() >= BUCKET_HEADER_SIZE + PAGE_HEADER_SIZE {
                    out.push((
                        key,
                        BucketValue::InlineBucket {
                            page_bytes: &val[BUCKET_HEADER_SIZE..],
                        },
                    ));
                }
            } else {
                out.push((key, BucketValue::Bytes(val)));
            }
        }
    }
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let s = buf.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CollectingSink;
    use std::sync::Arc;

    /// Minimal BoltDB image builder for unit tests.
    fn write_meta_page(
        buf: &mut [u8],
        pgid: u64,
        page_size: usize,
        root_pgid: u64,
        high_water: u64,
        txid: u64,
    ) {
        let off = (pgid as usize) * page_size;
        let page = &mut buf[off..off + page_size];
        page[0..8].copy_from_slice(&pgid.to_le_bytes());
        page[8..10].copy_from_slice(&FLAG_META.to_le_bytes());
        let meta = &mut page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + META_PAYLOAD_SIZE];
        meta[0..4].copy_from_slice(&BOLT_MAGIC.to_le_bytes());
        meta[4..8].copy_from_slice(&BOLT_VERSION.to_le_bytes());
        meta[8..12].copy_from_slice(&(page_size as u32).to_le_bytes());
        meta[16..24].copy_from_slice(&root_pgid.to_le_bytes());
        meta[40..48].copy_from_slice(&high_water.to_le_bytes());
        meta[48..56].copy_from_slice(&txid.to_le_bytes());
        let csum = fnv1a_64(&meta[0..56]);
        meta[56..64].copy_from_slice(&csum.to_le_bytes());
    }

    fn build_leaf_page(pgid: u64, page_size: usize, items: &[(&[u8], &[u8], bool)]) -> Vec<u8> {
        let mut page = vec![0u8; page_size];
        page[0..8].copy_from_slice(&pgid.to_le_bytes());
        page[8..10].copy_from_slice(&FLAG_LEAF.to_le_bytes());
        page[10..12].copy_from_slice(&(items.len() as u16).to_le_bytes());
        let mut data_cursor = PAGE_HEADER_SIZE + items.len() * LEAF_ELEM_SIZE;
        for (i, (k, v, is_bucket)) in items.iter().enumerate() {
            let elem_off = PAGE_HEADER_SIZE + i * LEAF_ELEM_SIZE;
            let flags: u32 = if *is_bucket { LEAF_FLAG_BUCKET } else { 0 };
            let rel_pos = (data_cursor - elem_off) as u32;
            page[elem_off..elem_off + 4].copy_from_slice(&flags.to_le_bytes());
            page[elem_off + 4..elem_off + 8].copy_from_slice(&rel_pos.to_le_bytes());
            page[elem_off + 8..elem_off + 12].copy_from_slice(&(k.len() as u32).to_le_bytes());
            page[elem_off + 12..elem_off + 16].copy_from_slice(&(v.len() as u32).to_le_bytes());
            page[data_cursor..data_cursor + k.len()].copy_from_slice(k);
            data_cursor += k.len();
            page[data_cursor..data_cursor + v.len()].copy_from_slice(v);
            data_cursor += v.len();
        }
        page
    }

    fn bucket_ref(root_pgid: u64) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0..8].copy_from_slice(&root_pgid.to_le_bytes());
        b
    }

    fn inline_bucket_val(items: &[(&[u8], &[u8], bool)]) -> Vec<u8> {
        let needed = PAGE_HEADER_SIZE
            + items.len() * LEAF_ELEM_SIZE
            + items.iter().map(|(k, v, _)| k.len() + v.len()).sum::<usize>();
        let mut header = vec![0u8; BUCKET_HEADER_SIZE];
        let inline_page = build_leaf_page(0, needed, items);
        header.extend_from_slice(&inline_page);
        header
    }

    #[test]
    fn parses_dual_meta_and_nested_containerd_buckets() {
        let ps = 4096usize;
        let total_pages = 8usize;
        let mut img = vec![0u8; ps * total_pages];

        // Page 0: older txid=1, Page 1: newer txid=7 pointing to root page 2
        write_meta_page(&mut img, 0, ps, 2, total_pages as u64, 1);
        write_meta_page(&mut img, 1, ps, 2, total_pages as u64, 7);

        // Page 2 (root): `v1` -> page 3
        let p2 = build_leaf_page(2, ps, &[(b"v1", &bucket_ref(3), true)]);
        img[2 * ps..3 * ps].copy_from_slice(&p2);

        // Page 3 (`v1`): `k8s.io` -> page 4
        let p3 = build_leaf_page(3, ps, &[(b"k8s.io", &bucket_ref(4), true)]);
        img[3 * ps..4 * ps].copy_from_slice(&p3);

        // Page 4 (`v1/k8s.io`): `containers` -> page 5, `images` -> page 6
        let p4 = build_leaf_page(
            4,
            ps,
            &[
                (b"containers", &bucket_ref(5), true),
                (b"images", &bucket_ref(6), true),
            ],
        );
        img[4 * ps..5 * ps].copy_from_slice(&p4);

        // Page 5 (`containers`): inline sub-bucket for container `ctr-001`
        let rt_inline = inline_bucket_val(&[(b"name", b"io.containerd.runc.v2", false)]);
        let lbl_inline = inline_bucket_val(&[
            (b"app.api_token", b"bolt_secret_token_value", false),
            (b"io.kubernetes.pod.name", b"web-0", false),
        ]);
        let ctr_val = inline_bucket_val(&[
            (b"createdat", b"2026-12-18T11:00:00Z", false),
            (b"image", b"registry.k8s.io/pause:3.9", false),
            (b"labels", &lbl_inline, true),
            (b"runtime", &rt_inline, true),
        ]);
        let p5 = build_leaf_page(5, ps, &[(b"ctr-001", &ctr_val, true)]);
        img[5 * ps..6 * ps].copy_from_slice(&p5);

        // Page 6 (`images`): `registry.k8s.io/pause:3.9` -> inline sub-bucket
        let target_inline = inline_bucket_val(&[
            (b"digest", b"sha256:1111222233334444", false),
            (
                b"mediatype",
                b"application/vnd.oci.image.manifest.v1+json",
                false,
            ),
        ]);
        let img_val = inline_bucket_val(&[
            (b"createdat", b"2026-12-18T10:30:00Z", false),
            (b"target", &target_inline, true),
        ]);
        let p6 = build_leaf_page(6, ps, &[(b"registry.k8s.io/pause:3.9", &img_val, true)]);
        img[6 * ps..7 * ps].copy_from_slice(&p6);

        let mut sink = CollectingSink::default();
        let cancelled = Arc::new(AtomicBool::new(false));
        let stats = parse_containerd_meta_db(
            &img,
            1000,
            "/var/lib/containerd/io.containerd.metadata.v1.bolt/meta.db",
            "in-bolt-1",
            "cafebabe",
            &cancelled,
            &mut sink,
        )
        .unwrap();

        assert_eq!(stats.artifacts, 2);
        let ctr = sink
            .artifacts
            .iter()
            .find(|a| a.attributes["record_type"] == "container")
            .unwrap();
        assert_eq!(ctr.attributes["namespace"], "k8s.io");
        assert_eq!(ctr.attributes["container_id"], "ctr-001");
        assert_eq!(ctr.attributes["image"], "registry.k8s.io/pause:3.9");
        assert_eq!(ctr.attributes["container_runtime"], "io.containerd.runc.v2");
        assert_eq!(ctr.attributes["bolt_txid"], 7);
        assert_eq!(ctr.attributes["labels"]["io.kubernetes.pod.name"], "web-0");
        assert_eq!(
            ctr.attributes["labels"]["app.api_token"],
            "bolt_secret_token_value"
        );

        let img_rec = sink
            .artifacts
            .iter()
            .find(|a| a.attributes["record_type"] == "image")
            .unwrap();
        assert_eq!(img_rec.attributes["digest"], "sha256:1111222233334444");
    }

    #[test]
    fn handles_cycle_in_branch_pages_without_hanging() {
        let ps = 4096usize;
        let mut img = vec![0u8; ps * 4];
        write_meta_page(&mut img, 0, ps, 2, 4, 2);
        write_meta_page(&mut img, 1, ps, 2, 4, 1);

        // Page 2 is a branch page pointing back to itself (pgid=2) — cycle!
        let p2 = &mut img[2 * ps..3 * ps];
        p2[0..8].copy_from_slice(&2u64.to_le_bytes());
        p2[8..10].copy_from_slice(&FLAG_BRANCH.to_le_bytes());
        p2[10..12].copy_from_slice(&1u16.to_le_bytes());
        // branch elem 0: pos=16, ksize=2, pgid=2
        p2[16..20].copy_from_slice(&16u32.to_le_bytes());
        p2[20..24].copy_from_slice(&2u32.to_le_bytes());
        p2[24..32].copy_from_slice(&2u64.to_le_bytes());
        p2[32..34].copy_from_slice(b"v1");

        let mut sink = CollectingSink::default();
        let cancelled = Arc::new(AtomicBool::new(false));
        let stats = parse_containerd_meta_db(
            &img,
            100,
            "meta.db",
            "in-cycle",
            "00",
            &cancelled,
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.artifacts, 0);
        assert!(stats.warnings >= 1);
    }
}
