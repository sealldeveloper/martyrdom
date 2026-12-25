//! In-process zero-temp-file fast-path for `org.martyrdom.hash.lookup` when no
//! external hash sets are configured.
//!
//! Computes MD5 (RFC 1321), SHA-1 (RFC 3174), and SHA-256 (`sha2::Sha256`) in a
//! single streaming pass — either directly from in-memory disk-image reads
//! (zero temporary files, zero OS AV scanner overhead) or from a staged/direct
//! file — and emits the exact `file.hash` artifact structure produced by
//! `martyrdom-hash-lookup`.
//!
//! Whenever any enabled external `hashSets` entry is configured (or any
//! unrecognized/invalid configuration is supplied), `InProcessHashConfig::from_start_config`
//! returns `None` so execution seamlessly falls back to the standalone
//! `martyrdom-hash-lookup` worker binary.

use std::{
    fs::{self, File},
    io::{self, Read},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::StagedInput;

const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
const DEFAULT_READ_BUFFER_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub(super) struct InProcessHashConfig {
    pub has_md5: bool,
    pub has_sha1: bool,
    pub has_sha256: bool,
    pub max_input_bytes: u64,
    pub emit_hash_artifact: bool,
    pub read_buffer_bytes: usize,
}

impl InProcessHashConfig {
    /// Parses `start.config` for `org.martyrdom.hash.lookup`.
    /// Returns `None` if any enabled hash set is configured or any field is
    /// unrecognized/invalid, causing the scheduler to use the external worker.
    pub(super) fn from_start_config(value: &Value) -> Option<Self> {
        let obj = value.as_object()?;
        const KNOWN_KEYS: &[&str] = &[
            "algorithms",
            "hashSets",
            "maxInputBytes",
            "maxHashSetBytes",
            "maxTotalHashSetBytes",
            "maxHashEntries",
            "maxHitsPerInput",
            "progressBytes",
            "readBufferBytes",
            "artifactBatchSize",
            "maxCommentBytes",
            "includeComments",
            "emitHashArtifact",
        ];
        if obj.keys().any(|k| !KNOWN_KEYS.contains(&k.as_str())) {
            return None;
        }
        // Any enabled hash set requires the external catalog-backed worker.
        if let Some(sets) = obj.get("hashSets") {
            let arr = sets.as_array()?;
            for entry in arr {
                let enabled = entry
                    .as_object()
                    .and_then(|m| m.get("enabled"))
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                if enabled {
                    return None;
                }
            }
        }
        let (mut has_md5, mut has_sha1, mut has_sha256) = (true, true, true);
        if let Some(alg_val) = obj.get("algorithms") {
            let arr = alg_val.as_array()?;
            if arr.is_empty() {
                return None;
            }
            has_md5 = false;
            has_sha1 = false;
            has_sha256 = false;
            for item in arr {
                let s = item.as_str()?.trim().to_ascii_lowercase().replace(['-', '_'], "");
                match s.as_str() {
                    "md5" => has_md5 = true,
                    "sha1" => has_sha1 = true,
                    "sha256" => has_sha256 = true,
                    _ => return None,
                }
            }
        }
        let max_input_bytes = match obj.get("maxInputBytes") {
            None | Some(Value::Null) => HARD_MAX_INPUT_BYTES,
            Some(v) => {
                let n = v.as_u64()?;
                if n == 0 || n > HARD_MAX_INPUT_BYTES {
                    return None;
                }
                n
            }
        };
        let emit_hash_artifact = match obj.get("emitHashArtifact") {
            None => true,
            Some(v) => v.as_bool()?,
        };
        let read_buffer_bytes = match obj.get("readBufferBytes") {
            None => DEFAULT_READ_BUFFER_BYTES,
            Some(v) => {
                let n = usize::try_from(v.as_u64()?).ok()?;
                if !(64 * 1024..=8 * 1024 * 1024).contains(&n) {
                    return None;
                }
                n
            }
        };
        Some(Self {
            has_md5,
            has_sha1,
            has_sha256,
            max_input_bytes,
            emit_hash_artifact,
            read_buffer_bytes,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ComputedInProcessHashes {
    pub md5: Option<String>,
    pub sha1: Option<String>,
    pub sha256: Option<String>,
    pub bytes: u64,
}

#[derive(Debug)]
pub(super) enum InProcessHashError {
    Cancelled,
    InputTooLarge { actual: u64, limit: u64 },
    UnsupportedInput(String),
    Io(io::Error),
}

impl std::fmt::Display for InProcessHashError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => write!(f, "input was cancelled"),
            Self::InputTooLarge { actual, limit } => {
                write!(f, "input exceeds configured byte limit ({actual} > {limit})")
            }
            Self::UnsupportedInput(msg) => write!(f, "unsupported staged input: {msg}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

/// Pure-Rust streaming RFC 1321 MD5 hasher.
#[derive(Clone)]
pub(super) struct Md5Hasher {
    state: [u32; 4],
    buffer: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Md5Hasher {
    pub(super) fn new() -> Self {
        Self {
            state: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
            buffer: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    pub(super) fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buffer[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().unwrap();
            self.compress(block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub(super) fn finalize(mut self) -> [u8; 16] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buffer[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buffer[self.buf_len..64].fill(0);
            let block = self.buffer;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buffer[self.buf_len..56].fill(0);
        self.buffer[56..64].copy_from_slice(&bit_len.to_le_bytes());
        let block = self.buffer;
        self.compress(&block);

        let mut out = [0u8; 16];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    #[inline]
    fn compress(&mut self, block: &[u8; 64]) {
        const S1: [u32; 4] = [7, 12, 17, 22];
        const S2: [u32; 4] = [5, 9, 14, 20];
        const S3: [u32; 4] = [4, 11, 16, 23];
        const S4: [u32; 4] = [6, 10, 15, 21];
        const K: [u32; 64] = [
            0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee, 0xf57c_0faf, 0x4787_c62a,
            0xa830_4613, 0xfd46_9501, 0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be,
            0x6b90_1122, 0xfd98_7193, 0xa679_438e, 0x49b4_0821, 0xf61e_2562, 0xc040_b340,
            0x265e_5a51, 0xe9b6_c7aa, 0xd62f_105d, 0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8,
            0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed, 0xa9e3_e905, 0xfcef_a3f8,
            0x676f_02d9, 0x8d2a_4c8a, 0xfffa_3942, 0x8771_f681, 0x6d9d_6122, 0xfde5_380c,
            0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70, 0x289b_7ec6, 0xeaa1_27fa,
            0xd4ef_3085, 0x0488_1d05, 0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665,
            0xf429_2244, 0x432a_ff97, 0xab94_23a7, 0xfc93_a039, 0x655b_59c3, 0x8f0c_cc92,
            0xffef_f47d, 0x8584_5dd1, 0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1,
            0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb, 0xeb86_d391,
        ];

        let mut m = [0u32; 16];
        for i in 0..16 {
            let off = i * 4;
            m[i] = u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        }

        let [mut a, mut b, mut c, mut d] = self.state;
        // 4 straight-line branchless 16-round stages so LLVM pipelines and unrolls cleanly.
        for i in 0..16 {
            let f = (b & c) | (!b & d);
            let next_b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[i])
                    .rotate_left(S1[i & 3]),
            );
            a = d;
            d = c;
            c = b;
            b = next_b;
        }
        for i in 16..32 {
            let f = (d & b) | (!d & c);
            let g = (5 * i + 1) & 15;
            let next_b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(S2[i & 3]),
            );
            a = d;
            d = c;
            c = b;
            b = next_b;
        }
        for i in 32..48 {
            let f = b ^ c ^ d;
            let g = (3 * i + 5) & 15;
            let next_b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(S3[i & 3]),
            );
            a = d;
            d = c;
            c = b;
            b = next_b;
        }
        for i in 48..64 {
            let f = c ^ (b | !d);
            let g = (7 * i) & 15;
            let next_b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(S4[i & 3]),
            );
            a = d;
            d = c;
            c = b;
            b = next_b;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
    }
}

/// Pure-Rust streaming RFC 3174 SHA-1 hasher.
#[derive(Clone)]
pub(super) struct Sha1Hasher {
    state: [u32; 5],
    buffer: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha1Hasher {
    pub(super) fn new() -> Self {
        Self {
            state: [
                0x6745_2301,
                0xefcd_ab89,
                0x98ba_dcfe,
                0x1032_5476,
                0xc3d2_e1f0,
            ],
            buffer: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    pub(super) fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buffer[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().unwrap();
            self.compress(block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub(super) fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buffer[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buffer[self.buf_len..64].fill(0);
            let block = self.buffer;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buffer[self.buf_len..56].fill(0);
        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buffer;
        self.compress(&block);

        let mut out = [0u8; 20];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    #[inline]
    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            let off = i * 4;
            w[i] = u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        // 4 branchless 20-round stages for clean LLVM register allocation and pipelining.
        for &wi in &w[0..20] {
            let f = (b & c) | (!b & d);
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(0x5a82_7999u32)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        for &wi in &w[20..40] {
            let f = b ^ c ^ d;
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(0x6ed9_eba1u32)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        for &wi in &w[40..60] {
            let f = (b & c) | (b & d) | (c & d);
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(0x8f1b_bcdcu32)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        for &wi in &w[60..80] {
            let f = b ^ c ^ d;
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(0xca62_c1d6u32)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
    }
}

pub(super) struct StreamingMultiHasher {
    md5: Option<Md5Hasher>,
    sha1: Option<Sha1Hasher>,
    sha256: Option<Sha256>,
    bytes: u64,
}

impl StreamingMultiHasher {
    pub(super) fn new(cfg: &InProcessHashConfig) -> Self {
        Self {
            md5: cfg.has_md5.then(Md5Hasher::new),
            sha1: cfg.has_sha1.then(Sha1Hasher::new),
            sha256: cfg.has_sha256.then(Sha256::new),
            bytes: 0,
        }
    }

    #[inline]
    pub(super) fn update(&mut self, chunk: &[u8]) {
        self.bytes = self.bytes.saturating_add(chunk.len() as u64);
        if let Some(h) = &mut self.md5 {
            h.update(chunk);
        }
        if let Some(h) = &mut self.sha1 {
            h.update(chunk);
        }
        if let Some(h) = &mut self.sha256 {
            h.update(chunk);
        }
    }

    pub(super) fn finalize(self) -> ComputedInProcessHashes {
        ComputedInProcessHashes {
            md5: self.md5.map(|h| hex_lower(&h.finalize())),
            sha1: self.sha1.map(|h| hex_lower(&h.finalize())),
            sha256: self.sha256.map(|h| hex_lower(&h.finalize())),
            bytes: self.bytes,
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(super) fn hash_file_inprocess(
    path: &Path,
    cfg: &InProcessHashConfig,
    cancelled: &AtomicBool,
    read_buf: &mut Vec<u8>,
) -> Result<ComputedInProcessHashes, InProcessHashError> {
    if cancelled.load(Ordering::Relaxed) {
        return Err(InProcessHashError::Cancelled);
    }
    let meta = fs::symlink_metadata(path).map_err(InProcessHashError::Io)?;
    if !meta.file_type().is_file() {
        return Err(InProcessHashError::UnsupportedInput(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let total = meta.len();
    if total > cfg.max_input_bytes {
        return Err(InProcessHashError::InputTooLarge {
            actual: total,
            limit: cfg.max_input_bytes,
        });
    }
    let mut file = File::open(path).map_err(InProcessHashError::Io)?;
    let buf_len = cfg.read_buffer_bytes;
    if read_buf.len() < buf_len {
        read_buf.resize(buf_len, 0);
    }
    let chunk_buf = &mut read_buf[..buf_len];
    let mut hasher = StreamingMultiHasher::new(cfg);
    let mut completed = 0u64;
    loop {
        if cancelled.load(Ordering::Relaxed) {
            return Err(InProcessHashError::Cancelled);
        }
        let n = file.read(chunk_buf).map_err(InProcessHashError::Io)?;
        if n == 0 {
            break;
        }
        completed = completed.saturating_add(n as u64);
        if completed > cfg.max_input_bytes {
            return Err(InProcessHashError::InputTooLarge {
                actual: completed,
                limit: cfg.max_input_bytes,
            });
        }
        hasher.update(&chunk_buf[..n]);
    }
    Ok(hasher.finalize())
}

/// Builds the exact `artifact` protocol frame emitted by `martyrdom-hash-lookup`
/// (`techniques/hash-lookup/src/engine.rs:hash_artifact`) for a file with zero
/// hash-set hits.
pub(super) fn build_hash_artifact_frame(
    staged: &StagedInput,
    computed: &ComputedInProcessHashes,
    parser_version: &str,
) -> Value {
    let source_name = staged
        .metadata
        .get("source_path")
        .or_else(|| staged.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("input:{}", staged.input_id));

    let mut attributes = Map::new();
    attributes.insert("source_path".into(), Value::String(source_name.clone()));
    attributes.insert(
        "source_object_id".into(),
        Value::String(staged.file_id.clone()),
    );
    if let Some(md5) = &computed.md5 {
        attributes.insert("md5".into(), Value::String(md5.clone()));
    }
    if let Some(sha1) = &computed.sha1 {
        attributes.insert("sha1".into(), Value::String(sha1.clone()));
    }
    if let Some(sha256) = &computed.sha256 {
        attributes.insert("sha256".into(), Value::String(sha256.clone()));
    }
    attributes.insert("size".into(), Value::from(computed.bytes));
    attributes.insert("known_status".into(), Value::String("unknown".into()));
    attributes.insert("hash_set_hit_count".into(), Value::from(0u64));
    attributes.insert("emitted_hash_set_hit_count".into(), Value::from(0u64));
    attributes.insert("matched_hash_sets".into(), Value::Array(Vec::new()));

    json!({
        "type": "artifact",
        "input_id": staged.input_id,
        "artifact": {
            "type": "file.hash",
            "category": "data",
            "attributes": attributes,
            "provenance": {
                "source": source_name,
                "byte_offset": 0u64,
                "byte_length": computed.bytes,
                "parser": "org.martyrdom.hash.lookup",
                "parser_version": parser_version,
            },
            "sensitivity": "internal",
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_test_vectors_md5_sha1_sha256_match_exact_digests() {
        let cfg = InProcessHashConfig::from_start_config(&json!({})).unwrap();
        let cases: &[(&[u8], &str, &str, &str)] = &[
            (
                b"",
                "d41d8cd98f00b204e9800998ecf8427e",
                "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "900150983cd24fb0d6963f7d28e17f72",
                "a9993e364706816aba3e25717850c26c9cd0d89d",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "8215ef0796a20bcaaae116d3876c664a",
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            // Exact vector from techniques/hash-lookup/src/engine.rs
            (
                b"hello forensic world\n",
                "41cbb8d07cf20159a6a4b29849c91f8e",
                "bf3fa0fa1562400bded16f116a4159402726516b",
                "13385a55a3e758c2c3d85f0431fa1a2a40ec689a567173000a0a320dccd7db22",
            ),
        ];

        for &(input, exp_md5, exp_sha1, exp_sha256) in cases {
            // Feed in awkward small chunks to exercise block-boundary buffering.
            let mut hasher = StreamingMultiHasher::new(&cfg);
            for chunk in input.chunks(7) {
                hasher.update(chunk);
            }
            let out = hasher.finalize();
            assert_eq!(out.bytes, input.len() as u64);
            assert_eq!(out.md5.as_deref(), Some(exp_md5));
            assert_eq!(out.sha1.as_deref(), Some(exp_sha1));
            assert_eq!(out.sha256.as_deref(), Some(exp_sha256));
        }

        // Test exact 56-byte and 64-byte padding boundaries.
        for len in [55usize, 56, 57, 63, 64, 65, 128, 1024] {
            let data = vec![b'a'; len];
            let mut h1 = StreamingMultiHasher::new(&cfg);
            h1.update(&data);
            let mut h2 = StreamingMultiHasher::new(&cfg);
            for c in data.chunks(13) {
                h2.update(c);
            }
            assert_eq!(h1.finalize(), h2.finalize());
        }
    }

    #[test]
    fn config_falls_back_when_enabled_hash_sets_present() {
        assert!(InProcessHashConfig::from_start_config(&json!({})).is_some());
        assert!(
            InProcessHashConfig::from_start_config(&json!({
                "hashSets": [{ "path": "/tmp/a.txt", "name": "Disabled", "type": "known_good", "enabled": false }]
            }))
            .is_some()
        );
        assert!(
            InProcessHashConfig::from_start_config(&json!({
                "hashSets": [{ "path": "/tmp/a.txt", "name": "NSRL", "type": "known_good" }]
            }))
            .is_none()
        );
        assert!(
            InProcessHashConfig::from_start_config(&json!({
                "algorithms": ["md5", "sha256"],
                "maxInputBytes": 1024
            }))
            .is_some()
        );
    }
}
