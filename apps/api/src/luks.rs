//! Pure-Rust LUKS1 & LUKS2 (PBKDF2) encrypted disk volume probe and interactive
//! unlock engine.
//!
//! Supports:
//! - LUKS v1 (`aes-xts-plain64`, `aes-cbc-essiv:sha256`, `aes-cbc-plain`,
//!   `aes-cbc-plain64`, `twofish-cbc-plain`, `twofish-cbc-plain64`,
//!   `twofish-xts-plain64`) with `sha1`, `sha256`, or `sha512` PBKDF2 + AF-merge.
//! - LUKS v2 JSON metadata probing and PBKDF2 keyslot unlocking.
//! - Zero external tools and zero secret persistence.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;

use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use crate::direct_image::DiskImageBackend;
use crate::error::{AppError, AppResult};
use crate::image::DiskImageSpec;
use crate::image_content::native_fs::partitions::discover_topology;
use crate::models::{BitlockerProbeResponse, BitlockerVolume};

const LUKS_MAGIC: &[u8; 6] = b"LUKS\xba\xbe";
const LUKS1_KEY_ENABLED: u32 = 0x00AC_71F3;
const MAX_UNLOCK_BYTES: u64 = 16 * 1024 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HashAlg {
    Sha1,
    Sha256,
    Sha512,
}

impl HashAlg {
    fn from_spec(spec: &str) -> Option<Self> {
        match spec.trim().to_ascii_lowercase().as_str() {
            "sha1" => Some(Self::Sha1),
            "sha256" => Some(Self::Sha256),
            "sha512" => Some(Self::Sha512),
            _ => None,
        }
    }

    fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    fn block_len(self) -> usize {
        match self {
            Self::Sha1 | Self::Sha256 => 64,
            Self::Sha512 => 128,
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => sha1_digest(data).to_vec(),
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CipherKind {
    Aes,
    Twofish,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CipherMode {
    XtsPlain64,
    CbcPlain,
    CbcPlain64,
    CbcEssivSha256,
}

fn parse_cipher_and_mode(cipher: &str, mode: &str) -> Option<(CipherKind, CipherMode)> {
    let ck = match cipher.trim().to_ascii_lowercase().as_str() {
        "aes" => CipherKind::Aes,
        "twofish" => CipherKind::Twofish,
        _ => return None,
    };
    let cm = match mode.trim().to_ascii_lowercase().as_str() {
        "xts-plain64" | "xts-plain" => CipherMode::XtsPlain64,
        "cbc-plain" => CipherMode::CbcPlain,
        "cbc-plain64" => CipherMode::CbcPlain64,
        "cbc-essiv:sha256" => CipherMode::CbcEssivSha256,
        _ => return None,
    };
    Some((ck, cm))
}

#[derive(Debug, Clone)]
pub(crate) struct LuksVolumeInfo {
    pub offset: u64,
    pub length: u64,
    pub version: u16,
    pub cipher_desc: String,
    pub uuid: String,
}

/// Probes offset 0 and all MBR/GPT/APM partitions of `spec` for LUKS1/LUKS2 headers.
pub(crate) fn probe_volumes(spec: &DiskImageSpec) -> AppResult<Vec<LuksVolumeInfo>> {
    let Some(backend) = DiskImageBackend::open(&spec.segments, spec.tsk_image_type)
        .map_err(|e| AppError::Unavailable(format!("could not open disk image for LUKS probe: {e}")))?
    else {
        return Ok(Vec::new());
    };
    let total = backend.len();
    let mut candidates: Vec<(u64, u64)> = vec![(0, total)];
    let topo = discover_topology(&backend);
    for p in &topo.partitions {
        if let Some(off) = p.byte_offset() {
            let len = p.byte_length().unwrap_or_else(|| total.saturating_sub(off));
            if !candidates.iter().any(|(o, _)| *o == off) {
                candidates.push((off, len));
            }
        }
    }

    let mut found = Vec::new();
    let mut hdr = [0u8; 592];
    for (off, len) in candidates {
        if off.saturating_add(592) > total {
            continue;
        }
        if backend.read_exact(off, &mut hdr).is_err() {
            continue;
        }
        if &hdr[0..6] != LUKS_MAGIC {
            continue;
        }
        let version = u16::from_be_bytes([hdr[6], hdr[7]]);
        if version == 1 {
            let cipher = cstr(&hdr[8..40]);
            let mode = cstr(&hdr[40..72]);
            let hash = cstr(&hdr[72..104]);
            let uuid = cstr(&hdr[168..208]);
            found.push(LuksVolumeInfo {
                offset: off,
                length: len,
                version: 1,
                cipher_desc: format!("{cipher}-{mode} ({hash})"),
                uuid,
            });
        } else if version == 2 {
            let uuid = cstr(&hdr[168..208]);
            let cipher_desc = read_luks2_json(&backend, off)
                .and_then(|v| {
                    v.pointer("/segments/0/encryption")
                        .and_then(|e| e.as_str())
                        .map(ToOwned::to_owned)
                })
                .unwrap_or_else(|| "luks2".to_owned());
            found.push(LuksVolumeInfo {
                offset: off,
                length: len,
                version: 2,
                cipher_desc,
                uuid,
            });
        }
    }
    Ok(found)
}

/// Returns `Ok(Some(BitlockerProbeResponse))` when LUKS volumes are found in `spec`,
/// integrating directly with the unified Encrypted Volume Unlock dialog.
pub(crate) fn probe_as_unlock_response(
    spec: &DiskImageSpec,
) -> AppResult<Option<BitlockerProbeResponse>> {
    let vols = probe_volumes(spec)?;
    if vols.is_empty() {
        return Ok(None);
    }
    let source_id = format!(
        "luks:{}",
        spec.primary
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "image".into())
    );
    let volumes = vols
        .into_iter()
        .enumerate()
        .map(|(i, v)| BitlockerVolume {
            object_id: format!("luks:{}", v.offset),
            name: format!("LUKS v{} Volume {}", v.version, i + 1),
            path: format!("/luks_vol_{}", i + 1),
            offset: v.offset,
            length: v.length,
            description: format!("LUKS v{} [{}] UUID {}", v.version, v.cipher_desc, v.uuid),
            allocated: true,
        })
        .collect();
    Ok(Some(BitlockerProbeResponse {
        available: true,
        random_access_only: true,
        detected_format: spec.format.to_owned(),
        source_id,
        volumes,
    }))
}

pub(crate) fn is_luks_object_id(object_id: &str) -> bool {
    object_id.starts_with("luks:")
}

/// Unlocks the LUKS volume identified by `volume_object_id` (`"luks:<offset>"`)
/// with `passphrase` and writes the decrypted plaintext volume into `dest_path`.
pub(crate) fn unlock_volume_to_file(
    spec: &DiskImageSpec,
    volume_object_id: &str,
    passphrase: &str,
    dest_path: &Path,
) -> AppResult<u64> {
    let offset: u64 = volume_object_id
        .strip_prefix("luks:")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| AppError::BadRequest("invalid LUKS volume selector".into()))?;
    let backend = DiskImageBackend::open(&spec.segments, spec.tsk_image_type)
        .map_err(|e| AppError::Unavailable(format!("could not open disk image: {e}")))?
        .ok_or_else(|| AppError::Unavailable("unsupported container for LUKS unlock".into()))?;
    unlock_backend_volume_to_file(&backend, offset, passphrase.as_bytes(), dest_path)
}

pub(crate) fn unlock_backend_volume_to_file(
    backend: &DiskImageBackend,
    vol_offset: u64,
    passphrase: &[u8],
    dest_path: &Path,
) -> AppResult<u64> {
    let total = backend.len();
    if vol_offset.saturating_add(592) > total {
        return Err(AppError::BadRequest("LUKS volume header out of bounds".into()));
    }
    let mut hdr = [0u8; 592];
    backend
        .read_exact(vol_offset, &mut hdr)
        .map_err(|e| AppError::Unavailable(format!("failed reading LUKS header: {e}")))?;
    if &hdr[0..6] != LUKS_MAGIC {
        return Err(AppError::BadRequest(
            "selected volume does not contain a LUKS header".into(),
        ));
    }
    let version = u16::from_be_bytes([hdr[6], hdr[7]]);
    let (master_key, cipher, mode, payload_start, payload_len, sector_size) = match version {
        1 => unlock_luks1_header(backend, vol_offset, &hdr, passphrase)?,
        2 => unlock_luks2_header(backend, vol_offset, passphrase)?,
        _ => {
            return Err(AppError::BadRequest(format!(
                "unsupported LUKS version {version}"
            )));
        }
    };

    if payload_len == 0 || payload_len > MAX_UNLOCK_BYTES {
        return Err(AppError::PayloadTooLarge(
            "LUKS payload exceeds maximum unlockable size (16 GiB)".into(),
        ));
    }

    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let part = dest_path.with_extension("raw.part");
    let _ = fs::remove_file(&part);
    let mut out = create_private_file(&part)?;

    let sec = sector_size.max(512) as usize;
    let chunk_sectors = (1024 * 1024 / sec).max(1);
    let mut buf = vec![0u8; chunk_sectors * sec];
    let mut done = 0u64;
    let mut sector_num = 0u64;
    while done < payload_len {
        let to_read = (payload_len - done).min(buf.len() as u64) as usize;
        let aligned = (to_read / sec) * sec;
        if aligned == 0 {
            break;
        }
        backend
            .read_exact(payload_start + done, &mut buf[..aligned])
            .map_err(|e| AppError::Unavailable(format!("failed reading LUKS payload: {e}")))?;
        decrypt_sectors(
            cipher,
            mode,
            &master_key,
            sector_num,
            sec,
            &mut buf[..aligned],
        )?;
        out.write_all(&buf[..aligned])?;
        done += aligned as u64;
        sector_num += (aligned / sec) as u64;
    }
    out.flush()?;
    drop(out);
    fs::rename(&part, dest_path)?;
    Ok(done)
}

fn create_private_file(path: &Path) -> io::Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    opts.open(path)
}

fn unlock_luks1_header(
    backend: &DiskImageBackend,
    vol_offset: u64,
    hdr: &[u8; 592],
    passphrase: &[u8],
) -> AppResult<(Zeroizing<Vec<u8>>, CipherKind, CipherMode, u64, u64, u64)> {
    let cipher_str = cstr(&hdr[8..40]);
    let mode_str = cstr(&hdr[40..72]);
    let hash_str = cstr(&hdr[72..104]);
    let payload_offset_sectors = u32::from_be_bytes(hdr[104..108].try_into().unwrap()) as u64;
    let key_bytes = u32::from_be_bytes(hdr[108..112].try_into().unwrap()) as usize;
    let mk_digest = &hdr[112..132];
    let mk_digest_salt = &hdr[132..164];
    let mk_digest_iter = u32::from_be_bytes(hdr[164..168].try_into().unwrap());

    let (cipher, mode) = parse_cipher_and_mode(&cipher_str, &mode_str).ok_or_else(|| {
        AppError::BadRequest(format!(
            "unsupported LUKS1 cipher/mode '{cipher_str}/{mode_str}'"
        ))
    })?;
    let hash = HashAlg::from_spec(&hash_str).ok_or_else(|| {
        AppError::BadRequest(format!("unsupported LUKS1 hash specification '{hash_str}'"))
    })?;
    if key_bytes == 0 || key_bytes > 128 {
        return Err(AppError::BadRequest("invalid LUKS1 key size".into()));
    }

    for slot in 0..8usize {
        let base = 208 + slot * 48;
        let active = u32::from_be_bytes(hdr[base..base + 4].try_into().unwrap());
        if active != LUKS1_KEY_ENABLED {
            continue;
        }
        let iterations = u32::from_be_bytes(hdr[base + 4..base + 8].try_into().unwrap());
        let salt = &hdr[base + 8..base + 40];
        let km_offset_sectors = u32::from_be_bytes(hdr[base + 40..base + 44].try_into().unwrap()) as u64;
        let stripes = u32::from_be_bytes(hdr[base + 44..base + 48].try_into().unwrap()) as usize;
        if iterations == 0 || stripes == 0 || stripes > 65536 {
            continue;
        }
        let split_len = key_bytes.saturating_mul(stripes);
        let padded_len = (split_len + 511) & !511;
        if padded_len > 16 * 1024 * 1024 {
            continue;
        }
        let km_off = vol_offset.saturating_add(km_offset_sectors.saturating_mul(512));
        if km_off.saturating_add(padded_len as u64) > backend.len() {
            continue;
        }
        let mut af_buf = vec![0u8; padded_len];
        if backend.read_exact(km_off, &mut af_buf).is_err() {
            continue;
        }
        let derived = Zeroizing::new(pbkdf2_hmac(hash, passphrase, salt, iterations, key_bytes));
        if decrypt_sectors(cipher, mode, &derived, 0, 512, &mut af_buf).is_err() {
            continue;
        }
        let candidate_mk = Zeroizing::new(af_merge(&af_buf[..split_len], key_bytes, stripes, hash));
        let check = pbkdf2_hmac(hash, &candidate_mk, mk_digest_salt, mk_digest_iter, 20);
        if constant_time_eq(&check, mk_digest) {
            let payload_start = vol_offset.saturating_add(payload_offset_sectors.saturating_mul(512));
            let payload_len = backend.len().saturating_sub(payload_start);
            return Ok((candidate_mk, cipher, mode, payload_start, payload_len, 512));
        }
    }

    Err(AppError::BadRequest(
        "incorrect LUKS passphrase (did not match any active LUKS1 keyslot)".into(),
    ))
}

fn read_luks2_json(backend: &DiskImageBackend, vol_offset: u64) -> Option<serde_json::Value> {
    let mut bhdr = [0u8; 4096];
    backend.read_exact(vol_offset, &mut bhdr).ok()?;
    if &bhdr[0..6] != LUKS_MAGIC || u16::from_be_bytes([bhdr[6], bhdr[7]]) != 2 {
        return None;
    }
    let hdr_size = u64::from_be_bytes(bhdr[8..16].try_into().ok()?) as usize;
    if hdr_size <= 4096 || hdr_size > 4 * 1024 * 1024 {
        return None;
    }
    let mut json_buf = vec![0u8; hdr_size - 4096];
    backend.read_exact(vol_offset + 4096, &mut json_buf).ok()?;
    let trimmed = json_buf.split(|&b| b == 0).next().unwrap_or(&[]);
    serde_json::from_slice(trimmed).ok()
}

fn unlock_luks2_header(
    backend: &DiskImageBackend,
    vol_offset: u64,
    passphrase: &[u8],
) -> AppResult<(Zeroizing<Vec<u8>>, CipherKind, CipherMode, u64, u64, u64)> {
    let meta = read_luks2_json(backend, vol_offset)
        .ok_or_else(|| AppError::BadRequest("invalid LUKS2 JSON metadata area".into()))?;
    let seg = meta
        .pointer("/segments/0")
        .ok_or_else(|| AppError::BadRequest("LUKS2 metadata missing segment 0".into()))?;
    let enc = seg
        .get("encryption")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let (cipher_str, mode_str) = enc
        .split_once('-')
        .ok_or_else(|| AppError::BadRequest(format!("unsupported LUKS2 encryption '{enc}'")))?;
    let (seg_cipher, seg_mode) = parse_cipher_and_mode(cipher_str, mode_str)
        .ok_or_else(|| AppError::BadRequest(format!("unsupported LUKS2 encryption '{enc}'")))?;
    let seg_offset: u64 = seg
        .get("offset")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| AppError::BadRequest("LUKS2 segment missing offset".into()))?;
    let sector_size = seg
        .get("sector_size")
        .and_then(|v| v.as_u64())
        .unwrap_or(512);
    let payload_start = vol_offset.saturating_add(seg_offset);
    let payload_len = match seg.get("size").and_then(|v| v.as_str()) {
        Some("dynamic") | None => backend.len().saturating_sub(payload_start),
        Some(s) => s
            .parse::<u64>()
            .unwrap_or_else(|_| backend.len().saturating_sub(payload_start))
            .min(backend.len().saturating_sub(payload_start)),
    };

    let digests = meta
        .get("digests")
        .and_then(|v| v.as_object())
        .ok_or_else(|| AppError::BadRequest("LUKS2 metadata missing digests".into()))?;
    let keyslots = meta
        .get("keyslots")
        .and_then(|v| v.as_object())
        .ok_or_else(|| AppError::BadRequest("LUKS2 metadata missing keyslots".into()))?;

    let mut saw_argon2 = false;
    for (slot_id, ks) in keyslots {
        if ks.get("type").and_then(|v| v.as_str()) != Some("luks2") {
            continue;
        }
        let kdf_type = ks.pointer("/kdf/type").and_then(|v| v.as_str()).unwrap_or("");
        if kdf_type != "pbkdf2" {
            if kdf_type.starts_with("argon2") {
                saw_argon2 = true;
            }
            continue;
        }
        let hash_name = ks
            .pointer("/kdf/hash")
            .and_then(|v| v.as_str())
            .unwrap_or("sha256");
        let Some(kdf_hash) = HashAlg::from_spec(hash_name) else {
            continue;
        };
        let iters = ks
            .pointer("/kdf/iterations")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let salt_b64 = ks
            .pointer("/kdf/salt")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let Ok(salt) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, salt_b64)
        else {
            continue;
        };
        let area_enc = ks
            .pointer("/area/encryption")
            .and_then(|v| v.as_str())
            .unwrap_or(enc);
        let Some((ac, am)) = area_enc
            .split_once('-')
            .and_then(|(c, m)| parse_cipher_and_mode(c, m))
        else {
            continue;
        };
        let area_key_size = ks
            .pointer("/area/key_size")
            .and_then(|v| v.as_u64())
            .unwrap_or(32) as usize;
        let key_size = ks.get("key_size").and_then(|v| v.as_u64()).unwrap_or(32) as usize;
        let area_off: u64 = ks
            .pointer("/area/offset")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let stripes = ks
            .pointer("/af/stripes")
            .and_then(|v| v.as_u64())
            .unwrap_or(4000) as usize;
        let af_hash = ks
            .pointer("/af/hash")
            .and_then(|v| v.as_str())
            .and_then(HashAlg::from_spec)
            .unwrap_or(HashAlg::Sha256);
        let split_len = key_size.saturating_mul(stripes);
        let padded_len = (split_len + 511) & !511;
        if padded_len == 0 || padded_len > 16 * 1024 * 1024 {
            continue;
        }
        let mut af_buf = vec![0u8; padded_len];
        if backend
            .read_exact(vol_offset.saturating_add(area_off), &mut af_buf)
            .is_err()
        {
            continue;
        }
        let derived = Zeroizing::new(pbkdf2_hmac(kdf_hash, passphrase, &salt, iters, area_key_size));
        if decrypt_sectors(ac, am, &derived, 0, 512, &mut af_buf).is_err() {
            continue;
        }
        let candidate_mk = Zeroizing::new(af_merge(&af_buf[..split_len], key_size, stripes, af_hash));

        // Verify against any digest referencing this keyslot.
        for dig in digests.values() {
            let matches_slot = dig
                .get("keyslots")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| arr.iter().any(|x| x.as_str() == Some(slot_id.as_str())));
            if !matches_slot || dig.get("type").and_then(|v| v.as_str()) != Some("pbkdf2") {
                continue;
            }
            let Some(dhash) = dig
                .get("hash")
                .and_then(|v| v.as_str())
                .and_then(HashAlg::from_spec)
            else {
                continue;
            };
            let diters = dig.get("iterations").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let Ok(dsalt) = base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                dig.get("salt").and_then(|v| v.as_str()).unwrap_or(""),
            ) else {
                continue;
            };
            let Ok(expected) = base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                dig.get("digest").and_then(|v| v.as_str()).unwrap_or(""),
            ) else {
                continue;
            };
            let computed = pbkdf2_hmac(dhash, &candidate_mk, &dsalt, diters, expected.len());
            if constant_time_eq(&computed, &expected) {
                return Ok((
                    candidate_mk,
                    seg_cipher,
                    seg_mode,
                    payload_start,
                    payload_len,
                    sector_size,
                ));
            }
        }
    }

    if saw_argon2 {
        return Err(AppError::BadRequest(
            "LUKS2 volume uses Argon2 keyslot(s) which are not yet supported in pure-Rust offline unlock; only PBKDF2 LUKS1/LUKS2 keyslots are currently supported".into(),
        ));
    }
    Err(AppError::BadRequest(
        "incorrect LUKS passphrase (did not match any active LUKS2 keyslot)".into(),
    ))
}

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_owned()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---------- Pure-Rust SHA-1, HMAC, PBKDF2, AF-merge ----------

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    let mut w = [0u32; 80];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, &word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac(alg: HashAlg, key: &[u8], msg: &[u8]) -> Vec<u8> {
    let bsz = alg.block_len();
    let mut k = vec![0u8; bsz];
    if key.len() > bsz {
        let kh = alg.hash(key);
        k[..kh.len()].copy_from_slice(&kh);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = vec![0x36u8; bsz];
    let mut opad = vec![0x5cu8; bsz];
    for i in 0..bsz {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    ipad.extend_from_slice(msg);
    let inner = alg.hash(&ipad);
    opad.extend_from_slice(&inner);
    alg.hash(&opad)
}

fn pbkdf2_hmac(alg: HashAlg, password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    let hlen = alg.digest_len();
    let blocks = dk_len.div_ceil(hlen);
    let mut dk = Vec::with_capacity(blocks * hlen);
    for blk in 1..=(blocks as u32) {
        let mut s = Vec::with_capacity(salt.len() + 4);
        s.extend_from_slice(salt);
        s.extend_from_slice(&blk.to_be_bytes());
        let mut u = hmac(alg, password, &s);
        let mut t = u.clone();
        for _ in 1..iterations {
            u = hmac(alg, password, &u);
            for (ti, ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= *ui;
            }
        }
        dk.extend_from_slice(&t);
    }
    dk.truncate(dk_len);
    dk
}

fn af_diffuse(data: &mut [u8], alg: HashAlg) {
    let dlen = alg.digest_len();
    let full = data.len() / dlen;
    let rem = data.len() % dlen;
    for i in 0..full {
        let mut inp = Vec::with_capacity(4 + dlen);
        inp.extend_from_slice(&(i as u32).to_be_bytes());
        inp.extend_from_slice(&data[i * dlen..(i + 1) * dlen]);
        let h = alg.hash(&inp);
        data[i * dlen..(i + 1) * dlen].copy_from_slice(&h);
    }
    if rem > 0 {
        let mut inp = Vec::with_capacity(4 + rem);
        inp.extend_from_slice(&(full as u32).to_be_bytes());
        inp.extend_from_slice(&data[full * dlen..]);
        let h = alg.hash(&inp);
        data[full * dlen..].copy_from_slice(&h[..rem]);
    }
}

fn af_merge(src: &[u8], blocksize: usize, stripes: usize, alg: HashAlg) -> Vec<u8> {
    let mut d = vec![0u8; blocksize];
    for i in 0..stripes.saturating_sub(1) {
        let stripe = &src[i * blocksize..(i + 1) * blocksize];
        for (di, si) in d.iter_mut().zip(stripe.iter()) {
            *di ^= *si;
        }
        af_diffuse(&mut d, alg);
    }
    if stripes > 0 {
        let last = &src[(stripes - 1) * blocksize..stripes * blocksize];
        for (di, si) in d.iter_mut().zip(last.iter()) {
            *di ^= *si;
        }
    }
    d
}

// ---------- Sector Decryption (XTS / CBC-plain / CBC-ESSIV) ----------

trait BlockCipher {
    fn encrypt_block(&self, block: &mut [u8; 16]);
    fn decrypt_block(&self, block: &mut [u8; 16]);
}

fn build_cipher(kind: CipherKind, key: &[u8]) -> AppResult<Box<dyn BlockCipher>> {
    match kind {
        CipherKind::Aes => Ok(Box::new(AesCipher::new(key)?)),
        CipherKind::Twofish => Ok(Box::new(TwofishCipher::new(key)?)),
    }
}

fn decrypt_sectors(
    kind: CipherKind,
    mode: CipherMode,
    key: &[u8],
    start_sector: u64,
    sector_size: usize,
    buf: &mut [u8],
) -> AppResult<()> {
    match mode {
        CipherMode::XtsPlain64 => {
            if key.len() % 2 != 0 {
                return Err(AppError::BadRequest("XTS key length must be even".into()));
            }
            let half = key.len() / 2;
            let data_cipher = build_cipher(kind, &key[..half])?;
            let tweak_cipher = build_cipher(kind, &key[half..])?;
            for (s_idx, sector) in buf.chunks_exact_mut(sector_size).enumerate() {
                let mut tweak = [0u8; 16];
                tweak[..8].copy_from_slice(&(start_sector + s_idx as u64).to_le_bytes());
                tweak_cipher.encrypt_block(&mut tweak);
                for blk in sector.chunks_exact_mut(16) {
                    let b: &mut [u8; 16] = blk.try_into().unwrap();
                    for i in 0..16 {
                        b[i] ^= tweak[i];
                    }
                    data_cipher.decrypt_block(b);
                    for i in 0..16 {
                        b[i] ^= tweak[i];
                    }
                    gf128_mul_alpha(&mut tweak);
                }
            }
            Ok(())
        }
        CipherMode::CbcPlain | CipherMode::CbcPlain64 | CipherMode::CbcEssivSha256 => {
            let cipher = build_cipher(kind, key)?;
            let essiv_cipher = if mode == CipherMode::CbcEssivSha256 {
                let h = Sha256::digest(key);
                Some(build_cipher(kind, &h)?)
            } else {
                None
            };
            for (s_idx, sector) in buf.chunks_exact_mut(sector_size).enumerate() {
                let sec_no = start_sector + s_idx as u64;
                let mut iv = [0u8; 16];
                match mode {
                    CipherMode::CbcPlain => iv[..4].copy_from_slice(&(sec_no as u32).to_le_bytes()),
                    CipherMode::CbcPlain64 | CipherMode::CbcEssivSha256 => {
                        iv[..8].copy_from_slice(&sec_no.to_le_bytes());
                    }
                    CipherMode::XtsPlain64 => unreachable!(),
                }
                if let Some(ec) = &essiv_cipher {
                    ec.encrypt_block(&mut iv);
                }
                for blk in sector.chunks_exact_mut(16) {
                    let ct: [u8; 16] = blk.try_into().unwrap();
                    let b: &mut [u8; 16] = blk.try_into().unwrap();
                    cipher.decrypt_block(b);
                    for i in 0..16 {
                        b[i] ^= iv[i];
                    }
                    iv = ct;
                }
            }
            Ok(())
        }
    }
}

#[inline]
fn gf128_mul_alpha(t: &mut [u8; 16]) {
    let mut carry = 0u8;
    for byte in t.iter_mut() {
        let next_carry = *byte >> 7;
        *byte = (*byte << 1) | carry;
        carry = next_carry;
    }
    if carry != 0 {
        t[0] ^= 0x87;
    }
}

// ---------- Pure-Rust AES-128/192/256 (FIPS-197) ----------

const AES_SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

const AES_INV_SBOX: [u8; 256] = [
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
];

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

struct AesCipher {
    rounds: usize,
    round_keys: Vec<[u8; 16]>,
}

impl AesCipher {
    fn new(key: &[u8]) -> AppResult<Self> {
        let nk = match key.len() {
            16 => 4,
            24 => 6,
            32 => 8,
            _ => return Err(AppError::BadRequest("invalid AES key length".into())),
        };
        let nr = nk + 6;
        let mut w = vec![0u32; 4 * (nr + 1)];
        for i in 0..nk {
            w[i] = u32::from_be_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in nk..w.len() {
            let mut temp = w[i - 1];
            if i % nk == 0 {
                temp = sub_word(temp.rotate_left(8)) ^ ((AES_RCON[i / nk - 1] as u32) << 24);
            } else if nk > 6 && i % nk == 4 {
                temp = sub_word(temp);
            }
            w[i] = w[i - nk] ^ temp;
        }
        let mut round_keys = Vec::with_capacity(nr + 1);
        for r in 0..=nr {
            let mut rk = [0u8; 16];
            for c in 0..4 {
                rk[c * 4..c * 4 + 4].copy_from_slice(&w[r * 4 + c].to_be_bytes());
            }
            round_keys.push(rk);
        }
        Ok(Self {
            rounds: nr,
            round_keys,
        })
    }
}

#[inline]
fn sub_word(x: u32) -> u32 {
    let b = x.to_be_bytes();
    u32::from_be_bytes([
        AES_SBOX[b[0] as usize],
        AES_SBOX[b[1] as usize],
        AES_SBOX[b[2] as usize],
        AES_SBOX[b[3] as usize],
    ])
}

#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 }
}

#[inline]
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

impl BlockCipher for AesCipher {
    fn encrypt_block(&self, s: &mut [u8; 16]) {
        for i in 0..16 {
            s[i] ^= self.round_keys[0][i];
        }
        for r in 1..=self.rounds {
            for b in s.iter_mut() {
                *b = AES_SBOX[*b as usize];
            }
            // ShiftRows
            let t = *s;
            s[1] = t[5]; s[5] = t[9]; s[9] = t[13]; s[13] = t[1];
            s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
            s[3] = t[15]; s[7] = t[3]; s[11] = t[7]; s[15] = t[11];
            if r < self.rounds {
                for c in 0..4 {
                    let i = c * 4;
                    let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                    let xor = a0 ^ a1 ^ a2 ^ a3;
                    s[i] ^= xor ^ xtime(a0 ^ a1);
                    s[i + 1] ^= xor ^ xtime(a1 ^ a2);
                    s[i + 2] ^= xor ^ xtime(a2 ^ a3);
                    s[i + 3] ^= xor ^ xtime(a3 ^ a0);
                }
            }
            for i in 0..16 {
                s[i] ^= self.round_keys[r][i];
            }
        }
    }

    fn decrypt_block(&self, s: &mut [u8; 16]) {
        for i in 0..16 {
            s[i] ^= self.round_keys[self.rounds][i];
        }
        for r in (0..self.rounds).rev() {
            // InvShiftRows
            let t = *s;
            s[1] = t[13]; s[5] = t[1]; s[9] = t[5]; s[13] = t[9];
            s[2] = t[10]; s[6] = t[14]; s[10] = t[2]; s[14] = t[6];
            s[3] = t[7]; s[7] = t[11]; s[11] = t[15]; s[15] = t[3];
            for b in s.iter_mut() {
                *b = AES_INV_SBOX[*b as usize];
            }
            for i in 0..16 {
                s[i] ^= self.round_keys[r][i];
            }
            if r > 0 {
                for c in 0..4 {
                    let i = c * 4;
                    let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                    s[i] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
                    s[i + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
                    s[i + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
                    s[i + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
                }
            }
        }
    }
}

// ---------- Pure-Rust Twofish-128/192/256 ----------

const Q0_T: [[u8; 16]; 4] = [
    [0x8,0x1,0x7,0xd,0x6,0xf,0x3,0x2,0x0,0xb,0x5,0x9,0xe,0xc,0xa,0x4],
    [0xe,0xc,0xb,0x8,0x1,0x2,0x3,0x5,0xf,0x4,0xa,0x6,0x7,0x0,0x9,0xd],
    [0xb,0xa,0x5,0xe,0x6,0xd,0x9,0x0,0xc,0x8,0xf,0x3,0x2,0x4,0x7,0x1],
    [0xd,0x7,0xf,0x4,0x1,0x2,0x6,0xe,0x9,0xb,0x3,0x0,0x8,0x5,0xc,0xa],
];
const Q1_T: [[u8; 16]; 4] = [
    [0x2,0x8,0xb,0xd,0xf,0x7,0x6,0xe,0x3,0x1,0x9,0x4,0x0,0xa,0xc,0x5],
    [0x1,0xe,0x2,0xb,0x4,0xc,0x3,0x7,0x6,0xd,0xa,0x5,0xf,0x9,0x0,0x8],
    [0x4,0xc,0x7,0x5,0x1,0x6,0x9,0xa,0x0,0xe,0xd,0x8,0x2,0xb,0x3,0xf],
    [0xb,0x9,0x5,0x1,0xc,0x3,0xd,0xe,0x6,0x4,0x7,0xf,0x2,0x0,0x8,0xa],
];
const RS_MAT: [[u8; 8]; 4] = [
    [0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E],
    [0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5],
    [0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19],
    [0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03],
];
const MDS_MAT: [[u8; 4]; 4] = [
    [0x01, 0xEF, 0x5B, 0x5B],
    [0x5B, 0xEF, 0xEF, 0x01],
    [0xEF, 0x5B, 0x01, 0xEF],
    [0xEF, 0x01, 0xEF, 0x5B],
];

fn tf_q(t: &[[u8; 16]; 4], x: u8) -> u8 {
    let a0 = x >> 4;
    let b0 = x & 0xF;
    let a1 = a0 ^ b0;
    let b1 = a0 ^ ((b0 >> 1) | ((b0 & 1) << 3)) ^ ((8 * a0) & 0xF);
    let a2 = t[0][a1 as usize];
    let b2 = t[1][b1 as usize];
    let a3 = a2 ^ b2;
    let b3 = a2 ^ ((b2 >> 1) | ((b2 & 1) << 3)) ^ ((8 * a2) & 0xF);
    let a4 = t[2][a3 as usize];
    let b4 = t[3][b3 as usize];
    (b4 << 4) | a4
}

fn gf_mul_poly(mut a: u8, mut b: u8, poly: u16) -> u8 {
    let mut r = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            r ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= (poly & 0xFF) as u8;
        }
        b >>= 1;
    }
    r
}

fn tf_h(x: u32, l: &[u32]) -> u32 {
    let mut y = x.to_le_bytes();
    let k = l.len();
    let lb = |idx: usize| l[idx].to_le_bytes();
    if k == 4 {
        let l3 = lb(3);
        y[0] = tf_q(&Q1_T, y[0]) ^ l3[0];
        y[1] = tf_q(&Q0_T, y[1]) ^ l3[1];
        y[2] = tf_q(&Q0_T, y[2]) ^ l3[2];
        y[3] = tf_q(&Q1_T, y[3]) ^ l3[3];
    }
    if k >= 3 {
        let l2 = lb(2);
        y[0] = tf_q(&Q1_T, y[0]) ^ l2[0];
        y[1] = tf_q(&Q1_T, y[1]) ^ l2[1];
        y[2] = tf_q(&Q0_T, y[2]) ^ l2[2];
        y[3] = tf_q(&Q0_T, y[3]) ^ l2[3];
    }
    let l1 = lb(1);
    let l0 = lb(0);
    y[0] = tf_q(&Q1_T, tf_q(&Q0_T, tf_q(&Q0_T, y[0]) ^ l1[0]) ^ l0[0]);
    y[1] = tf_q(&Q0_T, tf_q(&Q0_T, tf_q(&Q1_T, y[1]) ^ l1[1]) ^ l0[1]);
    y[2] = tf_q(&Q1_T, tf_q(&Q1_T, tf_q(&Q0_T, y[2]) ^ l1[2]) ^ l0[2]);
    y[3] = tf_q(&Q0_T, tf_q(&Q1_T, tf_q(&Q1_T, y[3]) ^ l1[3]) ^ l0[3]);
    let mut z = [0u8; 4];
    for r in 0..4 {
        let mut acc = 0u8;
        for c in 0..4 {
            acc ^= gf_mul_poly(MDS_MAT[r][c], y[c], 0x169);
        }
        z[r] = acc;
    }
    u32::from_le_bytes(z)
}

struct TwofishCipher {
    k_sub: [u32; 40],
    s_box: [[u32; 256]; 4],
}

impl TwofishCipher {
    fn new(key: &[u8]) -> AppResult<Self> {
        let mut padded = [0u8; 32];
        let k_words = match key.len() {
            16 => 2,
            24 => 3,
            32 => 4,
            _ => return Err(AppError::BadRequest("invalid Twofish key length".into())),
        };
        padded[..key.len()].copy_from_slice(key);
        let mut me = Vec::with_capacity(k_words);
        let mut mo = Vec::with_capacity(k_words);
        let mut s_vec = Vec::with_capacity(k_words);
        for i in 0..k_words {
            me.push(u32::from_le_bytes(padded[i * 8..i * 8 + 4].try_into().unwrap()));
            mo.push(u32::from_le_bytes(padded[i * 8 + 4..i * 8 + 8].try_into().unwrap()));
        }
        for i in (0..k_words).rev() {
            let chunk = &padded[i * 8..i * 8 + 8];
            let mut sb = [0u8; 4];
            for r in 0..4 {
                let mut acc = 0u8;
                for c in 0..8 {
                    acc ^= gf_mul_poly(RS_MAT[r][c], chunk[c], 0x14D);
                }
                sb[r] = acc;
            }
            s_vec.push(u32::from_le_bytes(sb));
        }
        let mut k_sub = [0u32; 40];
        let rho = 0x0101_0101u32;
        for i in 0..20 {
            let a = tf_h((2 * i as u32).wrapping_mul(rho), &me);
            let b = tf_h((2 * i as u32 + 1).wrapping_mul(rho), &mo).rotate_left(8);
            k_sub[2 * i] = a.wrapping_add(b);
            k_sub[2 * i + 1] = a.wrapping_add(b.wrapping_mul(2)).rotate_left(9);
        }
        let mut s_box = [[0u32; 256]; 4];
        for b in 0..256u32 {
            s_box[0][b as usize] = tf_h(b, &s_vec);
            s_box[1][b as usize] = tf_h(b << 8, &s_vec);
            s_box[2][b as usize] = tf_h(b << 16, &s_vec);
            s_box[3][b as usize] = tf_h(b << 24, &s_vec);
        }
        // Fix MDS contribution per byte lane by recomputing via full tf_h on zeroed other lanes
        // Note: tf_h(b << 8*j, &s_vec) includes non-zero q-box outputs on zero lanes; compute exact MDS per byte!
        let lb_s = |idx: usize| s_vec[idx].to_le_bytes();
        for b in 0..=255u8 {
            for lane in 0..4usize {
                let mut v = b;
                if s_vec.len() == 4 {
                    let s3 = lb_s(3)[lane];
                    v = tf_q(if lane == 0 || lane == 3 { &Q1_T } else { &Q0_T }, v) ^ s3;
                }
                if s_vec.len() >= 3 {
                    let s2 = lb_s(2)[lane];
                    v = tf_q(if lane == 0 || lane == 1 { &Q1_T } else { &Q0_T }, v) ^ s2;
                }
                let s1 = lb_s(1)[lane];
                let s0 = lb_s(0)[lane];
                v = match lane {
                    0 => tf_q(&Q1_T, tf_q(&Q0_T, tf_q(&Q0_T, v) ^ s1) ^ s0),
                    1 => tf_q(&Q0_T, tf_q(&Q0_T, tf_q(&Q1_T, v) ^ s1) ^ s0),
                    2 => tf_q(&Q1_T, tf_q(&Q1_T, tf_q(&Q0_T, v) ^ s1) ^ s0),
                    _ => tf_q(&Q0_T, tf_q(&Q1_T, tf_q(&Q1_T, v) ^ s1) ^ s0),
                };
                let mut col = [0u8; 4];
                for r in 0..4 {
                    col[r] = gf_mul_poly(MDS_MAT[r][lane], v, 0x169);
                }
                s_box[lane][b as usize] = u32::from_le_bytes(col);
            }
        }
        Ok(Self { k_sub, s_box })
    }

    #[inline]
    fn g(&self, x: u32) -> u32 {
        let b = x.to_le_bytes();
        self.s_box[0][b[0] as usize]
            ^ self.s_box[1][b[1] as usize]
            ^ self.s_box[2][b[2] as usize]
            ^ self.s_box[3][b[3] as usize]
    }
}

impl BlockCipher for TwofishCipher {
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut r = [
            u32::from_le_bytes(block[0..4].try_into().unwrap()) ^ self.k_sub[0],
            u32::from_le_bytes(block[4..8].try_into().unwrap()) ^ self.k_sub[1],
            u32::from_le_bytes(block[8..12].try_into().unwrap()) ^ self.k_sub[2],
            u32::from_le_bytes(block[12..16].try_into().unwrap()) ^ self.k_sub[3],
        ];
        for round in 0..16 {
            let t0 = self.g(r[0]);
            let t1 = self.g(r[1].rotate_left(8));
            let f0 = t0.wrapping_add(t1).wrapping_add(self.k_sub[2 * round + 8]);
            let f1 = t0
                .wrapping_add(t1.wrapping_mul(2))
                .wrapping_add(self.k_sub[2 * round + 9]);
            let c2 = (r[2] ^ f0).rotate_right(1);
            let c3 = r[3].rotate_left(1) ^ f1;
            r = [c2, c3, r[0], r[1]];
        }
        let out = [
            r[2] ^ self.k_sub[4],
            r[3] ^ self.k_sub[5],
            r[0] ^ self.k_sub[6],
            r[1] ^ self.k_sub[7],
        ];
        for i in 0..4 {
            block[i * 4..i * 4 + 4].copy_from_slice(&out[i].to_le_bytes());
        }
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        let mut r = [
            u32::from_le_bytes(block[0..4].try_into().unwrap()) ^ self.k_sub[4],
            u32::from_le_bytes(block[4..8].try_into().unwrap()) ^ self.k_sub[5],
            u32::from_le_bytes(block[8..12].try_into().unwrap()) ^ self.k_sub[6],
            u32::from_le_bytes(block[12..16].try_into().unwrap()) ^ self.k_sub[7],
        ];
        for round in (0..16).rev() {
            let t0 = self.g(r[0]);
            let t1 = self.g(r[1].rotate_left(8));
            let f0 = t0.wrapping_add(t1).wrapping_add(self.k_sub[2 * round + 8]);
            let f1 = t0
                .wrapping_add(t1.wrapping_mul(2))
                .wrapping_add(self.k_sub[2 * round + 9]);
            let p2 = r[2].rotate_left(1) ^ f0;
            let p3 = (r[3] ^ f1).rotate_right(1);
            r = [p2, p3, r[0], r[1]];
        }
        let out = [
            r[2] ^ self.k_sub[0],
            r[3] ^ self.k_sub[1],
            r[0] ^ self.k_sub[2],
            r[1] ^ self.k_sub[3],
        ];
        for i in 0..4 {
            block[i * 4..i * 4 + 4].copy_from_slice(&out[i].to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_128_and_twofish_round_trip() {
        // FIPS-197 Appendix B AES-128 vector
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let pt = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let ct_expected = [
            0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a,
            0x0b, 0x32,
        ];
        let aes = AesCipher::new(&key).unwrap();
        let mut blk = pt;
        aes.encrypt_block(&mut blk);
        assert_eq!(blk, ct_expected);
        aes.decrypt_block(&mut blk);
        assert_eq!(blk, pt);

        // Twofish-128 standard zero-key zero-plaintext vector: 9F589F5CF6122C32B6BFEC2F2AE8C35A
        let tf = TwofishCipher::new(&[0u8; 16]).unwrap();
        let mut tblk = [0u8; 16];
        tf.encrypt_block(&mut tblk);
        assert_eq!(
            tblk,
            [
                0x9f, 0x58, 0x9f, 0x5c, 0xf6, 0x12, 0x2c, 0x32, 0xb6, 0xbf, 0xec, 0x2f, 0x2a,
                0xe8, 0xc3, 0x5a
            ]
        );
        tf.decrypt_block(&mut tblk);
        assert_eq!(tblk, [0u8; 16]);
    }

    #[test]
    fn pbkdf2_and_luks1_unlock_end_to_end() {
        // RFC 6070 PBKDF2-HMAC-SHA1 test vector (c=1)
        let dk = pbkdf2_hmac(HashAlg::Sha1, b"password", b"salt", 1, 20);
        assert_eq!(
            dk,
            [
                0x0c, 0x60, 0xc8, 0x0f, 0x96, 0x1f, 0x0e, 0x71, 0xf3, 0xa9, 0xb5, 0x24, 0xaf,
                0x60, 0x12, 0x06, 0x2f, 0xe0, 0x37, 0xa6
            ]
        );

        // Build a synthetic LUKS1 volume (aes-xts-plain64, sha256, 1 stripe for fast unit test).
        let mk = [0x42u8; 32];
        let salt = [0x11u8; 32];
        let mk_salt = [0x22u8; 32];
        let pass = b"martyrdom-secret";
        let mk_digest = pbkdf2_hmac(HashAlg::Sha256, &mk, &mk_salt, 10, 20);
        let slot_key = pbkdf2_hmac(HashAlg::Sha256, pass, &salt, 10, 32);

        // Encrypt 1-stripe AF key material (padded to 512 bytes) with aes-xts-plain64
        let mut km_sec = vec![0u8; 512];
        km_sec[..32].copy_from_slice(&mk);
        encrypt_xts_for_test(CipherKind::Aes, &slot_key, 0, &mut km_sec);

        // Encrypt 1024-byte payload
        let mut pt_payload = vec![0u8; 1024];
        pt_payload[..15].copy_from_slice(b"MARTYRDOM-LUKS!");
        let mut ct_payload = pt_payload.clone();
        encrypt_xts_for_test(CipherKind::Aes, &mk, 0, &mut ct_payload);

        let mut img = vec![0u8; 4096 + 1024];
        img[0..6].copy_from_slice(LUKS_MAGIC);
        img[6..8].copy_from_slice(&1u16.to_be_bytes());
        img[8..11].copy_from_slice(b"aes");
        img[40..51].copy_from_slice(b"xts-plain64");
        img[72..78].copy_from_slice(b"sha256");
        img[104..108].copy_from_slice(&8u32.to_be_bytes()); // payload at sector 8 (4096)
        img[108..112].copy_from_slice(&32u32.to_be_bytes());
        img[112..132].copy_from_slice(&mk_digest);
        img[132..164].copy_from_slice(&mk_salt);
        img[164..168].copy_from_slice(&10u32.to_be_bytes());
        // Slot 0
        img[208..212].copy_from_slice(&LUKS1_KEY_ENABLED.to_be_bytes());
        img[212..216].copy_from_slice(&10u32.to_be_bytes());
        img[216..248].copy_from_slice(&salt);
        img[248..252].copy_from_slice(&4u32.to_be_bytes()); // km at sector 4 (2048)
        img[252..256].copy_from_slice(&1u32.to_be_bytes()); // 1 stripe
        img[2048..2560].copy_from_slice(&km_sec);
        img[4096..5120].copy_from_slice(&ct_payload);

        let backend = DiskImageBackend::from_bytes(img);
        let tmp = tempfile::tempdir().unwrap();
        let out_wrong = tmp.path().join("wrong.raw");
        assert!(unlock_backend_volume_to_file(&backend, 0, b"wrong-pass", &out_wrong).is_err());

        let out_ok = tmp.path().join("unlocked.raw");
        let n = unlock_backend_volume_to_file(&backend, 0, pass, &out_ok).unwrap();
        assert_eq!(n, 1024);
        assert_eq!(fs::read(&out_ok).unwrap(), pt_payload);
    }

    fn encrypt_xts_for_test(kind: CipherKind, key: &[u8], start_sector: u64, buf: &mut [u8]) {
        let half = key.len() / 2;
        let dc = build_cipher(kind, &key[..half]).unwrap();
        let tc = build_cipher(kind, &key[half..]).unwrap();
        for (s_idx, sector) in buf.chunks_exact_mut(512).enumerate() {
            let mut tweak = [0u8; 16];
            tweak[..8].copy_from_slice(&(start_sector + s_idx as u64).to_le_bytes());
            tc.encrypt_block(&mut tweak);
            for blk in sector.chunks_exact_mut(16) {
                let b: &mut [u8; 16] = blk.try_into().unwrap();
                for i in 0..16 {
                    b[i] ^= tweak[i];
                }
                dc.encrypt_block(b);
                for i in 0..16 {
                    b[i] ^= tweak[i];
                }
                gf128_mul_alpha(&mut tweak);
            }
        }
    }
}
