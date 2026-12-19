//! Offline VeraCrypt and TrueCrypt 512-byte encrypted volume header verifier.
//!
//! VeraCrypt and TrueCrypt headers are cryptographically indistinguishable from
//! random bytes without a valid passphrase. When an examiner supplies an ephemeral
//! passphrase, this module verifies it offline against the primary header (offset 0)
//! and optional hidden volume header (offset 65536) using PBKDF2-HMAC-SHA512 / SHA-256
//! and IEEE 1619 AES-256-XTS (data unit 0), authenticating the `"VERA"` / `"TRUE"`
//! magic plus both the header-field CRC-32 and key-area CRC-32 (96 bits total).
//!
//! Master key material (bytes 256..512) is zeroized immediately upon verification
//! and is never emitted.

use std::sync::atomic::{AtomicBool, Ordering};

use pbkdf2::pbkdf2_hmac;
use sha2::{Sha256, Sha512};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::xts::Aes256Xts;

pub const VERACRYPT_HEADER_SIZE: usize = 512;
pub const VERACRYPT_SALT_SIZE: usize = 64;
pub const VERACRYPT_ENCRYPTED_HEADER_SIZE: usize = 448;
pub const VERACRYPT_HIDDEN_HEADER_OFFSET: usize = 65_536;
pub const VERACRYPT_PREFIX_BYTES: usize = 131_072;

pub const VERACRYPT_MAGIC: &[u8; 4] = b"VERA";
pub const TRUECRYPT_MAGIC: &[u8; 4] = b"TRUE";

pub const VERACRYPT_DEFAULT_ITERATIONS: u32 = 500_000;
pub const TRUECRYPT_DEFAULT_ITERATIONS: u32 = 1_000;
pub const MAX_VERACRYPT_PIM: u32 = 5_000;
pub const MAX_VERACRYPT_ITERATIONS: u32 = 5_000_000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VeraCryptError {
    #[error("input is smaller than a 512-byte volume header")]
    TooSmall,
    #[error("VeraCrypt KDF parameters exceed safety limits")]
    WorkFactorLimit,
    #[error("operation cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VeraCryptFormat {
    VeraCrypt,
    TrueCrypt,
}

impl VeraCryptFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VeraCrypt => "veracrypt",
            Self::TrueCrypt => "truecrypt",
        }
    }

    pub fn magic(self) -> &'static [u8; 4] {
        match self {
            Self::VeraCrypt => VERACRYPT_MAGIC,
            Self::TrueCrypt => TRUECRYPT_MAGIC,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VeraCryptFormatPreference {
    Auto,
    VeraCrypt,
    TrueCrypt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VeraCryptHash {
    Sha512,
    Sha256,
}

impl VeraCryptHash {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha512 => "sha512",
            Self::Sha256 => "sha256",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VeraCryptHashPreference {
    Auto,
    Sha512,
    Sha256,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderLocation {
    Primary,
    Hidden,
}

impl HeaderLocation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Hidden => "hidden",
        }
    }

    pub fn offset(self) -> u64 {
        match self {
            Self::Primary => 0,
            Self::Hidden => VERACRYPT_HIDDEN_HEADER_OFFSET as u64,
        }
    }
}

/// Verified VeraCrypt / TrueCrypt volume header metadata (master keys excluded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedVeraCryptHeader {
    pub format: VeraCryptFormat,
    pub header_location: HeaderLocation,
    pub header_version: u16,
    pub min_program_version: u16,
    pub hidden_volume_size: u64,
    pub volume_size: u64,
    pub encrypted_area_start: u64,
    pub encrypted_area_length: u64,
    pub flags: u32,
    pub sector_size: u32,
    pub kdf_hash: VeraCryptHash,
    pub kdf_iterations: u32,
    pub pim: Option<u32>,
}

/// Parameters controlling VeraCrypt/TrueCrypt header verification.
#[derive(Debug, Clone, Copy)]
pub struct VeraCryptVerifyOptions {
    pub format_preference: VeraCryptFormatPreference,
    pub hash_preference: VeraCryptHashPreference,
    pub pim: Option<u32>,
    pub iterations_override: Option<u32>,
    pub prefer_truecrypt_first: bool,
}

/// Compute VeraCrypt PBKDF2 iterations from an optional PIM value (non-system volume).
pub fn veracrypt_iterations_for_pim(pim: Option<u32>) -> Result<u32, VeraCryptError> {
    match pim {
        None => Ok(VERACRYPT_DEFAULT_ITERATIONS),
        Some(p) if (1..=MAX_VERACRYPT_PIM).contains(&p) => {
            15_000u32
                .checked_add(p.checked_mul(1_000).ok_or(VeraCryptError::WorkFactorLimit)?)
                .ok_or(VeraCryptError::WorkFactorLimit)
        }
        Some(_) => Err(VeraCryptError::WorkFactorLimit),
    }
}

/// Attempt to verify an examiner-supplied passphrase against a VeraCrypt/TrueCrypt
/// container prefix (checking primary header at offset 0 and hidden header at offset 65536).
pub fn verify_veracrypt_prefix(
    prefix: &[u8],
    passphrase: &[u8],
    opts: &VeraCryptVerifyOptions,
    cancelled: &AtomicBool,
) -> Result<Option<VerifiedVeraCryptHeader>, VeraCryptError> {
    if prefix.len() < VERACRYPT_HEADER_SIZE {
        return Err(VeraCryptError::TooSmall);
    }

    let attempts = build_kdf_schedule(opts)?;
    let locations: Vec<(HeaderLocation, &[u8])> = {
        let mut locs = vec![(HeaderLocation::Primary, &prefix[..VERACRYPT_HEADER_SIZE])];
        if prefix.len() >= VERACRYPT_HIDDEN_HEADER_OFFSET + VERACRYPT_HEADER_SIZE {
            locs.push((
                HeaderLocation::Hidden,
                &prefix[VERACRYPT_HIDDEN_HEADER_OFFSET
                    ..VERACRYPT_HIDDEN_HEADER_OFFSET + VERACRYPT_HEADER_SIZE],
            ));
        }
        locs
    };

    for (location, header_slice) in locations {
        for attempt in &attempts {
            if cancelled.load(Ordering::Relaxed) {
                return Err(VeraCryptError::Cancelled);
            }
            if let Some(verified) = try_decrypt_single_header(
                header_slice,
                location,
                passphrase,
                attempt.hash,
                attempt.iterations,
                attempt.allow_veracrypt,
                attempt.allow_truecrypt,
                if attempt.allow_veracrypt {
                    opts.pim
                } else {
                    None
                },
            ) {
                return Ok(Some(verified));
            }
        }
    }

    Ok(None)
}

#[derive(Debug, Clone, Copy)]
struct KdfAttempt {
    hash: VeraCryptHash,
    iterations: u32,
    allow_veracrypt: bool,
    allow_truecrypt: bool,
}

fn build_kdf_schedule(opts: &VeraCryptVerifyOptions) -> Result<Vec<KdfAttempt>, VeraCryptError> {
    if let Some(iter) = opts.iterations_override
        && (iter == 0 || iter > MAX_VERACRYPT_ITERATIONS)
    {
        return Err(VeraCryptError::WorkFactorLimit);
    }

    let hashes: Vec<VeraCryptHash> = match opts.hash_preference {
        VeraCryptHashPreference::Auto => vec![VeraCryptHash::Sha512, VeraCryptHash::Sha256],
        VeraCryptHashPreference::Sha512 => vec![VeraCryptHash::Sha512],
        VeraCryptHashPreference::Sha256 => vec![VeraCryptHash::Sha256],
    };

    let mut attempts = Vec::new();
    let vc_iter = match opts.iterations_override {
        Some(i) => i,
        None => veracrypt_iterations_for_pim(opts.pim)?,
    };
    let tc_iter = opts.iterations_override.unwrap_or(TRUECRYPT_DEFAULT_ITERATIONS);

    match opts.format_preference {
        VeraCryptFormatPreference::VeraCrypt => {
            for hash in hashes {
                attempts.push(KdfAttempt {
                    hash,
                    iterations: vc_iter,
                    allow_veracrypt: true,
                    allow_truecrypt: false,
                });
            }
        }
        VeraCryptFormatPreference::TrueCrypt => {
            // TrueCrypt standard PBKDF2 hash is SHA-512; also honor explicit hash choice
            for hash in hashes {
                if opts.hash_preference == VeraCryptHashPreference::Auto
                    && hash != VeraCryptHash::Sha512
                {
                    continue;
                }
                attempts.push(KdfAttempt {
                    hash,
                    iterations: tc_iter,
                    allow_veracrypt: false,
                    allow_truecrypt: true,
                });
            }
        }
        VeraCryptFormatPreference::Auto => {
            if opts.pim.is_some() {
                // PIM is VeraCrypt-only
                for hash in hashes {
                    attempts.push(KdfAttempt {
                        hash,
                        iterations: vc_iter,
                        allow_veracrypt: true,
                        allow_truecrypt: false,
                    });
                }
            } else if opts.iterations_override.is_some() {
                // Single shared iteration count: check both VERA and TRUE per hash!
                for hash in hashes {
                    attempts.push(KdfAttempt {
                        hash,
                        iterations: vc_iter,
                        allow_veracrypt: true,
                        allow_truecrypt: true,
                    });
                }
            } else if opts.prefer_truecrypt_first {
                // .tc extension: try TrueCrypt (1000 SHA-512) first, then VeraCrypt (500k)
                if hashes.contains(&VeraCryptHash::Sha512) {
                    attempts.push(KdfAttempt {
                        hash: VeraCryptHash::Sha512,
                        iterations: TRUECRYPT_DEFAULT_ITERATIONS,
                        allow_veracrypt: false,
                        allow_truecrypt: true,
                    });
                }
                for hash in hashes {
                    attempts.push(KdfAttempt {
                        hash,
                        iterations: vc_iter,
                        allow_veracrypt: true,
                        allow_truecrypt: false,
                    });
                }
            } else {
                // .hc / .vc extension: try VeraCrypt SHA-512, TrueCrypt SHA-512, VeraCrypt SHA-256
                if hashes.contains(&VeraCryptHash::Sha512) {
                    attempts.push(KdfAttempt {
                        hash: VeraCryptHash::Sha512,
                        iterations: vc_iter,
                        allow_veracrypt: true,
                        allow_truecrypt: false,
                    });
                    attempts.push(KdfAttempt {
                        hash: VeraCryptHash::Sha512,
                        iterations: TRUECRYPT_DEFAULT_ITERATIONS,
                        allow_veracrypt: false,
                        allow_truecrypt: true,
                    });
                }
                if hashes.contains(&VeraCryptHash::Sha256) {
                    attempts.push(KdfAttempt {
                        hash: VeraCryptHash::Sha256,
                        iterations: vc_iter,
                        allow_veracrypt: true,
                        allow_truecrypt: false,
                    });
                }
            }
        }
    }

    Ok(attempts)
}

#[allow(clippy::too_many_arguments)]
fn try_decrypt_single_header(
    header_512: &[u8],
    location: HeaderLocation,
    passphrase: &[u8],
    hash: VeraCryptHash,
    iterations: u32,
    allow_veracrypt: bool,
    allow_truecrypt: bool,
    pim: Option<u32>,
) -> Option<VerifiedVeraCryptHeader> {
    let salt = &header_512[..VERACRYPT_SALT_SIZE];
    let mut header_key = Zeroizing::new([0u8; 64]);
    match hash {
        VeraCryptHash::Sha512 => pbkdf2_hmac::<Sha512>(passphrase, salt, iterations, &mut *header_key),
        VeraCryptHash::Sha256 => pbkdf2_hmac::<Sha256>(passphrase, salt, iterations, &mut *header_key),
    }

    let xts = Aes256Xts::new(&*header_key).ok()?;
    drop(header_key);

    let mut decrypted = Zeroizing::new([0u8; VERACRYPT_ENCRYPTED_HEADER_SIZE]);
    decrypted.copy_from_slice(&header_512[VERACRYPT_SALT_SIZE..VERACRYPT_HEADER_SIZE]);
    xts.decrypt_data_unit(0, &mut *decrypted).ok()?;

    // 1. Check magic at decrypted[0..4] (file bytes 64..68)
    let format = match &decrypted[0..4] {
        m if m == VERACRYPT_MAGIC && allow_veracrypt => VeraCryptFormat::VeraCrypt,
        m if m == TRUECRYPT_MAGIC && allow_truecrypt => VeraCryptFormat::TrueCrypt,
        _ => return None,
    };

    // 2. Verify header CRC-32: file bytes 64..252 (dec[0..188]) == file bytes 252..256 (dec[188..192])
    let expected_header_crc = u32::from_be_bytes([
        decrypted[188],
        decrypted[189],
        decrypted[190],
        decrypted[191],
    ]);
    let actual_header_crc = crc32fast::hash(&decrypted[0..188]);
    if actual_header_crc != expected_header_crc {
        return None;
    }

    // 3. Verify key-area CRC-32: file bytes 256..512 (dec[192..448]) == dec[8..12]
    let expected_key_crc =
        u32::from_be_bytes([decrypted[8], decrypted[9], decrypted[10], decrypted[11]]);
    let actual_key_crc = crc32fast::hash(&decrypted[192..448]);
    if actual_key_crc != expected_key_crc {
        return None;
    }

    let header_version = u16::from_be_bytes([decrypted[4], decrypted[5]]);
    let min_program_version = u16::from_be_bytes([decrypted[6], decrypted[7]]);
    let hidden_volume_size = read_be_u64(&decrypted[28..36]);
    let volume_size = read_be_u64(&decrypted[36..44]);
    let encrypted_area_start = read_be_u64(&decrypted[44..52]);
    let encrypted_area_length = read_be_u64(&decrypted[52..60]);
    let flags = u32::from_be_bytes([decrypted[60], decrypted[61], decrypted[62], decrypted[63]]);
    let raw_sector_size =
        u32::from_be_bytes([decrypted[64], decrypted[65], decrypted[66], decrypted[67]]);
    let sector_size = if raw_sector_size == 0 {
        512
    } else {
        raw_sector_size
    };

    // `decrypted` (containing the 256-byte master key area in bytes 192..448) is zeroized on drop.
    Some(VerifiedVeraCryptHeader {
        format,
        header_location: location,
        header_version,
        min_program_version,
        hidden_volume_size,
        volume_size,
        encrypted_area_start,
        encrypted_area_length,
        flags,
        sector_size,
        kdf_hash: hash,
        kdf_iterations: iterations,
        pim: if format == VeraCryptFormat::VeraCrypt {
            pim
        } else {
            None
        },
    })
}

fn read_be_u64(slice: &[u8]) -> u64 {
    u64::from_be_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ])
}

/// Build a synthetic 512-byte encrypted VeraCrypt or TrueCrypt volume header for testing.
#[allow(clippy::too_many_arguments)]
pub fn build_synthetic_veracrypt_header(
    format: VeraCryptFormat,
    passphrase: &[u8],
    hash: VeraCryptHash,
    iterations: u32,
    header_version: u16,
    min_program_version: u16,
    hidden_volume_size: u64,
    volume_size: u64,
    encrypted_area_start: u64,
    encrypted_area_length: u64,
    flags: u32,
    sector_size: u32,
    salt: [u8; 64],
) -> [u8; VERACRYPT_HEADER_SIZE] {
    let mut plaintext = [0u8; VERACRYPT_ENCRYPTED_HEADER_SIZE];
    plaintext[0..4].copy_from_slice(format.magic());
    plaintext[4..6].copy_from_slice(&header_version.to_be_bytes());
    plaintext[6..8].copy_from_slice(&min_program_version.to_be_bytes());

    // Populate synthetic master key material at dec[192..448] (file 256..512)
    for (i, b) in plaintext[192..448].iter_mut().enumerate() {
        *b = ((i * 29 + 11) & 0xff) as u8;
    }
    let key_crc = crc32fast::hash(&plaintext[192..448]);
    plaintext[8..12].copy_from_slice(&key_crc.to_be_bytes());

    plaintext[28..36].copy_from_slice(&hidden_volume_size.to_be_bytes());
    plaintext[36..44].copy_from_slice(&volume_size.to_be_bytes());
    plaintext[44..52].copy_from_slice(&encrypted_area_start.to_be_bytes());
    plaintext[52..60].copy_from_slice(&encrypted_area_length.to_be_bytes());
    plaintext[60..64].copy_from_slice(&flags.to_be_bytes());
    plaintext[64..68].copy_from_slice(&sector_size.to_be_bytes());

    let header_crc = crc32fast::hash(&plaintext[0..188]);
    plaintext[188..192].copy_from_slice(&header_crc.to_be_bytes());

    let mut header_key = Zeroizing::new([0u8; 64]);
    match hash {
        VeraCryptHash::Sha512 => pbkdf2_hmac::<Sha512>(passphrase, &salt, iterations, &mut *header_key),
        VeraCryptHash::Sha256 => pbkdf2_hmac::<Sha256>(passphrase, &salt, iterations, &mut *header_key),
    }

    let xts = Aes256Xts::new(&*header_key).unwrap();
    xts.encrypt_data_unit(0, &mut plaintext).unwrap();

    let mut out = [0u8; VERACRYPT_HEADER_SIZE];
    out[..VERACRYPT_SALT_SIZE].copy_from_slice(&salt);
    out[VERACRYPT_SALT_SIZE..].copy_from_slice(&plaintext);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn veracrypt_primary_and_hidden_header_verification() {
        let cancel = AtomicBool::new(false);
        let salt = [0xABu8; 64];
        let hdr = build_synthetic_veracrypt_header(
            VeraCryptFormat::VeraCrypt,
            b"veracrypt-examiner-pass",
            VeraCryptHash::Sha512,
            250,
            5,
            0x010b,
            0,
            10_485_760,
            131_072,
            10_485_760,
            0,
            512,
            salt,
        );

        let opts = VeraCryptVerifyOptions {
            format_preference: VeraCryptFormatPreference::Auto,
            hash_preference: VeraCryptHashPreference::Sha512,
            pim: None,
            iterations_override: Some(250),
            prefer_truecrypt_first: false,
        };

        let verified = verify_veracrypt_prefix(&hdr, b"veracrypt-examiner-pass", &opts, &cancel)
            .unwrap()
            .expect("should verify VeraCrypt primary header");
        assert_eq!(verified.format, VeraCryptFormat::VeraCrypt);
        assert_eq!(verified.header_location, HeaderLocation::Primary);
        assert_eq!(verified.header_version, 5);
        assert_eq!(verified.min_program_version, 0x010b);
        assert_eq!(verified.volume_size, 10_485_760);
        assert_eq!(verified.encrypted_area_start, 131_072);
        assert_eq!(verified.encrypted_area_length, 10_485_760);
        assert_eq!(verified.sector_size, 512);

        // Wrong passphrase must return None (zero false positives)
        let wrong =
            verify_veracrypt_prefix(&hdr, b"wrong-passphrase", &opts, &cancel).unwrap();
        assert!(wrong.is_none());

        // Hidden volume header at offset 65536
        let mut container = vec![0x5Au8; VERACRYPT_PREFIX_BYTES];
        container[..512].copy_from_slice(&hdr);
        let hidden_hdr = build_synthetic_veracrypt_header(
            VeraCryptFormat::VeraCrypt,
            b"hidden-volume-secret",
            VeraCryptHash::Sha256,
            250,
            5,
            0x010b,
            4_194_304,
            4_194_304,
            524_288,
            4_194_304,
            0,
            4096,
            [0xCDu8; 64],
        );
        container[VERACRYPT_HIDDEN_HEADER_OFFSET..VERACRYPT_HIDDEN_HEADER_OFFSET + 512]
            .copy_from_slice(&hidden_hdr);

        let hidden_opts = VeraCryptVerifyOptions {
            format_preference: VeraCryptFormatPreference::VeraCrypt,
            hash_preference: VeraCryptHashPreference::Auto,
            pim: None,
            iterations_override: Some(250),
            prefer_truecrypt_first: false,
        };
        let verified_hidden =
            verify_veracrypt_prefix(&container, b"hidden-volume-secret", &hidden_opts, &cancel)
                .unwrap()
                .expect("should verify VeraCrypt hidden header");
        assert_eq!(verified_hidden.header_location, HeaderLocation::Hidden);
        assert_eq!(verified_hidden.hidden_volume_size, 4_194_304);
        assert_eq!(verified_hidden.sector_size, 4096);
        assert_eq!(verified_hidden.kdf_hash, VeraCryptHash::Sha256);
    }

    #[test]
    fn truecrypt_standard_1000_iteration_verification() {
        let cancel = AtomicBool::new(false);
        let hdr = build_synthetic_veracrypt_header(
            VeraCryptFormat::TrueCrypt,
            b"truecrypt-legacy-pass",
            VeraCryptHash::Sha512,
            TRUECRYPT_DEFAULT_ITERATIONS,
            5,
            0x0700,
            0,
            20_971_520,
            131_072,
            20_971_520,
            0,
            512,
            [0x22u8; 64],
        );

        let opts = VeraCryptVerifyOptions {
            format_preference: VeraCryptFormatPreference::TrueCrypt,
            hash_preference: VeraCryptHashPreference::Auto,
            pim: None,
            iterations_override: None,
            prefer_truecrypt_first: true,
        };
        let verified = verify_veracrypt_prefix(&hdr, b"truecrypt-legacy-pass", &opts, &cancel)
            .unwrap()
            .expect("should verify TrueCrypt header");
        assert_eq!(verified.format, VeraCryptFormat::TrueCrypt);
        assert_eq!(verified.min_program_version, 0x0700);
        assert_eq!(verified.kdf_iterations, 1_000);
    }

    #[test]
    fn veracrypt_pim_iteration_formula_and_bounds() {
        assert_eq!(veracrypt_iterations_for_pim(None).unwrap(), 500_000);
        assert_eq!(veracrypt_iterations_for_pim(Some(1)).unwrap(), 16_000);
        assert_eq!(veracrypt_iterations_for_pim(Some(485)).unwrap(), 500_000);
        assert_eq!(veracrypt_iterations_for_pim(Some(5_000)).unwrap(), 5_015_000);
        assert_eq!(
            veracrypt_iterations_for_pim(Some(0)).unwrap_err(),
            VeraCryptError::WorkFactorLimit
        );
        assert_eq!(
            veracrypt_iterations_for_pim(Some(5_001)).unwrap_err(),
            VeraCryptError::WorkFactorLimit
        );
    }
}
