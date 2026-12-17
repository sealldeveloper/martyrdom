//! Reusable bounded Windows DPAPI masterkey primitives.
//!
//! This module does not select profile evidence or decrypt credential/Vault
//! blobs. It only derives domain-user prekey candidates from an already
//! recovered NT hash and parses/decrypts one DPAPI masterkey file.

use aes::Aes256;
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::NoPadding};
use des::TdesEde3;
use hmac::{Hmac, Mac};
use md4::Md4;
use pbkdf2::pbkdf2_hmac;
use sha1::{Digest as _, Sha1};
use sha2::{Sha256, Sha512};
use thiserror::Error;
use zeroize::Zeroizing;

mod blob;

pub use blob::{
    DPAPI_MAX_BLOB_BYTES, DPAPI_MAX_CONSUMER_FIELDS, DPAPI_MAX_DESCRIPTION_BYTES,
    DPAPI_MAX_ENTROPY_BYTES, DpapiBlobMetadata, DpapiCredential, DpapiVaultAttribute,
    DpapiVaultKeys, DpapiWebCredential, decrypt_classic_dpapi_blob, decrypt_credential_blob,
    decrypt_vault_attribute, decrypt_vault_policy_keys, decrypt_wlan_key_material,
    extract_wlan_key_material, parse_classic_dpapi_blob_metadata, parse_credential_file,
    parse_vault_attributes, parse_vault_policy_file, parse_web_credential,
    unwrap_chromium_local_state_key,
};

pub const DPAPI_MAX_MASTERKEY_FILE_BYTES: usize = 1024 * 1024;
pub const DPAPI_MAX_MASTERKEY_CIPHERTEXT_BYTES: usize = 64 * 1024;
pub const DPAPI_MAX_MASTERKEY_ROUNDS: u32 = 1_000_000;

/// The two domain-user DPAPI prekeys that Windows may use for one NT hash/SID.
/// Both arrays zeroize on drop.
pub struct DpapiPrekeyCandidates {
    pub domain: Zeroizing<[u8; 20]>,
    pub protected_user: Zeroizing<[u8; 20]>,
}

/// Password-derived candidates used by classic local/domain profile recovery.
/// All values zeroize on drop and must never be persisted as ordinary metadata.
pub struct DpapiPasswordPrekeyCandidates {
    pub local: Zeroizing<[u8; 20]>,
    pub domain: Zeroizing<[u8; 20]>,
    pub protected_user: Zeroizing<[u8; 20]>,
}

/// Machine and user halves of the LSA `DPAPI_SYSTEM` secret.
pub struct DpapiSystemPrekeyCandidates {
    pub machine: Zeroizing<[u8; 20]>,
    pub user: Zeroizing<[u8; 20]>,
}

/// Non-secret structural metadata from a parsed DPAPI masterkey file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpapiMasterKeyMetadata {
    pub guid: String,
    pub file_version: u32,
    pub masterkey_version: u32,
    pub rounds: u32,
    pub hash_algorithm: &'static str,
    pub cipher_algorithm: &'static str,
    pub ciphertext_bytes: usize,
}

/// A verified, decrypted 64-byte DPAPI masterkey. Key bytes zeroize on drop.
pub struct DecryptedDpapiMasterKey {
    pub metadata: DpapiMasterKeyMetadata,
    pub key: Zeroizing<[u8; 64]>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DpapiCryptoError {
    #[error("invalid Windows SID")]
    InvalidSid,
    #[error("DPAPI password is empty or exceeds the bounded input limit")]
    InvalidPassword,
    #[error("DPAPI masterkey input exceeds the bounded file limit")]
    InputTooLarge,
    #[error("DPAPI masterkey structure is truncated or has invalid lengths")]
    Malformed,
    #[error("unsupported DPAPI version {0}")]
    UnsupportedVersion(u32),
    #[error("unsupported DPAPI algorithm 0x{0:04x}")]
    UnsupportedAlgorithm(u32),
    #[error("DPAPI masterkey work factor is outside the bounded range")]
    WorkFactor,
    #[error("DPAPI masterkey decryption failed")]
    Decryption,
    #[error("DPAPI masterkey HMAC verification failed")]
    Integrity,
    #[error("DPAPI blob input exceeds the bounded size limit")]
    BlobInputTooLarge,
    #[error("DPAPI optional entropy exceeds the bounded size limit")]
    EntropyTooLarge,
    #[error("DPAPI blob plaintext exceeds the bounded size limit")]
    PlaintextTooLarge,
    #[error("DPAPI blob is malformed or uses an unsupported form")]
    BlobMalformed,
    #[error("DPAPI blob authentication or decryption failed")]
    BlobIntegrity,
    #[error("DPAPI consumer output has an unexpected length or encoding")]
    ConsumerFormat,
}

/// Derive both domain-user DPAPI masterkey prekey candidates from a recovered
/// 16-byte NT hash and canonical SID.
///
/// `domain` is `HMAC-SHA1(NT, UTF16LE(SID + NUL))`.
/// `protected_user` applies the Server 2019+/Protected Users two-stage
/// PBKDF2-HMAC-SHA256 hardening before the same final HMAC-SHA1 step.
pub fn derive_dpapi_prekeys_from_password(
    password: &str,
    sid: &str,
) -> Result<DpapiPasswordPrekeyCandidates, DpapiCryptoError> {
    if password.is_empty() || password.len() > 1_024 || password.contains('\0') {
        return Err(DpapiCryptoError::InvalidPassword);
    }
    let password_utf16 = Zeroizing::new(
        password
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    let local = Zeroizing::new(<[u8; 20]>::from(Sha1::digest(password_utf16.as_slice())));
    let nt_hash = Zeroizing::new(<[u8; 16]>::from(Md4::digest(password_utf16.as_slice())));
    let domain = derive_dpapi_prekeys_from_nt_hash(&nt_hash, sid)?;
    Ok(DpapiPasswordPrekeyCandidates {
        local,
        domain: domain.domain,
        protected_user: domain.protected_user,
    })
}

pub fn dpapi_system_prekey_candidates(
    machine: &[u8; 20],
    user: &[u8; 20],
) -> DpapiSystemPrekeyCandidates {
    DpapiSystemPrekeyCandidates {
        machine: Zeroizing::new(*machine),
        user: Zeroizing::new(*user),
    }
}

pub fn derive_dpapi_prekeys_from_nt_hash(
    nt_hash: &[u8; 16],
    sid: &str,
) -> Result<DpapiPrekeyCandidates, DpapiCryptoError> {
    validate_sid(sid)?;
    let sid_utf16 = sid
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let mut sid_utf16_nul = sid_utf16.clone();
    sid_utf16_nul.extend_from_slice(&[0, 0]);

    let domain = Zeroizing::new(hmac_sha1(nt_hash, &sid_utf16_nul));
    let mut stage_one = Zeroizing::new([0_u8; 32]);
    pbkdf2_hmac::<Sha256>(nt_hash, &sid_utf16, 10_000, &mut *stage_one);
    let mut stage_two = Zeroizing::new([0_u8; 32]);
    pbkdf2_hmac::<Sha256>(&*stage_one, &sid_utf16, 1, &mut *stage_two);
    let protected_user = Zeroizing::new(hmac_sha1(&stage_two[..16], &sid_utf16_nul));

    Ok(DpapiPrekeyCandidates {
        domain,
        protected_user,
    })
}

/// Parse one DPAPI masterkey file without returning ciphertext or key material.
pub fn parse_dpapi_masterkey_file(
    bytes: &[u8],
) -> Result<DpapiMasterKeyMetadata, DpapiCryptoError> {
    Ok(parse_masterkey_file(bytes)?.metadata)
}

/// Parse and decrypt one DPAPI masterkey file with a previously derived
/// 20-byte prekey. The trailing HMAC must verify before key bytes are returned.
pub fn decrypt_dpapi_masterkey_file(
    bytes: &[u8],
    prekey: &[u8; 20],
) -> Result<DecryptedDpapiMasterKey, DpapiCryptoError> {
    let parsed = parse_masterkey_file(bytes)?;
    let key_bytes = parsed.cipher.key_len();
    let iv_bytes = parsed.cipher.iv_len();
    let derived = ms_derive_key(
        parsed.hash,
        prekey,
        &parsed.salt,
        parsed.metadata.rounds,
        key_bytes + iv_bytes,
    );
    let clear = parsed.cipher.decrypt(
        &derived[..key_bytes],
        &derived[key_bytes..],
        parsed.ciphertext,
    )?;
    let digest_bytes = parsed.hash.digest_len();
    if clear.len() < 16 + digest_bytes + 64 {
        return Err(DpapiCryptoError::Malformed);
    }
    let hmac_salt = &clear[..16];
    let stored_hmac = &clear[16..16 + digest_bytes];
    let masterkey: Zeroizing<[u8; 64]> = Zeroizing::new(
        clear[clear.len() - 64..]
            .try_into()
            .map_err(|_| DpapiCryptoError::Malformed)?,
    );
    let first_hmac = parsed.hash.hmac(prekey, hmac_salt);
    if !parsed
        .hash
        .verify_hmac(&first_hmac, masterkey.as_ref(), stored_hmac)
    {
        return Err(DpapiCryptoError::Integrity);
    }
    Ok(DecryptedDpapiMasterKey {
        metadata: parsed.metadata,
        key: masterkey,
    })
}

struct ParsedMasterKey<'a> {
    metadata: DpapiMasterKeyMetadata,
    salt: [u8; 16],
    hash: DpapiHash,
    cipher: DpapiCipher,
    ciphertext: &'a [u8],
}

fn parse_masterkey_file(bytes: &[u8]) -> Result<ParsedMasterKey<'_>, DpapiCryptoError> {
    if bytes.len() > DPAPI_MAX_MASTERKEY_FILE_BYTES {
        return Err(DpapiCryptoError::InputTooLarge);
    }
    if bytes.len() < 128 {
        return Err(DpapiCryptoError::Malformed);
    }
    let file_version = le_u32(bytes, 0)?;
    if !matches!(file_version, 1 | 2) {
        return Err(DpapiCryptoError::UnsupportedVersion(file_version));
    }
    let guid_words = bytes[12..84]
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect::<Vec<_>>();
    let guid = String::from_utf16(&guid_words)
        .map_err(|_| DpapiCryptoError::Malformed)?
        .trim_end_matches('\0')
        .to_owned();
    let masterkey_bytes =
        usize::try_from(le_u64(bytes, 96)?).map_err(|_| DpapiCryptoError::Malformed)?;
    let backup_bytes =
        usize::try_from(le_u64(bytes, 104)?).map_err(|_| DpapiCryptoError::Malformed)?;
    let credhist_bytes =
        usize::try_from(le_u64(bytes, 112)?).map_err(|_| DpapiCryptoError::Malformed)?;
    let domain_bytes =
        usize::try_from(le_u64(bytes, 120)?).map_err(|_| DpapiCryptoError::Malformed)?;
    let total_subfields = masterkey_bytes
        .checked_add(backup_bytes)
        .and_then(|value| value.checked_add(credhist_bytes))
        .and_then(|value| value.checked_add(domain_bytes))
        .ok_or(DpapiCryptoError::Malformed)?;
    if masterkey_bytes < 32
        || masterkey_bytes > DPAPI_MAX_MASTERKEY_CIPHERTEXT_BYTES + 32
        || 128_usize
            .checked_add(total_subfields)
            .is_none_or(|end| end > bytes.len())
    {
        return Err(DpapiCryptoError::Malformed);
    }
    let subfield = &bytes[128..128 + masterkey_bytes];
    let masterkey_version = le_u32(subfield, 0)?;
    if !matches!(masterkey_version, 1 | 2) {
        return Err(DpapiCryptoError::UnsupportedVersion(masterkey_version));
    }
    let salt: [u8; 16] = subfield[4..20]
        .try_into()
        .map_err(|_| DpapiCryptoError::Malformed)?;
    let rounds = le_u32(subfield, 20)?;
    if rounds == 0 || rounds > DPAPI_MAX_MASTERKEY_ROUNDS {
        return Err(DpapiCryptoError::WorkFactor);
    }
    let hash_id = le_u32(subfield, 24)?;
    let cipher_id = le_u32(subfield, 28)?;
    let hash = DpapiHash::from_id(hash_id)?;
    let cipher = DpapiCipher::from_id(cipher_id)?;
    if !matches!(
        (hash, cipher),
        (DpapiHash::Sha1, DpapiCipher::TripleDes) | (DpapiHash::Sha512, DpapiCipher::Aes256)
    ) {
        return Err(DpapiCryptoError::UnsupportedAlgorithm(cipher_id));
    }
    let ciphertext = &subfield[32..];
    if ciphertext.is_empty()
        || ciphertext.len() > DPAPI_MAX_MASTERKEY_CIPHERTEXT_BYTES
        || !cipher.valid_ciphertext_length(ciphertext.len())
    {
        return Err(DpapiCryptoError::Malformed);
    }
    Ok(ParsedMasterKey {
        metadata: DpapiMasterKeyMetadata {
            guid,
            file_version,
            masterkey_version,
            rounds,
            hash_algorithm: hash.name(),
            cipher_algorithm: cipher.name(),
            ciphertext_bytes: ciphertext.len(),
        },
        salt,
        hash,
        cipher,
        ciphertext,
    })
}

#[derive(Clone, Copy)]
enum DpapiHash {
    Sha1,
    Sha512,
}

impl DpapiHash {
    fn from_id(id: u32) -> Result<Self, DpapiCryptoError> {
        match id {
            0x8004 => Ok(Self::Sha1),
            0x800e => Ok(Self::Sha512),
            _ => Err(DpapiCryptoError::UnsupportedAlgorithm(id)),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha512 => "sha512",
        }
    }

    fn digest_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha512 => 64,
        }
    }

    fn hmac(self, key: &[u8], message: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(match self {
            Self::Sha1 => hmac_sha1(key, message).to_vec(),
            Self::Sha512 => hmac_sha512(key, message).to_vec(),
        })
    }

    fn verify_hmac(self, key: &[u8], message: &[u8], expected: &[u8]) -> bool {
        match self {
            Self::Sha1 => <Hmac<Sha1> as Mac>::new_from_slice(key).is_ok_and(|mut mac| {
                mac.update(message);
                mac.verify_slice(expected).is_ok()
            }),
            Self::Sha512 => <Hmac<Sha512> as Mac>::new_from_slice(key).is_ok_and(|mut mac| {
                mac.update(message);
                mac.verify_slice(expected).is_ok()
            }),
        }
    }
}

#[derive(Clone, Copy)]
enum DpapiCipher {
    Aes256,
    TripleDes,
}

impl DpapiCipher {
    fn from_id(id: u32) -> Result<Self, DpapiCryptoError> {
        match id {
            0x6610 => Ok(Self::Aes256),
            0x6603 => Ok(Self::TripleDes),
            _ => Err(DpapiCryptoError::UnsupportedAlgorithm(id)),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Aes256 => "aes256-cbc",
            Self::TripleDes => "3des-cbc",
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes256 => 32,
            Self::TripleDes => 24,
        }
    }

    fn iv_len(self) -> usize {
        match self {
            Self::Aes256 => 16,
            Self::TripleDes => 8,
        }
    }

    fn valid_ciphertext_length(self, length: usize) -> bool {
        let block = match self {
            Self::Aes256 => 16,
            Self::TripleDes => 8,
        };
        length.is_multiple_of(block)
    }

    fn decrypt(
        self,
        key: &[u8],
        iv: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, DpapiCryptoError> {
        let mut output = Zeroizing::new(ciphertext.to_vec());
        match self {
            Self::Aes256 => {
                let decryptor = cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
                    .map_err(|_| DpapiCryptoError::Decryption)?;
                decryptor
                    .decrypt_padded_mut::<NoPadding>(&mut output)
                    .map_err(|_| DpapiCryptoError::Decryption)?;
            }
            Self::TripleDes => {
                let decryptor = cbc::Decryptor::<TdesEde3>::new_from_slices(key, iv)
                    .map_err(|_| DpapiCryptoError::Decryption)?;
                decryptor
                    .decrypt_padded_mut::<NoPadding>(&mut output)
                    .map_err(|_| DpapiCryptoError::Decryption)?;
            }
        }
        Ok(output)
    }
}

fn ms_derive_key(
    hash: DpapiHash,
    passphrase: &[u8],
    salt: &[u8],
    rounds: u32,
    output_bytes: usize,
) -> Zeroizing<Vec<u8>> {
    let mut output = Zeroizing::new(Vec::with_capacity(output_bytes));
    let mut counter = 1_u32;
    match hash {
        DpapiHash::Sha1 => {
            let base_mac = <Hmac<Sha1> as Mac>::new_from_slice(passphrase)
                .expect("HMAC accepts any key length");
            while output.len() < output_bytes {
                let mut mac = base_mac.clone();
                mac.update(salt);
                mac.update(&counter.to_be_bytes());
                counter += 1;
                // DPAPI master keys use Microsoft's cumulative-XOR derivation, not
                // standard PBKDF2's U-chain: each next PRF consumes the running XOR.
                let mut derived = Zeroizing::new(<[u8; 20]>::from(mac.finalize().into_bytes()));
                let mut actual = Zeroizing::new([0_u8; 20]);
                for _ in 1..rounds {
                    let mut mac = base_mac.clone();
                    mac.update(derived.as_ref());
                    *actual = mac.finalize().into_bytes().into();
                    for (left, right) in derived.iter_mut().zip(actual.iter()) {
                        *left ^= *right;
                    }
                }
                output.extend_from_slice(derived.as_ref());
            }
        }
        DpapiHash::Sha512 => {
            let base_mac = <Hmac<Sha512> as Mac>::new_from_slice(passphrase)
                .expect("HMAC accepts any key length");
            while output.len() < output_bytes {
                let mut mac = base_mac.clone();
                mac.update(salt);
                mac.update(&counter.to_be_bytes());
                counter += 1;
                // DPAPI master keys use Microsoft's cumulative-XOR derivation, not
                // standard PBKDF2's U-chain: each next PRF consumes the running XOR.
                let mut derived = Zeroizing::new(<[u8; 64]>::from(mac.finalize().into_bytes()));
                let mut actual = Zeroizing::new([0_u8; 64]);
                for _ in 1..rounds {
                    let mut mac = base_mac.clone();
                    mac.update(derived.as_ref());
                    *actual = mac.finalize().into_bytes().into();
                    for (left, right) in derived.iter_mut().zip(actual.iter()) {
                        *left ^= *right;
                    }
                }
                output.extend_from_slice(derived.as_ref());
            }
        }
    }
    output.truncate(output_bytes);
    output
}

fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

fn hmac_sha512(key: &[u8], message: &[u8]) -> [u8; 64] {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

fn validate_sid(sid: &str) -> Result<(), DpapiCryptoError> {
    if sid.len() > 256 {
        return Err(DpapiCryptoError::InvalidSid);
    }
    let parts = sid.split('-').collect::<Vec<_>>();
    if parts.len() < 4
        || parts[0] != "S"
        || parts[1..].iter().any(|part| {
            part.is_empty()
                || !part.bytes().all(|byte| byte.is_ascii_digit())
                || part.parse::<u64>().is_err()
        })
    {
        return Err(DpapiCryptoError::InvalidSid);
    }
    Ok(())
}

fn le_u32(bytes: &[u8], offset: usize) -> Result<u32, DpapiCryptoError> {
    bytes
        .get(offset..offset + 4)
        .and_then(|value| value.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or(DpapiCryptoError::Malformed)
}

fn le_u64(bytes: &[u8], offset: usize) -> Result<u64, DpapiCryptoError> {
    bytes
        .get(offset..offset + 8)
        .and_then(|value| value.try_into().ok())
        .map(u64::from_le_bytes)
        .ok_or(DpapiCryptoError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYNTHETIC_SID: &str = "S-1-5-21-1111111111-2222222222-3333333333-1000";
    const SYNTHETIC_MASTERKEY_SUBFIELD_HEX: &str = concat!(
        "02000000101112131415161718191a1b1c1d1e1f401f00000e80000010660000",
        "e535f5d67c74acd0e01dce54953eecdc108b273d9d954384b12f43db6881bb2c8b",
        "f30daad5918a1ec2500b3a0da318a1588a142bb519b0da192dd36d157051956c2d",
        "b69686050882d6726bd28bcde9c28636d911daea6149fd0a43d9d5adc196c2e5de",
        "8ef2650334560606f17fbaf058534b4a47121a0b0c72ee438bdeef9d0850fe9c24",
        "cf51074aba83cc114a669635"
    );

    #[test]
    fn nt_hash_prekey_candidates_match_external_vectors() {
        let nt_hash: [u8; 16] = core::array::from_fn(|index| index as u8);
        let candidates = derive_dpapi_prekeys_from_nt_hash(&nt_hash, SYNTHETIC_SID).unwrap();
        assert_eq!(
            hex::encode(&*candidates.domain),
            "bfa9cd4915b3a82f0e79590ca9721bc79584462f"
        );
        assert_eq!(
            hex::encode(&*candidates.protected_user),
            "b74f423aeb2d19032cf597b24a7392f5161e0348"
        );
        assert!(derive_dpapi_prekeys_from_nt_hash(&nt_hash, "not-a-sid").is_err());
    }

    #[test]
    fn password_and_system_candidates_are_bounded_and_typed() {
        let password = derive_dpapi_prekeys_from_password("password", SYNTHETIC_SID).unwrap();
        let expected_nt: [u8; 16] = hex::decode("8846f7eaee8fb117ad06bdd830b7586c")
            .unwrap()
            .try_into()
            .unwrap();
        let from_hash = derive_dpapi_prekeys_from_nt_hash(&expected_nt, SYNTHETIC_SID).unwrap();
        assert_eq!(&*password.domain, &*from_hash.domain);
        assert_eq!(&*password.protected_user, &*from_hash.protected_user);
        assert_ne!(&password.local[..], &[0_u8; 20]);
        assert!(matches!(
            derive_dpapi_prekeys_from_password("", SYNTHETIC_SID),
            Err(DpapiCryptoError::InvalidPassword)
        ));

        let machine = [0x11; 20];
        let user = [0x22; 20];
        let system = dpapi_system_prekey_candidates(&machine, &user);
        assert_eq!(&*system.machine, &machine);
        assert_eq!(&*system.user, &user);
    }

    #[test]
    fn masterkey_derivation_matches_independent_dpapi_oracle() {
        // Impacket 0.13 MasterKey.deriveKey with SHA-512, an incremental
        // 20-byte test prekey, 0x31 salt, five rounds, and 48 output bytes.
        // Standard PBKDF2's U-chain does not produce this result.
        let prekey: [u8; 20] = core::array::from_fn(|index| index as u8);
        assert_eq!(
            hex::encode(&*ms_derive_key(DpapiHash::Sha512, &prekey, &[0x31; 16], 5, 48)),
            "6a377467799b682c440e58cb288f5beebc08283860dbb3026a41a5396281cecfbe57881cb809a9e82f3e872c4e54e854",
        );
    }

    #[test]
    fn parses_and_decrypts_synthetic_masterkey_vector() {
        let subfield = hex::decode(SYNTHETIC_MASTERKEY_SUBFIELD_HEX).unwrap();
        let mut file = vec![0_u8; 128];
        file[0..4].copy_from_slice(&2_u32.to_le_bytes());
        let guid = "{00000000-0000-0000-0000-000000000001}";
        let guid_utf16 = guid
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        file[12..12 + guid_utf16.len()].copy_from_slice(&guid_utf16);
        file[96..104].copy_from_slice(&(subfield.len() as u64).to_le_bytes());
        file.extend_from_slice(&subfield);

        let metadata = parse_dpapi_masterkey_file(&file).unwrap();
        assert_eq!(metadata.hash_algorithm, "sha512");
        assert_eq!(metadata.cipher_algorithm, "aes256-cbc");
        assert_eq!(metadata.rounds, 8000);

        let prekey: [u8; 20] = hex::decode("e71d3b00909db78ad315f60171cf4f0873ecb9fe")
            .unwrap()
            .try_into()
            .unwrap();
        let decrypted = decrypt_dpapi_masterkey_file(&file, &prekey).unwrap();
        assert_eq!(&*decrypted.key, &[0xaa; 64]);
    }

    #[test]
    fn parses_and_decrypts_legacy_3des_sha1_vector() {
        const SUBFIELD_HEX: &str = concat!(
            "02000000202122232425262728292a2b2c2d2e2fa00f00000480000003660000",
            "42ed2fb6a3e1583d0ccda1627ea491efca8341bc02f007fa5347d5b3b62ab00c75",
            "d4797cea08755a3985309259e5534aaf14ae53fda6af87018b9328bcf0be301001",
            "78f0ae96e03be621fd71ea5c0b51602f0ffc6dde160fb1641e76ba89b0c29a16ea",
            "64507a60f6"
        );
        let subfield = hex::decode(SUBFIELD_HEX).unwrap();
        let mut file = vec![0_u8; 128];
        file[0..4].copy_from_slice(&2_u32.to_le_bytes());
        let guid = "{00000000-0000-0000-0000-000000000002}";
        let guid_utf16 = guid
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        file[12..12 + guid_utf16.len()].copy_from_slice(&guid_utf16);
        file[96..104].copy_from_slice(&(subfield.len() as u64).to_le_bytes());
        file.extend_from_slice(&subfield);

        let metadata = parse_dpapi_masterkey_file(&file).unwrap();
        assert_eq!(metadata.hash_algorithm, "sha1");
        assert_eq!(metadata.cipher_algorithm, "3des-cbc");
        assert_eq!(metadata.rounds, 4000);
        let prekey: [u8; 20] = hex::decode("00112233445566778899aabbccddeeff00112233")
            .unwrap()
            .try_into()
            .unwrap();
        let decrypted = decrypt_dpapi_masterkey_file(&file, &prekey).unwrap();
        assert_eq!(&*decrypted.key, &[0x5a; 64]);
    }

    #[test]
    fn rejects_excessive_work_and_bad_integrity() {
        let subfield = hex::decode(SYNTHETIC_MASTERKEY_SUBFIELD_HEX).unwrap();
        let mut file = vec![0_u8; 128];
        file[0..4].copy_from_slice(&2_u32.to_le_bytes());
        file[96..104].copy_from_slice(&(subfield.len() as u64).to_le_bytes());
        file.extend_from_slice(&subfield);
        file[148..152].copy_from_slice(&(DPAPI_MAX_MASTERKEY_ROUNDS + 1).to_le_bytes());
        assert_eq!(
            parse_dpapi_masterkey_file(&file),
            Err(DpapiCryptoError::WorkFactor)
        );

        file[148..152].copy_from_slice(&8000_u32.to_le_bytes());
        let wrong_prekey = [0_u8; 20];
        assert!(matches!(
            decrypt_dpapi_masterkey_file(&file, &wrong_prekey),
            Err(DpapiCryptoError::Integrity)
        ));
    }
}
