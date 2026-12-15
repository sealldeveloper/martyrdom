//! Bounded wrappers around `dpapi-core`'s byte-oriented DPAPI consumers.
//!
//! `dpapi-core` owns the audited wire-format and cryptographic implementation.
//! This module adds Martyrdom's fixed master-key type, input/output bounds,
//! canonical GUID presentation, opaque errors, and immediate zeroizing wrappers
//! for every returned plaintext or key.

use zeroize::Zeroizing;

use crate::DpapiCryptoError;

pub const DPAPI_MAX_BLOB_BYTES: usize = 16 * 1024 * 1024;
pub const DPAPI_MAX_ENTROPY_BYTES: usize = 64 * 1024;
pub const DPAPI_MAX_DESCRIPTION_BYTES: usize = 64 * 1024;
pub const DPAPI_MAX_CONSUMER_FIELDS: usize = 4_096;

const CALG_3DES: u32 = 0x6603;
const CALG_AES_256: u32 = 0x6610;
const CALG_SHA1: u32 = 0x8004;
const CALG_HMAC: u32 = 0x8009;
const CALG_SHA_512: u32 = 0x800e;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpapiBlobMetadata {
    pub version: u32,
    pub masterkey_guid: String,
    pub description: String,
    pub cipher_algorithm: &'static str,
    pub hash_algorithm: &'static str,
    pub salt_bytes: usize,
    pub ciphertext_bytes: usize,
    pub signature_bytes: usize,
}

pub struct DpapiCredential {
    pub target: Zeroizing<String>,
    pub username: Zeroizing<String>,
    pub secret: Zeroizing<String>,
    pub last_written: u64,
}

pub struct DpapiVaultKeys {
    pub key1: Zeroizing<Vec<u8>>,
    pub key2: Zeroizing<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpapiVaultAttribute {
    pub id: u32,
    pub iv: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

pub struct DpapiWebCredential {
    pub username: Zeroizing<String>,
    pub resource: Zeroizing<String>,
    pub password: Zeroizing<String>,
}

/// Parse non-secret structural metadata from one classic `DPAPI_BLOB`.
pub fn parse_classic_dpapi_blob_metadata(
    bytes: &[u8],
) -> Result<DpapiBlobMetadata, DpapiCryptoError> {
    let parsed = parse_bounded_blob(bytes)?;
    Ok(DpapiBlobMetadata {
        version: parsed.version,
        masterkey_guid: canonical_guid(parsed.master_key_guid),
        description: parsed.description,
        cipher_algorithm: cipher_name(parsed.alg_id_encrypt)?,
        hash_algorithm: hash_name(parsed.alg_id_hash)?,
        salt_bytes: parsed.salt.len(),
        ciphertext_bytes: parsed.ciphertext.len(),
        signature_bytes: parsed.sign.len(),
    })
}

/// Authenticated decryption of one classic blob with its exact 64-byte master key.
pub fn decrypt_classic_dpapi_blob(
    bytes: &[u8],
    master_key: &[u8; 64],
    entropy: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, DpapiCryptoError> {
    if entropy.is_some_and(|value| value.len() > DPAPI_MAX_ENTROPY_BYTES) {
        return Err(DpapiCryptoError::EntropyTooLarge);
    }
    let parsed = parse_bounded_blob(bytes)?;
    let plaintext = Zeroizing::new(
        dpapi_core::decrypt_dpapi_blob(&parsed, master_key, entropy).map_err(map_core_error)?,
    );
    if plaintext.len() > DPAPI_MAX_BLOB_BYTES {
        return Err(DpapiCryptoError::PlaintextTooLarge);
    }
    Ok(plaintext)
}

/// Decode and authenticate Chromium's base64 `Local State` DPAPI key envelope.
/// The recovered profile key must be exactly 32 bytes.
pub fn unwrap_chromium_local_state_key(
    encrypted_key_base64: &[u8],
    master_key: &[u8; 64],
) -> Result<Zeroizing<[u8; 32]>, DpapiCryptoError> {
    if encrypted_key_base64.len() > encoded_blob_limit() {
        return Err(DpapiCryptoError::BlobInputTooLarge);
    }
    let blob = dpapi_core::parse_local_state_encrypted_key(encrypted_key_base64)
        .map_err(map_core_error)?;
    if blob.len() > DPAPI_MAX_BLOB_BYTES {
        return Err(DpapiCryptoError::BlobInputTooLarge);
    }
    // Wrap the dependency's returned key at the call boundary.
    Ok(Zeroizing::new(
        dpapi_core::decrypt_local_state_key(&blob, master_key).map_err(map_core_error)?,
    ))
}

pub fn extract_wlan_key_material(profile_xml: &str) -> Option<&str> {
    if profile_xml.len() > DPAPI_MAX_BLOB_BYTES * 2 {
        return None;
    }
    dpapi_core::extract_key_material(profile_xml)
}

pub fn decrypt_wlan_key_material(
    key_material_hex: &str,
    master_key: &[u8; 64],
) -> Result<Zeroizing<String>, DpapiCryptoError> {
    if key_material_hex.len() > DPAPI_MAX_BLOB_BYTES * 2 {
        return Err(DpapiCryptoError::BlobInputTooLarge);
    }
    let plaintext = Zeroizing::new(
        dpapi_core::decrypt_wlan_key_material(key_material_hex, master_key)
            .map_err(map_core_error)?,
    );
    if plaintext.len() > DPAPI_MAX_BLOB_BYTES {
        return Err(DpapiCryptoError::PlaintextTooLarge);
    }
    Ok(plaintext)
}

pub fn parse_credential_file(bytes: &[u8]) -> Result<Vec<u8>, DpapiCryptoError> {
    check_blob_bound(bytes)?;
    let blob = dpapi_core::parse_credential_file(bytes).map_err(map_core_error)?;
    if blob.len() > DPAPI_MAX_BLOB_BYTES {
        return Err(DpapiCryptoError::BlobInputTooLarge);
    }
    Ok(blob)
}

pub fn decrypt_credential_blob(
    blob: &[u8],
    master_key: &[u8; 64],
) -> Result<DpapiCredential, DpapiCryptoError> {
    check_blob_bound(blob)?;
    let credential = dpapi_core::decrypt_credential(blob, master_key).map_err(map_core_error)?;
    let credential = DpapiCredential {
        target: Zeroizing::new(credential.target),
        username: Zeroizing::new(credential.username),
        secret: Zeroizing::new(credential.secret),
        last_written: credential.last_written,
    };
    if credential.target.len() > DPAPI_MAX_BLOB_BYTES
        || credential.username.len() > DPAPI_MAX_BLOB_BYTES
        || credential.secret.len() > DPAPI_MAX_BLOB_BYTES
    {
        return Err(DpapiCryptoError::PlaintextTooLarge);
    }
    Ok(credential)
}

pub fn parse_vault_policy_file(bytes: &[u8]) -> Result<Vec<u8>, DpapiCryptoError> {
    check_blob_bound(bytes)?;
    let blob = dpapi_core::parse_vpol_file(bytes).map_err(map_core_error)?;
    if blob.len() > DPAPI_MAX_BLOB_BYTES {
        return Err(DpapiCryptoError::BlobInputTooLarge);
    }
    Ok(blob)
}

pub fn decrypt_vault_policy_keys(
    blob: &[u8],
    master_key: &[u8; 64],
) -> Result<DpapiVaultKeys, DpapiCryptoError> {
    check_blob_bound(blob)?;
    let keys = dpapi_core::decrypt_vpol_keys(blob, master_key).map_err(map_core_error)?;
    let keys = DpapiVaultKeys {
        key1: Zeroizing::new(keys.key1),
        key2: Zeroizing::new(keys.key2),
    };
    if !valid_aes_key_length(keys.key1.len()) || !valid_aes_key_length(keys.key2.len()) {
        return Err(DpapiCryptoError::ConsumerFormat);
    }
    Ok(keys)
}

pub fn parse_vault_attributes(bytes: &[u8]) -> Result<Vec<DpapiVaultAttribute>, DpapiCryptoError> {
    check_blob_bound(bytes)?;
    let attributes = dpapi_core::parse_vcrd_attributes(bytes).map_err(map_core_error)?;
    if attributes.len() > DPAPI_MAX_CONSUMER_FIELDS {
        return Err(DpapiCryptoError::ConsumerFormat);
    }
    attributes
        .into_iter()
        .map(|attribute| {
            if !matches!(attribute.iv.len(), 0 | 16)
                || attribute.data.is_empty()
                || attribute.data.len() > DPAPI_MAX_BLOB_BYTES
                || !attribute.data.len().is_multiple_of(16)
            {
                return Err(DpapiCryptoError::ConsumerFormat);
            }
            Ok(DpapiVaultAttribute {
                id: attribute.id,
                iv: attribute.iv,
                ciphertext: attribute.data,
            })
        })
        .collect()
}

pub fn decrypt_vault_attribute(
    attribute: &DpapiVaultAttribute,
    vault_key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, DpapiCryptoError> {
    if !matches!(attribute.iv.len(), 0 | 16)
        || attribute.ciphertext.is_empty()
        || attribute.ciphertext.len() > DPAPI_MAX_BLOB_BYTES
        || !attribute.ciphertext.len().is_multiple_of(16)
    {
        return Err(DpapiCryptoError::ConsumerFormat);
    }
    let core_attribute = dpapi_core::VcrdAttribute {
        id: attribute.id,
        iv: attribute.iv.clone(),
        data: attribute.ciphertext.clone(),
    };
    let plaintext = Zeroizing::new(
        dpapi_core::decrypt_vcrd_attribute(&core_attribute, vault_key).map_err(map_core_error)?,
    );
    if plaintext.len() > DPAPI_MAX_BLOB_BYTES {
        return Err(DpapiCryptoError::PlaintextTooLarge);
    }
    Ok(plaintext)
}

pub fn parse_web_credential(plaintext: &[u8]) -> Result<DpapiWebCredential, DpapiCryptoError> {
    check_blob_bound(plaintext)?;
    let credential = dpapi_core::parse_internet_explorer(plaintext).map_err(map_core_error)?;
    let credential = DpapiWebCredential {
        username: Zeroizing::new(credential.username),
        resource: Zeroizing::new(credential.resource),
        password: Zeroizing::new(credential.password),
    };
    if credential.username.len() > DPAPI_MAX_BLOB_BYTES
        || credential.resource.len() > DPAPI_MAX_BLOB_BYTES
        || credential.password.len() > DPAPI_MAX_BLOB_BYTES
    {
        return Err(DpapiCryptoError::PlaintextTooLarge);
    }
    Ok(credential)
}

fn parse_bounded_blob(bytes: &[u8]) -> Result<dpapi_core::DpapiBlob, DpapiCryptoError> {
    check_blob_bound(bytes)?;
    let parsed = dpapi_core::parse_dpapi_blob(bytes).map_err(map_core_error)?;
    cipher_name(parsed.alg_id_encrypt)?;
    hash_name(parsed.alg_id_hash)?;
    if parsed.description.len() > DPAPI_MAX_DESCRIPTION_BYTES
        || parsed.salt.len() > DPAPI_MAX_ENTROPY_BYTES
        || parsed.hmac_key.len() > DPAPI_MAX_ENTROPY_BYTES
        || parsed.hmac.len() > DPAPI_MAX_ENTROPY_BYTES
        || parsed.ciphertext.is_empty()
        || parsed.ciphertext.len() > DPAPI_MAX_BLOB_BYTES
        || parsed.sign.is_empty()
        || parsed.sign.len() > DPAPI_MAX_ENTROPY_BYTES
        || parsed.to_sign.len() > DPAPI_MAX_BLOB_BYTES
    {
        return Err(DpapiCryptoError::BlobMalformed);
    }
    Ok(parsed)
}

fn check_blob_bound(bytes: &[u8]) -> Result<(), DpapiCryptoError> {
    if bytes.len() > DPAPI_MAX_BLOB_BYTES {
        Err(DpapiCryptoError::BlobInputTooLarge)
    } else {
        Ok(())
    }
}

fn encoded_blob_limit() -> usize {
    // Base64 expansion plus the five-byte DPAPI prefix and conservative slack.
    DPAPI_MAX_BLOB_BYTES.saturating_mul(4).saturating_div(3) + 16
}

fn valid_aes_key_length(length: usize) -> bool {
    length == 32
}

fn cipher_name(id: u32) -> Result<&'static str, DpapiCryptoError> {
    match id {
        CALG_3DES => Ok("3des-cbc"),
        CALG_AES_256 => Ok("aes256-cbc"),
        _ => Err(DpapiCryptoError::BlobMalformed),
    }
}

fn hash_name(id: u32) -> Result<&'static str, DpapiCryptoError> {
    match id {
        CALG_SHA1 => Ok("sha1"),
        CALG_HMAC => Ok("hmac-sha512"),
        CALG_SHA_512 => Ok("sha512"),
        _ => Err(DpapiCryptoError::BlobMalformed),
    }
}

fn canonical_guid(bytes: [u8; 16]) -> String {
    let data1 = u32::from_le_bytes(bytes[0..4].try_into().expect("fixed GUID field"));
    let data2 = u16::from_le_bytes(bytes[4..6].try_into().expect("fixed GUID field"));
    let data3 = u16::from_le_bytes(bytes[6..8].try_into().expect("fixed GUID field"));
    format!(
        "{data1:08x}-{data2:04x}-{data3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn map_core_error(error: dpapi_core::DpapiError) -> DpapiCryptoError {
    use dpapi_core::DpapiError;
    match error {
        DpapiError::HmacMismatch | DpapiError::DecryptionFailed => DpapiCryptoError::BlobIntegrity,
        DpapiError::UnexpectedKeyLength { .. } => DpapiCryptoError::ConsumerFormat,
        DpapiError::TooShort { .. }
        | DpapiError::UnsupportedVersion(_)
        | DpapiError::NotDpapiProvider(_)
        | DpapiError::UnsupportedAlgId(_)
        | DpapiError::InvalidKeyLength
        | DpapiError::Utf16Error
        | DpapiError::DomainBackupUnsupported
        | DpapiError::Base64Error
        | DpapiError::MissingDpapiPrefix(_)
        | DpapiError::InvalidHex(_) => DpapiCryptoError::BlobMalformed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // External known-answer material: Windows-format blobs independently
    // decoded with impacket 0.12/0.13. The expected plaintext/key is asserted
    // here rather than derived by the implementation under test.
    const MASTER_KEY_HEX: &str = "9828d9873735439e823dbd216205ff88266d28ad685a413970c640d5ee943154bbade31fada673d542c72d707a163bb3d1bceb0c50465b359ae06998481b0ce3";
    const BLOB_HEX: &str = "01000000d08c9ddf0115d1118c7a00c04fc297eb0100000033f19f5ee340be4a8a2e2b4e62bd0cc6000000000200000000001066000000010000200000000d1af96e5e102266fd36d96ac7d1595552e5a4e972463f77e6e227f22d5fc8df000000000e8000000002000020000000834f3c5710c8a7474f7dbcea8ba28ab8e4d4443f50a0c63ff4eba1cce485295f20000000b61d7576c0c6caf3690edb247bde3f7edaa59580e3b4be1265ea78e8c1b8a61d400000001c03ab807147742649b6bdfd1c1344d178bb163842d70abacfd51233af909cb81a677ec05d8db996f587ef5ac410dc189beda756eb0d1b6ee376823e80968538";
    const ENTROPY_BLOB_HEX: &str = "01000000d08c9ddf0115d1118c7a00c04fc297eb0100000033f19f5ee340be4a8a2e2b4e62bd0cc600000000020000000000106600000001000020000000f239c0018e71b33bef9a6299675c7e209eef1f6447bd578d19c7973548737545000000000e80000000020000200000009d9ef33e15ffb1b310a13ecec39b1c02adc39e8d40a7162f9f9bb3170c699a812000000040e820259332c47af42e5f9de629e109d1504641aad853f3818c40ac311cf24a4000000010f01a84a5cc0393d3ea44cc3a8ff00ca4d02fcabc7c353a6823c53e4e719c9b398282a06b8878250205160ed79fef8b026093ad5a467594953d6de28d71f8c9";
    const LOCAL_STATE_B64: &str = "RFBBUEkBAAAA0Iyd3wEV0RGMegDAT8KX6wEAAAAz8Z9e40C+SoouK05ivQzGAAAAAAIAAAAAABBmAAAAAQAAIAAAAAARIjNEVWZ3iJmqu8zd7v8AESIzRFVmd4iZqrvM3e7/AAAAAA6AAAAAAgAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwAAAA+t/5261X1EPXoNd8+fv91ognzpGyym/1M78vdGfOMphl2Zzre4QfJx4U0fUIzjosQAAAAP5yd3Yln699MQCEn7TqSfxp/Ba+vR7Ji1pSJ7TPr7zimD/5Slev0vK6H5r6Mq46ohSMEPLzAWzKvD5xxvJt1sA=";

    fn master_key() -> [u8; 64] {
        hex::decode(MASTER_KEY_HEX).unwrap().try_into().unwrap()
    }

    #[test]
    fn metadata_uses_canonical_windows_guid() {
        let metadata = parse_classic_dpapi_blob_metadata(&hex::decode(BLOB_HEX).unwrap()).unwrap();
        assert_eq!(
            metadata.masterkey_guid,
            "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6"
        );
        assert_eq!(metadata.cipher_algorithm, "aes256-cbc");
        assert_eq!(metadata.hash_algorithm, "sha512");
    }

    #[test]
    fn known_answer_decrypts_with_and_without_entropy() {
        let plaintext =
            decrypt_classic_dpapi_blob(&hex::decode(BLOB_HEX).unwrap(), &master_key(), None)
                .unwrap();
        assert_eq!(plaintext.as_slice(), b"Some test string");
        let plaintext = decrypt_classic_dpapi_blob(
            &hex::decode(ENTROPY_BLOB_HEX).unwrap(),
            &master_key(),
            Some(b"Some entropy"),
        )
        .unwrap();
        assert_eq!(plaintext.as_slice(), b"Some test string");
    }

    #[test]
    fn wrong_key_entropy_tamper_and_truncation_fail_closed() {
        let blob = hex::decode(BLOB_HEX).unwrap();
        assert_eq!(
            decrypt_classic_dpapi_blob(&blob, &[0_u8; 64], None).unwrap_err(),
            DpapiCryptoError::BlobIntegrity
        );
        let entropy_blob = hex::decode(ENTROPY_BLOB_HEX).unwrap();
        assert!(decrypt_classic_dpapi_blob(&entropy_blob, &master_key(), Some(b"wrong")).is_err());
        let mut tampered = blob.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(
            decrypt_classic_dpapi_blob(&tampered, &master_key(), None).unwrap_err(),
            DpapiCryptoError::BlobIntegrity
        );
        assert!(parse_classic_dpapi_blob_metadata(&blob[..47]).is_err());
    }

    #[test]
    fn chromium_local_state_requires_exact_known_key() {
        let key =
            unwrap_chromium_local_state_key(LOCAL_STATE_B64.as_bytes(), &master_key()).unwrap();
        assert_eq!(
            hex::encode(key.as_slice()),
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
        );
        assert!(unwrap_chromium_local_state_key(LOCAL_STATE_B64.as_bytes(), &[0_u8; 64]).is_err());
    }

    #[test]
    fn martyrdom_bounds_are_enforced_before_dependency_parsing() {
        let oversized = vec![0_u8; DPAPI_MAX_BLOB_BYTES + 1];
        assert_eq!(
            parse_classic_dpapi_blob_metadata(&oversized).unwrap_err(),
            DpapiCryptoError::BlobInputTooLarge
        );
        assert_eq!(
            decrypt_classic_dpapi_blob(
                &hex::decode(BLOB_HEX).unwrap(),
                &master_key(),
                Some(&vec![0_u8; DPAPI_MAX_ENTROPY_BYTES + 1]),
            )
            .unwrap_err(),
            DpapiCryptoError::EntropyTooLarge
        );
    }
}
