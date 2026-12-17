use std::{
    collections::BTreeSet,
    fs::File,
    io::{Read, Seek, SeekFrom},
};

use sha2::{Digest, Sha256};
use x509_parser::parse_x509_certificate;

use crate::PluginError;

const APK_SIG_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const V2_BLOCK_ID: u32 = 0x7109_871a;
const V3_BLOCK_ID: u32 = 0xf053_68c0;
const V31_BLOCK_ID: u32 = 0x1b93_ad61;
const MAX_SIGNERS: usize = 128;
const MAX_CERTIFICATES: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateInfo {
    pub sha256: String,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub signature_scheme: String,
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
fn read_u32(data: &[u8], offset: &mut usize) -> Result<u32, PluginError> {
    let value = data.get(*offset..*offset + 4).ok_or_else(|| {
        PluginError::MalformedArchive("truncated length-prefixed signing field".into())
    })?;
    *offset += 4;
    Ok(u32::from_le_bytes(value.try_into().unwrap()))
}
fn length_prefixed<'a>(data: &'a [u8], offset: &mut usize) -> Result<&'a [u8], PluginError> {
    let length = read_u32(data, offset)? as usize;
    let end = offset
        .checked_add(length)
        .ok_or_else(|| PluginError::MalformedArchive("signing field overflow".into()))?;
    let value = data
        .get(*offset..end)
        .ok_or_else(|| PluginError::MalformedArchive("truncated signing field".into()))?;
    *offset = end;
    Ok(value)
}
fn certificate_info(der: &[u8], scheme: &str) -> Option<CertificateInfo> {
    let (remaining, certificate) = parse_x509_certificate(der).ok()?;
    if !remaining.is_empty() {
        return None;
    }
    Some(CertificateInfo {
        sha256: hex(&Sha256::digest(der)),
        subject: certificate.subject().to_string(),
        issuer: certificate.issuer().to_string(),
        serial: certificate.raw_serial_as_string(),
        signature_scheme: scheme.to_owned(),
    })
}

fn parse_signer_block(
    value: &[u8],
    scheme: &str,
    out: &mut Vec<CertificateInfo>,
) -> Result<(), PluginError> {
    let mut outer = 0usize;
    let signers = length_prefixed(value, &mut outer)?;
    let mut cursor = 0usize;
    let mut signer_count = 0usize;
    while cursor < signers.len() {
        signer_count += 1;
        if signer_count > MAX_SIGNERS {
            return Err(PluginError::MalformedArchive(
                "excessive APK signer count".into(),
            ));
        }
        let signer = length_prefixed(signers, &mut cursor)?;
        let mut signer_cursor = 0usize;
        let signed_data = length_prefixed(signer, &mut signer_cursor)?;
        let mut signed_cursor = 0usize;
        let _digests = length_prefixed(signed_data, &mut signed_cursor)?;
        let certificates = length_prefixed(signed_data, &mut signed_cursor)?;
        let mut cert_cursor = 0usize;
        while cert_cursor < certificates.len() {
            if out.len() >= MAX_CERTIFICATES {
                return Err(PluginError::MalformedArchive(
                    "excessive APK certificate count".into(),
                ));
            }
            let der = length_prefixed(certificates, &mut cert_cursor)?;
            if let Some(info) = certificate_info(der, scheme) {
                out.push(info);
            }
        }
    }
    Ok(())
}

pub fn apk_signing_certificates(
    file: &mut File,
    central_directory_offset: u64,
) -> Result<Vec<CertificateInfo>, PluginError> {
    if central_directory_offset < 24 {
        return Ok(Vec::new());
    }
    file.seek(SeekFrom::Start(central_directory_offset - 24))?;
    let mut footer = [0u8; 24];
    file.read_exact(&mut footer)?;
    if &footer[8..] != APK_SIG_MAGIC {
        return Ok(Vec::new());
    }
    let size = u64::from_le_bytes(footer[..8].try_into().unwrap());
    if size < 24 || size > 64 * 1024 * 1024 || size + 8 > central_directory_offset {
        return Err(PluginError::MalformedArchive(
            "invalid APK Signing Block size".into(),
        ));
    }
    let start = central_directory_offset - size - 8;
    file.seek(SeekFrom::Start(start))?;
    let mut block = vec![0u8; (size + 8) as usize];
    file.read_exact(&mut block)?;
    let leading = u64::from_le_bytes(block[..8].try_into().unwrap());
    if leading != size {
        return Err(PluginError::MalformedArchive(
            "APK Signing Block size mismatch".into(),
        ));
    }
    let pairs_end = block.len() - 24;
    let mut cursor = 8usize;
    let mut certificates = Vec::new();
    while cursor < pairs_end {
        let length_bytes = block
            .get(cursor..cursor + 8)
            .ok_or_else(|| PluginError::MalformedArchive("truncated signing pair".into()))?;
        let length = u64::from_le_bytes(length_bytes.try_into().unwrap()) as usize;
        cursor += 8;
        if length < 4 || cursor.checked_add(length).is_none_or(|end| end > pairs_end) {
            return Err(PluginError::MalformedArchive(
                "invalid signing pair length".into(),
            ));
        }
        let id = u32::from_le_bytes(block[cursor..cursor + 4].try_into().unwrap());
        let value = &block[cursor + 4..cursor + length];
        match id {
            V2_BLOCK_ID => parse_signer_block(value, "apk-signature-scheme-v2", &mut certificates)?,
            V3_BLOCK_ID => parse_signer_block(value, "apk-signature-scheme-v3", &mut certificates)?,
            V31_BLOCK_ID => {
                parse_signer_block(value, "apk-signature-scheme-v3.1", &mut certificates)?
            }
            _ => {}
        }
        cursor += length;
    }
    let mut seen = BTreeSet::new();
    certificates.retain(|certificate| seen.insert(certificate.sha256.clone()));
    Ok(certificates)
}

pub fn scan_der_certificates(data: &[u8], scheme: &str) -> Vec<CertificateInfo> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    // PKCS#7 SignedData nests certificate DER sequences. Scan only plausible DER
    // SEQUENCE offsets and require an exact certificate parse.
    for offset in 0..data.len().saturating_sub(4) {
        if data[offset] != 0x30 {
            continue;
        }
        let first = data[offset + 1];
        let (header, length) = if first & 0x80 == 0 {
            (2usize, first as usize)
        } else {
            let count = (first & 0x7f) as usize;
            if count == 0 || count > 4 || offset + 2 + count > data.len() {
                continue;
            }
            let mut length = 0usize;
            for byte in &data[offset + 2..offset + 2 + count] {
                length = (length << 8) | *byte as usize;
            }
            (2 + count, length)
        };
        let Some(end) = offset
            .checked_add(header)
            .and_then(|value| value.checked_add(length))
        else {
            continue;
        };
        if end > data.len() || length < 128 {
            continue;
        }
        let der = &data[offset..end];
        if let Some(info) = certificate_info(der, scheme) {
            if seen.insert(info.sha256.clone()) {
                out.push(info);
            }
            if out.len() >= MAX_CERTIFICATES {
                break;
            }
        }
    }
    out
}
