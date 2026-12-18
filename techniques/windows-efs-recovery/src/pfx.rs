//! Strict PKCS#12 key acquisition for the explicitly paired EFS certificate.
use crate::PluginError;
use openssl::{hash::MessageDigest, pkcs12::Pkcs12, pkey::PKey};
use zeroize::Zeroizing;

pub(crate) const MAX_PFX_BYTES: usize = 1024 * 1024;

pub(crate) fn encrypted_pkcs8_to_der(pem: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let fail = || PluginError::Recovery("encrypted PKCS#8 authentication failed".into());
    let text = std::str::from_utf8(pem).map_err(|_| fail())?;
    if !(text.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----\n")
        || text.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----\r\n"))
        || !text.trim_end().ends_with("-----END ENCRYPTED PRIVATE KEY-----") {
        return Err(fail());
    }
    let key = PKey::private_key_from_pem_passphrase(pem, password.as_bytes()).map_err(|_| fail())?;
    if key.rsa().is_err() { return Err(fail()); }
    let der = key.private_key_to_pkcs8().map_err(|_| fail())?;
    if der.len() > 65_536 { return Err(fail()); }
    Ok(Zeroizing::new(der))
}


// A PFX without a MAC cannot authenticate its contents. Reject it before
// calling OpenSSL (which permits un-MACed archives). Also cap MAC iteration
// counts before invoking the password KDF. Only definite-length DER is accepted.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len0, rest) = rest.split_first()?;
    let (length, body) = if len0 < 128 {
        (len0 as usize, rest)
    } else {
        let count = (len0 & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < count || rest[0] == 0 {
            return None;
        }
        let mut length = 0usize;
        for byte in &rest[..count] {
            length = length.checked_mul(256)?.checked_add(*byte as usize)?;
        }
        if length < 128 { return None; }
        (length, &rest[count..])
    };
    if length > body.len() { return None; }
    Some((tag, &body[..length], &body[length..]))
}

fn checked_pfx_mac(input: &[u8]) -> Result<(), PluginError> {
    let invalid = || PluginError::Recovery("PFX authentication failed or unsupported PFX format".into());
    let (tag, body, remaining) = element(input).ok_or_else(invalid)?;
    if tag != 0x30 || !remaining.is_empty() { return Err(invalid()); }
    let (version_tag, version, rest) = element(body).ok_or_else(invalid)?;
    if version_tag != 0x02 || version != [3] { return Err(invalid()); }
    let (auth_tag, _, rest) = element(rest).ok_or_else(invalid)?;
    if auth_tag != 0x30 { return Err(invalid()); }
    let (mac_tag, mac, rest) = element(rest).ok_or_else(invalid)?;
    if mac_tag != 0x30 || !rest.is_empty() { return Err(invalid()); }
    let (digest_tag, _, rest) = element(mac).ok_or_else(invalid)?;
    if digest_tag != 0x30 { return Err(invalid()); }
    let (salt_tag, salt, rest) = element(rest).ok_or_else(invalid)?;
    if salt_tag != 0x04 || salt.len() < 8 || salt.len() > 64 { return Err(invalid()); }
    let iterations = if rest.is_empty() { 1 } else {
        let (iter_tag, bytes, rest) = element(rest).ok_or_else(invalid)?;
        if iter_tag != 0x02 || !rest.is_empty() || bytes.is_empty() || bytes.len() > 4 || bytes[0] & 0x80 != 0 { return Err(invalid()); }
        let mut count = 0u64;
        for byte in bytes { count = (count << 8) | u64::from(*byte); }
        count
    };
    if !(1..=1_000_000).contains(&iterations) { return Err(invalid()); }
    Ok(())
}

pub(crate) fn rsa_pkcs8_for_ddf(input: &[u8], password: &str, ddf_thumbprint: &[u8]) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let fail = || PluginError::Recovery("PFX authentication or EFS certificate identity failed".into());
    if input.is_empty() || input.len() > MAX_PFX_BYTES || ddf_thumbprint.len() != 20 {
        return Err(fail());
    }
    checked_pfx_mac(input)?;
    let archive = Pkcs12::from_der(input).map_err(|_| fail())?;
    // parse2 verifies the PFX MAC with the provided password before exposing
    // the key. Do not accept unauthenticated PFX, even if the key decrypts.
    let parsed = archive.parse2(password).map_err(|_| fail())?;
    let certificate = parsed.cert.ok_or_else(fail)?;
    let private_key = parsed.pkey.ok_or_else(fail)?;
    if private_key.rsa().is_err() || !certificate.public_key().map_err(|_| fail())?.public_eq(&private_key) {
        return Err(fail());
    }
    let fingerprint = certificate.digest(MessageDigest::sha1()).map_err(|_| fail())?;
    if fingerprint.as_ref() != ddf_thumbprint { return Err(fail()); }
    let pkcs8 = private_key.private_key_to_pkcs8().map_err(|_| fail())?;
    if pkcs8.len() > 65_536 { return Err(fail()); }
    Ok(Zeroizing::new(pkcs8))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{asn1::Asn1Time, pkey::PKey, rsa::Rsa, x509::{X509, X509NameBuilder}};

    #[test]
    fn pfx_roundtrip_requires_password_mac_and_matching_certificate() {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "Synthetic EFS test").unwrap();
        let name = name.build();
        let mut builder = X509::builder().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder.set_not_before(Asn1Time::days_from_now(0).unwrap().as_ref()).unwrap();
        builder.set_not_after(Asn1Time::days_from_now(1).unwrap().as_ref()).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        let cert = builder.build();
        let pfx = Pkcs12::builder()
            .pkey(&key)
            .cert(&cert)
            .build2("correct")
            .unwrap()
            .to_der()
            .unwrap();
        let thumbprint = cert.digest(MessageDigest::sha1()).unwrap();
        assert!(!rsa_pkcs8_for_ddf(&pfx, "correct", &thumbprint).unwrap().is_empty());
        assert!(rsa_pkcs8_for_ddf(&pfx, "wrong", &thumbprint).is_err());
        assert!(rsa_pkcs8_for_ddf(&pfx, "correct", &[0u8;20]).is_err());
        let mut tampered = pfx.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(rsa_pkcs8_for_ddf(&tampered, "correct", &thumbprint).is_err());
        assert!(rsa_pkcs8_for_ddf(&pfx[..pfx.len()-1], "correct", &thumbprint).is_err());
    }
}
