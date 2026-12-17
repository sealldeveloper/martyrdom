use anyhow::{Result, anyhow, bail};
use der::Reader;

pub const OID_PBE_SHA1_3DES: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x05, 0x01, 0x03,
];
pub const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
pub const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
pub const OID_DES_EDE3_CBC: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07];
pub const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

#[derive(Debug, Clone)]
pub enum PbeItem {
    TripleDes {
        entry_salt: Vec<u8>,
        ciphertext: Vec<u8>,
    },
    Pbes2 {
        entry_salt: Vec<u8>,
        iteration_count: u32,
        key_length: u32,
        iv: Vec<u8>,
        ciphertext: Vec<u8>,
    },
}
impl PbeItem {
    pub fn algorithm(&self) -> &'static str {
        match self {
            Self::TripleDes { .. } => "pbe_sha1_3des_cbc",
            Self::Pbes2 { .. } => "pbes2_pbkdf2_sha256_aes256_cbc",
        }
    }
    pub fn iterations(&self) -> u32 {
        match self {
            Self::TripleDes { .. } => 1,
            Self::Pbes2 {
                iteration_count, ..
            } => *iteration_count,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoginBlob {
    pub cipher: &'static str,
}

pub fn decode_login_blob(bytes: &[u8]) -> Result<LoginBlob> {
    let top = parse_der(bytes)?;
    let sequence = top.as_sequence()?;
    let algorithm = child(sequence, 1, "login blob")?.as_sequence()?;
    let oid = child(algorithm, 0, "login algorithm")?.as_oid()?;
    let cipher = if oid == OID_DES_EDE3_CBC {
        "3des_cbc"
    } else if oid == OID_AES256_CBC {
        "aes256_cbc"
    } else {
        bail!("unsupported Firefox login cipher")
    };
    let iv = child(algorithm, 1, "login algorithm")?.as_octets()?;
    let ciphertext = child(sequence, 2, "login blob")?.as_octets()?;
    if iv.is_empty() || ciphertext.is_empty() {
        bail!("Firefox login blob had empty cryptographic fields");
    }
    Ok(LoginBlob { cipher })
}

pub fn decode_pbe_item(bytes: &[u8]) -> Result<PbeItem> {
    let top = parse_der(bytes)?;
    let sequence = top.as_sequence()?;
    let algorithm = child(sequence, 0, "PBE item")?.as_sequence()?;
    let oid = child(algorithm, 0, "PBE algorithm")?.as_oid()?;
    if oid == OID_PBE_SHA1_3DES {
        let parameters = child(algorithm, 1, "3DES parameters")?.as_sequence()?;
        return Ok(PbeItem::TripleDes {
            entry_salt: child(parameters, 0, "3DES parameters")?
                .as_octets()?
                .to_vec(),
            ciphertext: child(sequence, 1, "3DES PBE")?.as_octets()?.to_vec(),
        });
    }
    if oid == OID_PBES2 {
        let pbes2 = child(algorithm, 1, "PBES2 parameters")?.as_sequence()?;
        let kdf = child(pbes2, 0, "PBES2 KDF")?.as_sequence()?;
        if child(kdf, 0, "PBES2 KDF")?.as_oid()? != OID_PBKDF2 {
            bail!("unsupported NSS PBES2 key derivation function");
        }
        let kp = child(kdf, 1, "PBKDF2 parameters")?.as_sequence()?;
        let encryption = child(pbes2, 1, "PBES2 encryption")?.as_sequence()?;
        if child(encryption, 0, "PBES2 encryption")?.as_oid()? != OID_AES256_CBC {
            bail!("unsupported NSS PBES2 encryption algorithm");
        }
        return Ok(PbeItem::Pbes2 {
            entry_salt: child(kp, 0, "PBKDF2 parameters")?.as_octets()?.to_vec(),
            iteration_count: child(kp, 1, "PBKDF2 parameters")?.as_uint()?,
            key_length: child(kp, 2, "PBKDF2 parameters")?.as_uint()?,
            iv: child(encryption, 1, "PBES2 encryption")?
                .as_octets()?
                .to_vec(),
            ciphertext: child(sequence, 1, "PBES2 PBE")?.as_octets()?.to_vec(),
        });
    }
    bail!("unsupported NSS PBE algorithm")
}

enum Der<'a> {
    Sequence(Vec<Der<'a>>),
    OctetString(&'a [u8]),
    Oid(&'a [u8]),
    Integer(&'a [u8]),
    Other,
}
impl<'a> Der<'a> {
    fn as_sequence(&self) -> Result<&[Der<'a>]> {
        if let Self::Sequence(v) = self {
            Ok(v)
        } else {
            bail!("expected DER SEQUENCE")
        }
    }
    fn as_octets(&self) -> Result<&'a [u8]> {
        if let Self::OctetString(v) = self {
            Ok(v)
        } else {
            bail!("expected DER OCTET STRING")
        }
    }
    fn as_oid(&self) -> Result<&'a [u8]> {
        if let Self::Oid(v) = self {
            Ok(v)
        } else {
            bail!("expected DER OBJECT IDENTIFIER")
        }
    }
    fn as_uint(&self) -> Result<u32> {
        let Self::Integer(bytes) = self else {
            bail!("expected DER INTEGER")
        };
        if bytes.is_empty() || bytes.len() > 4 {
            bail!("DER INTEGER exceeded supported range")
        }
        Ok(bytes.iter().fold(0u32, |v, b| (v << 8) | u32::from(*b)))
    }
}
fn child<'a, 'b>(items: &'a [Der<'b>], index: usize, context: &str) -> Result<&'a Der<'b>> {
    items
        .get(index)
        .ok_or_else(|| anyhow!("missing DER element {index} in {context}"))
}
fn parse_one<'a>(reader: &mut der::SliceReader<'a>) -> Result<Der<'a>> {
    use der::{Decode, Reader};
    let header = der::Header::decode(reader).map_err(|e| anyhow!(e.to_string()))?;
    let body = reader
        .read_slice(header.length)
        .map_err(|e| anyhow!(e.to_string()))?;
    match header.tag {
        der::Tag::Sequence => {
            let mut inner = der::SliceReader::new(body).map_err(|e| anyhow!(e.to_string()))?;
            let mut values = Vec::new();
            while !inner.is_finished() {
                values.push(parse_one(&mut inner)?)
            }
            Ok(Der::Sequence(values))
        }
        der::Tag::OctetString => Ok(Der::OctetString(body)),
        der::Tag::ObjectIdentifier => Ok(Der::Oid(body)),
        der::Tag::Integer => Ok(Der::Integer(body)),
        _ => Ok(Der::Other),
    }
}
fn parse_der<'a>(bytes: &'a [u8]) -> Result<Der<'a>> {
    let mut reader = der::SliceReader::new(bytes).map_err(|e| anyhow!(e.to_string()))?;
    let parsed = parse_one(&mut reader)?;
    if !reader.is_finished() {
        bail!("trailing DER data")
    }
    Ok(parsed)
}
