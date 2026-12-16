use anyhow::{Result, anyhow, bail};

pub const OID_PBE_SHA1_3DES: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x05, 0x01, 0x03,
];
pub const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
pub const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
pub const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
pub const OID_DES_EDE3_CBC: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07];
pub const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

pub struct LoginBlob {
    pub cipher_oid: Vec<u8>,
    pub iv: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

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

pub fn decode_login_blob(bytes: &[u8]) -> Result<LoginBlob> {
    let top = parse_der(bytes)?;
    let sequence = top.as_sequence()?;
    let algorithm = child(sequence, 1, "login blob")?.as_sequence()?;
    Ok(LoginBlob {
        cipher_oid: child(algorithm, 0, "login algorithm")?.as_oid()?.to_vec(),
        iv: child(algorithm, 1, "login algorithm")?
            .as_octets()?
            .to_vec(),
        ciphertext: child(sequence, 2, "login blob")?.as_octets()?.to_vec(),
    })
}

pub fn decode_key3_private_key(bytes: &[u8]) -> Result<Vec<u8>> {
    let outer = parse_der(bytes)?;
    let outer = outer.as_sequence()?;
    let private_key = child(outer, 2, "legacy private key")?.as_octets()?;
    let private_key = parse_der(private_key)?;
    let private_key = private_key.as_sequence()?;
    let integer = child(private_key, 3, "legacy private key material")?.as_integer()?;
    let first_nonzero = integer
        .iter()
        .position(|value| *value != 0)
        .unwrap_or(integer.len());
    Ok(integer[first_nonzero..].to_vec())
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
        let kdf_parameters = child(kdf, 1, "PBKDF2 parameters")?.as_sequence()?;
        let prf = child(kdf_parameters, 3, "PBKDF2 parameters")?.as_sequence()?;
        if child(prf, 0, "PBKDF2 PRF")?.as_oid()? != OID_HMAC_SHA256 {
            bail!("unsupported NSS PBKDF2 pseudorandom function");
        }
        let encryption = child(pbes2, 1, "PBES2 encryption")?.as_sequence()?;
        if child(encryption, 0, "PBES2 encryption")?.as_oid()? != OID_AES256_CBC {
            bail!("unsupported NSS PBES2 encryption algorithm");
        }
        return Ok(PbeItem::Pbes2 {
            entry_salt: child(kdf_parameters, 0, "PBKDF2 parameters")?
                .as_octets()?
                .to_vec(),
            iteration_count: child(kdf_parameters, 1, "PBKDF2 parameters")?.as_uint()?,
            key_length: child(kdf_parameters, 2, "PBKDF2 parameters")?.as_uint()?,
            iv: child(encryption, 1, "PBES2 encryption")?
                .as_octets()?
                .to_vec(),
            ciphertext: child(sequence, 1, "PBES2 PBE")?.as_octets()?.to_vec(),
        });
    }
    bail!("unsupported NSS PBE algorithm")
}

enum Der {
    Sequence(Vec<Der>),
    OctetString(Vec<u8>),
    Oid(Vec<u8>),
    Integer(Vec<u8>),
    Other,
}

impl Der {
    fn as_sequence(&self) -> Result<&[Der]> {
        match self {
            Self::Sequence(value) => Ok(value),
            _ => bail!("expected DER SEQUENCE"),
        }
    }
    fn as_octets(&self) -> Result<&[u8]> {
        match self {
            Self::OctetString(value) => Ok(value),
            _ => bail!("expected DER OCTET STRING"),
        }
    }
    fn as_oid(&self) -> Result<&[u8]> {
        match self {
            Self::Oid(value) => Ok(value),
            _ => bail!("expected DER OBJECT IDENTIFIER"),
        }
    }
    fn as_integer(&self) -> Result<&[u8]> {
        match self {
            Self::Integer(bytes) => Ok(bytes),
            _ => bail!("expected DER INTEGER"),
        }
    }
    fn as_uint(&self) -> Result<u32> {
        let Self::Integer(bytes) = self else {
            bail!("expected DER INTEGER");
        };
        if bytes.is_empty() || bytes.len() > 4 {
            bail!("DER INTEGER exceeded supported range");
        }
        Ok(bytes
            .iter()
            .fold(0_u32, |value, byte| (value << 8) | u32::from(*byte)))
    }
}

fn child<'a>(items: &'a [Der], index: usize, context: &str) -> Result<&'a Der> {
    items
        .get(index)
        .ok_or_else(|| anyhow!("missing DER element {index} in {context}"))
}

fn parse_one(reader: &mut der::SliceReader<'_>) -> Result<Der> {
    use der::{Decode, Reader};
    let header = der::Header::decode(reader).map_err(|error| anyhow!(error.to_string()))?;
    let body = reader
        .read_slice(header.length)
        .map_err(|error| anyhow!(error.to_string()))?;
    match header.tag {
        der::Tag::Sequence => {
            let mut inner =
                der::SliceReader::new(body).map_err(|error| anyhow!(error.to_string()))?;
            let mut values = Vec::new();
            while !inner.is_finished() {
                values.push(parse_one(&mut inner)?);
            }
            Ok(Der::Sequence(values))
        }
        der::Tag::OctetString => Ok(Der::OctetString(body.to_vec())),
        der::Tag::ObjectIdentifier => Ok(Der::Oid(body.to_vec())),
        der::Tag::Integer => Ok(Der::Integer(body.to_vec())),
        _ => Ok(Der::Other),
    }
}

fn parse_der(bytes: &[u8]) -> Result<Der> {
    let mut reader = der::SliceReader::new(bytes).map_err(|error| anyhow!(error.to_string()))?;
    parse_one(&mut reader)
}
