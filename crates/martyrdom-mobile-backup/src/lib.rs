//! Bounded, offline recovery primitives for mobile backup containers.
//!
//! The initial supported format is Android's legacy ADB `.ab` container. Secrets
//! remain caller-owned, recovered bytes are streamed to a caller-owned writer,
//! and no key material is returned.

use std::{
    io::{self, BufRead, BufReader, Read, Write},
    sync::atomic::{AtomicBool, Ordering},
};

use aes::{
    Aes256,
    cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray},
};
use flate2::write::ZlibDecoder;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8] = b"ANDROID BACKUP\n";
const AES_NAME: &str = "AES-256";
const MAX_HEADER_LINE: usize = 4096;
const MAX_SALT_BYTES: usize = 64;
const MAX_MASTER_BLOB_BYTES: usize = 1024;
pub const HARD_MAX_PBKDF_ROUNDS: u32 = 10_000_000;
pub const HARD_MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encryption {
    None,
    Aes256,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdbBackupMetadata {
    pub version: u8,
    pub compressed: bool,
    pub encryption: Encryption,
    pub pbkdf_rounds: Option<u32>,
    pub password_fallback_used: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryResult {
    pub metadata: AdbBackupMetadata,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub output_sha256: [u8; 32],
}

pub struct RecoveryOptions<'a> {
    pub password: Option<&'a str>,
    pub max_input_bytes: u64,
    pub max_output_bytes: u64,
    pub max_pbkdf_rounds: u32,
    pub cancelled: &'a AtomicBool,
}

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("recovery was cancelled")]
    Cancelled,
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("decrypted TAR exceeds configured byte limit ({actual} > {limit})")]
    OutputTooLarge { actual: u64, limit: u64 },
    #[error("invalid Android backup header")]
    InvalidHeader,
    #[error("unsupported Android backup version {0}; versions 1 through 5 are supported")]
    UnsupportedVersion(u64),
    #[error("unsupported Android backup encryption method")]
    UnsupportedEncryption,
    #[error("encrypted Android backup requires a password")]
    PasswordRequired,
    #[error("Android backup PBKDF work factor is outside the configured bound")]
    WorkFactor,
    #[error("Android backup password or encrypted master-key checksum is incorrect")]
    AuthenticationFailed,
    #[error("encrypted Android backup payload is malformed")]
    MalformedCiphertext,
    #[error("decrypted Android backup compression stream is invalid")]
    InvalidCompression,
    #[error("recovered payload is not a valid TAR stream")]
    InvalidTar,
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Recover one complete Android ADB backup into its TAR stream.
///
/// `input_size` is obtained by the caller from a pinned regular file and is
/// checked before any PBKDF work. The output writer is never finalized by this
/// function; the caller controls durable commit/cleanup.
pub fn recover_adb_backup<R: Read, W: Write>(
    reader: R,
    input_size: u64,
    writer: W,
    options: RecoveryOptions<'_>,
) -> Result<RecoveryResult, BackupError> {
    if input_size > options.max_input_bytes {
        return Err(BackupError::InputTooLarge {
            actual: input_size,
            limit: options.max_input_bytes,
        });
    }
    if options.max_output_bytes == 0 || options.max_output_bytes > HARD_MAX_OUTPUT_BYTES {
        return Err(BackupError::OutputTooLarge {
            actual: options.max_output_bytes,
            limit: HARD_MAX_OUTPUT_BYTES,
        });
    }
    check_cancelled(options.cancelled)?;

    let counted = CountingReader::new(reader);
    let mut input = BufReader::with_capacity(128 * 1024, counted);
    let mut magic = [0_u8; MAGIC.len()];
    input
        .read_exact(&mut magic)
        .map_err(|_| BackupError::InvalidHeader)?;
    if magic != MAGIC {
        return Err(BackupError::InvalidHeader);
    }
    let version_number = parse_decimal_line(&mut input)?;
    if !(1..=5).contains(&version_number) {
        return Err(BackupError::UnsupportedVersion(version_number));
    }
    let version = version_number as u8;
    let compressed = match parse_decimal_line(&mut input)? {
        0 => false,
        1 => true,
        _ => return Err(BackupError::InvalidHeader),
    };
    let encryption_line = read_header_line(&mut input)?;

    let mut password_fallback_used = false;
    let (encryption, pbkdf_rounds, payload_key_iv) = match encryption_line.as_str() {
        "none" => (Encryption::None, None, None),
        AES_NAME => {
            let user_salt = decode_header_hex(&read_header_line(&mut input)?, MAX_SALT_BYTES)?;
            let checksum_salt = decode_header_hex(&read_header_line(&mut input)?, MAX_SALT_BYTES)?;
            let rounds_u64 = parse_decimal_line(&mut input)?;
            let rounds = u32::try_from(rounds_u64).map_err(|_| BackupError::WorkFactor)?;
            if rounds == 0 || rounds > options.max_pbkdf_rounds.min(HARD_MAX_PBKDF_ROUNDS) {
                return Err(BackupError::WorkFactor);
            }
            let user_iv = decode_fixed::<16>(&read_header_line(&mut input)?)?;
            let master_blob =
                decode_header_hex(&read_header_line(&mut input)?, MAX_MASTER_BLOB_BYTES)?;
            let password = options.password.ok_or(BackupError::PasswordRequired)?;
            check_cancelled(options.cancelled)?;
            let current = unwrap_master_key(
                password,
                PasswordEncoding::Utf8,
                &user_salt,
                &checksum_salt,
                rounds,
                user_iv,
                &master_blob,
                options.cancelled,
            );
            let keys = match current {
                Ok(keys) => keys,
                Err(BackupError::AuthenticationFailed) if version == 1 => {
                    check_cancelled(options.cancelled)?;
                    let keys = unwrap_master_key(
                        password,
                        PasswordEncoding::LegacyEightBit,
                        &user_salt,
                        &checksum_salt,
                        rounds,
                        user_iv,
                        &master_blob,
                        options.cancelled,
                    )?;
                    password_fallback_used = true;
                    keys
                }
                Err(error) => return Err(error),
            };
            (Encryption::Aes256, Some(rounds), Some(keys))
        }
        _ => return Err(BackupError::UnsupportedEncryption),
    };

    let bounded = BoundedHashWriter::new(writer, options.max_output_bytes, options.cancelled);
    let mut sink = if compressed {
        PlainSink::Compressed(ZlibDecoder::new(bounded))
    } else {
        PlainSink::Raw(bounded)
    };

    match payload_key_iv {
        None => copy_plain_payload(&mut input, &mut sink, options.cancelled)?,
        Some(keys) => decrypt_payload(&mut input, &mut sink, &keys, options.cancelled)?,
    }
    let summary = sink.finish()?;
    if !valid_tar_prefix(&summary.prefix, summary.bytes) {
        return Err(BackupError::InvalidTar);
    }
    let input_bytes = input.get_ref().count;
    if input_bytes != input_size {
        return Err(BackupError::InvalidHeader);
    }

    Ok(RecoveryResult {
        metadata: AdbBackupMetadata {
            version,
            compressed,
            encryption,
            pbkdf_rounds,
            password_fallback_used,
        },
        input_bytes,
        output_bytes: summary.bytes,
        output_sha256: summary.sha256,
    })
}

#[derive(Clone, Copy)]
enum PasswordEncoding {
    Utf8,
    LegacyEightBit,
}

struct PayloadKeys {
    iv: [u8; 16],
    key: Zeroizing<[u8; 32]>,
}

fn unwrap_master_key(
    password: &str,
    encoding: PasswordEncoding,
    user_salt: &[u8],
    checksum_salt: &[u8],
    rounds: u32,
    user_iv: [u8; 16],
    blob: &[u8],
    cancelled: &AtomicBool,
) -> Result<PayloadKeys, BackupError> {
    let password_bytes = encoded_password(password, encoding);
    let mut user_key = Zeroizing::new([0_u8; 32]);
    derive_sha1(
        &password_bytes,
        user_salt,
        rounds,
        user_key.as_mut(),
        cancelled,
    )?;
    let clear = decrypt_small_cbc(&user_key, user_iv, blob)?;
    let (iv, master_key, expected_checksum) = parse_master_blob(&clear)?;
    let checksum_password = checksum_password(&master_key, encoding);
    let mut calculated = Zeroizing::new([0_u8; 32]);
    derive_sha1(
        &checksum_password,
        checksum_salt,
        rounds,
        calculated.as_mut(),
        cancelled,
    )?;
    if !constant_time_equal(calculated.as_ref(), &expected_checksum) {
        return Err(BackupError::AuthenticationFailed);
    }
    Ok(PayloadKeys {
        iv,
        key: Zeroizing::new(master_key),
    })
}

fn derive_sha1(
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    output: &mut [u8],
    cancelled: &AtomicBool,
) -> Result<(), BackupError> {
    let base_mac = <Hmac<Sha1> as Mac>::new_from_slice(password)
        .map_err(|_| BackupError::AuthenticationFailed)?;
    let digest_bytes = 20_usize;
    for (block_index, destination) in output.chunks_mut(digest_bytes).enumerate() {
        check_cancelled(cancelled)?;
        let counter = u32::try_from(block_index + 1).map_err(|_| BackupError::WorkFactor)?;
        let mut mac = base_mac.clone();
        mac.update(salt);
        mac.update(&counter.to_be_bytes());
        let mut actual = Zeroizing::new(<[u8; 20]>::from(mac.finalize().into_bytes()));
        let mut derived = Zeroizing::new(*actual);
        for round in 1..rounds {
            if round % 1024 == 0 {
                check_cancelled(cancelled)?;
            }
            let mut mac = base_mac.clone();
            mac.update(actual.as_ref());
            *actual = mac.finalize().into_bytes().into();
            for (left, right) in derived.iter_mut().zip(actual.iter()) {
                *left ^= *right;
            }
        }
        destination.copy_from_slice(&derived[..destination.len()]);
    }
    Ok(())
}

fn encoded_password(password: &str, encoding: PasswordEncoding) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(match encoding {
        PasswordEncoding::Utf8 => password.as_bytes().to_vec(),
        PasswordEncoding::LegacyEightBit => {
            password.encode_utf16().map(|unit| unit as u8).collect()
        }
    })
}

fn checksum_password(key: &[u8; 32], encoding: PasswordEncoding) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(match encoding {
        PasswordEncoding::LegacyEightBit => key.to_vec(),
        PasswordEncoding::Utf8 => {
            let mut bytes = Vec::with_capacity(64);
            for value in key {
                // AOSP casts each signed Java byte directly to char. Bytes with
                // the high bit set therefore become U+FF80..U+FFFF, not
                // U+0080..U+00FF, before the current UTF-8 PBKDF encoding.
                let codepoint = if *value < 0x80 {
                    u32::from(*value)
                } else {
                    0xff00 | u32::from(*value)
                };
                let character = char::from_u32(codepoint).expect("Java byte cast is a scalar");
                let mut encoded = [0_u8; 4];
                bytes.extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
            }
            bytes
        }
    })
}

fn decrypt_small_cbc(
    key: &[u8; 32],
    iv: [u8; 16],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, BackupError> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(BackupError::AuthenticationFailed);
    }
    let cipher = Aes256::new_from_slice(key).map_err(|_| BackupError::AuthenticationFailed)?;
    let mut output = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    let mut previous = iv;
    for chunk in ciphertext.chunks_exact(16) {
        let mut block: [u8; 16] = chunk.try_into().expect("exact block");
        cipher.decrypt_block(GenericArray::from_mut_slice(&mut block));
        for (byte, chain) in block.iter_mut().zip(previous) {
            *byte ^= chain;
        }
        output.extend_from_slice(&block);
        previous.copy_from_slice(chunk);
    }
    let length = pkcs7_length(&output).map_err(|_| BackupError::AuthenticationFailed)?;
    output.truncate(length);
    Ok(output)
}

fn parse_master_blob(clear: &[u8]) -> Result<([u8; 16], [u8; 32], [u8; 32]), BackupError> {
    let mut cursor = 0_usize;
    let iv = take_length_prefixed(clear, &mut cursor)?;
    let key = take_length_prefixed(clear, &mut cursor)?;
    let checksum = take_length_prefixed(clear, &mut cursor)?;
    if cursor != clear.len() || iv.len() != 16 || key.len() != 32 || checksum.len() != 32 {
        return Err(BackupError::AuthenticationFailed);
    }
    Ok((
        iv.try_into().expect("length checked"),
        key.try_into().expect("length checked"),
        checksum.try_into().expect("length checked"),
    ))
}

fn take_length_prefixed<'a>(bytes: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], BackupError> {
    let length = usize::from(
        *bytes
            .get(*cursor)
            .ok_or(BackupError::AuthenticationFailed)?,
    );
    *cursor += 1;
    let end = cursor
        .checked_add(length)
        .ok_or(BackupError::AuthenticationFailed)?;
    let result = bytes
        .get(*cursor..end)
        .ok_or(BackupError::AuthenticationFailed)?;
    *cursor = end;
    Ok(result)
}

fn decrypt_payload<R: Read, W: Write>(
    input: &mut R,
    sink: &mut PlainSink<W>,
    keys: &PayloadKeys,
    cancelled: &AtomicBool,
) -> Result<(), BackupError> {
    let cipher =
        Aes256::new_from_slice(keys.key.as_ref()).map_err(|_| BackupError::MalformedCiphertext)?;
    let mut previous = keys.iv;
    let mut pending: Option<[u8; 16]> = None;
    loop {
        check_cancelled(cancelled)?;
        let Some(ciphertext) = read_cipher_block(input)? else {
            break;
        };
        let mut plaintext = ciphertext;
        cipher.decrypt_block(GenericArray::from_mut_slice(&mut plaintext));
        for (byte, chain) in plaintext.iter_mut().zip(previous) {
            *byte ^= chain;
        }
        previous = ciphertext;
        if let Some(block) = pending.replace(plaintext) {
            sink.write_all(&block)?;
        }
    }
    let final_block = pending.ok_or(BackupError::MalformedCiphertext)?;
    let length = pkcs7_length(&final_block).map_err(|_| BackupError::AuthenticationFailed)?;
    sink.write_all(&final_block[..length])?;
    Ok(())
}

fn copy_plain_payload<R: Read, W: Write>(
    input: &mut R,
    sink: &mut PlainSink<W>,
    cancelled: &AtomicBool,
) -> Result<(), BackupError> {
    let mut buffer = vec![0_u8; 128 * 1024];
    loop {
        check_cancelled(cancelled)?;
        let count = input.read(&mut buffer)?;
        if count == 0 {
            return Ok(());
        }
        sink.write_all(&buffer[..count])?;
    }
}

fn read_cipher_block<R: Read>(input: &mut R) -> Result<Option<[u8; 16]>, BackupError> {
    let mut block = [0_u8; 16];
    let mut filled = 0;
    while filled < block.len() {
        let count = input.read(&mut block[filled..])?;
        if count == 0 {
            return if filled == 0 {
                Ok(None)
            } else {
                Err(BackupError::MalformedCiphertext)
            };
        }
        filled += count;
    }
    Ok(Some(block))
}

fn pkcs7_length(bytes: &[u8]) -> Result<usize, ()> {
    let padding = usize::from(*bytes.last().ok_or(())?);
    if padding == 0 || padding > 16 || padding > bytes.len() {
        return Err(());
    }
    if !bytes[bytes.len() - padding..]
        .iter()
        .all(|value| usize::from(*value) == padding)
    {
        return Err(());
    }
    Ok(bytes.len() - padding)
}

fn read_header_line<R: BufRead>(reader: &mut R) -> Result<String, BackupError> {
    let mut bytes = Vec::new();
    let count = reader
        .take((MAX_HEADER_LINE + 2) as u64)
        .read_until(b'\n', &mut bytes)?;
    if count == 0 || count > MAX_HEADER_LINE + 1 || bytes.last() != Some(&b'\n') {
        return Err(BackupError::InvalidHeader);
    }
    bytes.pop();
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    if bytes.is_empty() || bytes.iter().any(|byte| byte.is_ascii_control()) {
        return Err(BackupError::InvalidHeader);
    }
    String::from_utf8(bytes).map_err(|_| BackupError::InvalidHeader)
}

fn parse_decimal_line<R: BufRead>(reader: &mut R) -> Result<u64, BackupError> {
    let line = read_header_line(reader)?;
    if line.len() > 20
        || !line.bytes().all(|byte| byte.is_ascii_digit())
        || line.len() > 1 && line.starts_with('0')
    {
        return Err(BackupError::InvalidHeader);
    }
    line.parse().map_err(|_| BackupError::InvalidHeader)
}

fn decode_header_hex(line: &str, maximum: usize) -> Result<Vec<u8>, BackupError> {
    if line.len() > maximum.saturating_mul(2)
        || !line.len().is_multiple_of(2)
        || !line.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(BackupError::InvalidHeader);
    }
    let decoded = hex::decode(line).map_err(|_| BackupError::InvalidHeader)?;
    if decoded.is_empty() {
        return Err(BackupError::InvalidHeader);
    }
    Ok(decoded)
}

fn decode_fixed<const N: usize>(line: &str) -> Result<[u8; N], BackupError> {
    decode_header_hex(line, N)?
        .try_into()
        .map_err(|_| BackupError::InvalidHeader)
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), BackupError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(BackupError::Cancelled)
    } else {
        Ok(())
    }
}

struct CountingReader<R> {
    inner: R,
    count: u64,
}

impl<R> CountingReader<R> {
    fn new(inner: R) -> Self {
        Self { inner, count: 0 }
    }
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.count = self.count.saturating_add(count as u64);
        Ok(count)
    }
}

struct OutputSummary {
    bytes: u64,
    sha256: [u8; 32],
    prefix: Vec<u8>,
}

struct BoundedHashWriter<'a, W> {
    inner: W,
    maximum: u64,
    bytes: u64,
    hasher: Sha256,
    prefix: Vec<u8>,
    cancelled: &'a AtomicBool,
}

impl<'a, W> BoundedHashWriter<'a, W> {
    fn new(inner: W, maximum: u64, cancelled: &'a AtomicBool) -> Self {
        Self {
            inner,
            maximum,
            bytes: 0,
            hasher: Sha256::new(),
            prefix: Vec::with_capacity(512),
            cancelled,
        }
    }

    fn finish(mut self) -> Result<OutputSummary, BackupError>
    where
        W: Write,
    {
        self.inner.flush()?;
        let digest: [u8; 32] = self.hasher.finalize().into();
        Ok(OutputSummary {
            bytes: self.bytes,
            sha256: digest,
            prefix: self.prefix,
        })
    }
}

impl<W: Write> Write for BoundedHashWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        let next = self
            .bytes
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::FileTooLarge, "output too large"))?;
        if next > self.maximum {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "output too large",
            ));
        }
        self.inner.write_all(bytes)?;
        if self.prefix.len() < 512 {
            let count = (512 - self.prefix.len()).min(bytes.len());
            self.prefix.extend_from_slice(&bytes[..count]);
        }
        self.hasher.update(bytes);
        self.bytes = next;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

enum PlainSink<'a, W: Write> {
    Raw(BoundedHashWriter<'a, W>),
    Compressed(ZlibDecoder<BoundedHashWriter<'a, W>>),
}

impl<W: Write> PlainSink<'_, W> {
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), BackupError> {
        match self {
            Self::Raw(writer) => {
                let limit = writer.maximum;
                writer
                    .write_all(bytes)
                    .map_err(|error| map_output_io(error, limit))
            }
            Self::Compressed(writer) => {
                let limit = writer.get_ref().maximum;
                writer
                    .write_all(bytes)
                    .map_err(|error| map_compressed_io(error, limit))
            }
        }
    }

    fn finish(self) -> Result<OutputSummary, BackupError> {
        let writer = match self {
            Self::Raw(writer) => writer,
            Self::Compressed(writer) => {
                let limit = writer.get_ref().maximum;
                writer
                    .finish()
                    .map_err(|error| map_compressed_io(error, limit))?
            }
        };
        writer.finish().map_err(map_output_error)
    }
}

fn map_output_io(error: io::Error, limit: u64) -> BackupError {
    match error.kind() {
        io::ErrorKind::Interrupted => BackupError::Cancelled,
        io::ErrorKind::FileTooLarge => BackupError::OutputTooLarge {
            actual: limit.saturating_add(1),
            limit,
        },
        _ => BackupError::Io(error),
    }
}

fn map_compressed_io(error: io::Error, limit: u64) -> BackupError {
    match error.kind() {
        io::ErrorKind::Interrupted | io::ErrorKind::FileTooLarge => map_output_io(error, limit),
        _ => BackupError::InvalidCompression,
    }
}

fn map_output_error(error: BackupError) -> BackupError {
    error
}

fn valid_tar_prefix(prefix: &[u8], total: u64) -> bool {
    if total < 512 || prefix.len() < 512 {
        return false;
    }
    let header = &prefix[..512];
    if header.iter().all(|byte| *byte == 0) {
        return true;
    }
    let stored = parse_tar_octal(&header[148..156]);
    let Some(stored) = stored else { return false };
    let calculated = header
        .iter()
        .enumerate()
        .map(|(index, byte)| {
            if (148..156).contains(&index) {
                b' '
            } else {
                *byte
            }
        })
        .map(u64::from)
        .sum::<u64>();
    stored == calculated
}

fn parse_tar_octal(bytes: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(bytes).ok()?.trim_matches(['\0', ' ']);
    if text.is_empty() || !text.bytes().all(|byte| matches!(byte, b'0'..=b'7')) {
        return None;
    }
    u64::from_str_radix(text, 8).ok()
}

impl Drop for PayloadKeys {
    fn drop(&mut self) {
        self.iv.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_sha1_known_answer() {
        let mut output = [0_u8; 20];
        pbkdf2::pbkdf2_hmac::<Sha1>(b"password", b"salt", 1, &mut output);
        assert_eq!(
            hex::encode(output),
            "0c60c80f961f0e71f3a9b524af6012062fe037a6"
        );
        let cancelled = AtomicBool::new(false);
        let mut bounded = [0_u8; 20];
        derive_sha1(b"password", b"salt", 1, &mut bounded, &cancelled).unwrap();
        assert_eq!(bounded, output);

        let mut multi_expected = [0_u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha1>(
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            &mut multi_expected,
        );
        let mut multi_actual = [0_u8; 32];
        derive_sha1(
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            &mut multi_actual,
            &cancelled,
        )
        .unwrap();
        assert_eq!(multi_actual, multi_expected);
    }

    #[test]
    fn legacy_password_encoding_uses_low_utf16_bytes() {
        assert_eq!(
            &*encoded_password("A\u{100}😀", PasswordEncoding::LegacyEightBit),
            &[65, 0, 61, 0]
        );
    }

    #[test]
    fn current_checksum_encoding_matches_signed_java_byte_cast() {
        let mut key = [0_u8; 32];
        key[..3].copy_from_slice(&[0x41, 0x80, 0xff]);
        let encoded = checksum_password(&key, PasswordEncoding::Utf8);
        assert_eq!(&encoded[..7], &[0x41, 0xef, 0xbe, 0x80, 0xef, 0xbf, 0xbf]);
        assert_eq!(
            &*checksum_password(&key, PasswordEncoding::LegacyEightBit),
            &key
        );
    }

    #[test]
    fn tar_checksum_validation_is_strict() {
        let mut header = [0_u8; 512];
        header[..5].copy_from_slice(b"a.txt");
        header[100..108].copy_from_slice(b"0000644\0");
        header[124..136].copy_from_slice(b"00000000000\0");
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        let sum: u64 = header
            .iter()
            .enumerate()
            .map(|(i, b)| if (148..156).contains(&i) { b' ' } else { *b })
            .map(u64::from)
            .sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        assert!(valid_tar_prefix(&header, 512));
        header[0] ^= 1;
        assert!(!valid_tar_prefix(&header, 512));
    }
}
