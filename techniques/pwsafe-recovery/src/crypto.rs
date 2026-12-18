//! Pure-Rust Password Safe V3 (`.psafe3`) cryptographic envelope parsing,
//! iterative SHA-256 key stretching, Twofish-ECB key unwrapping, and
//! Twofish-CBC body decryption.

use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use subtle::ConstantTimeEq;
use twofish::{
    Twofish,
    cipher::{Block, BlockCipherDecrypt, KeyInit},
};
use zeroize::{Zeroize, Zeroizing};

/// 4-byte Password Safe V3 magic tag.
pub const PWS3_TAG: &[u8; 4] = b"PWS3";
/// 16-byte unencrypted end-of-file sentinel before the trailing 32-byte HMAC.
pub const PWS3_EOF: &[u8; 16] = b"PWS3-EOFPWS3-EOF";
/// Fixed 152-byte V3 header length (`TAG || SALT || ITER || H(P') || B1..B4 || IV`).
pub const HEADER_LEN: usize = 152;
/// Length of the unencrypted EOF marker.
pub const EOF_LEN: usize = 16;
/// Length of the trailing HMAC-SHA256 authentication tag.
pub const HMAC_LEN: usize = 32;
/// Minimum possible valid `.psafe3` size (header + at least 1 body block + EOF + HMAC).
pub const MIN_FILE_LEN: usize = HEADER_LEN + 16 + EOF_LEN + HMAC_LEN;
/// Minimum permitted stretching iteration count.
pub const MIN_ITERATIONS: u32 = 1;
/// Maximum permitted stretching iteration count (DoS guard).
pub const MAX_ITERATIONS: u32 = 5_000_000;

const CANCEL_CHECK_INTERVAL_KDF: u32 = 1024;
const CANCEL_CHECK_INTERVAL_CBC: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    Malformed,
    WorkFactorLimit,
    AuthenticationFailed,
    Cancelled,
}

/// Parsed unauthenticated Password Safe V3 header and ciphertext slices.
#[derive(Debug)]
pub struct Pws3Envelope<'a> {
    pub salt: [u8; 32],
    pub iterations: u32,
    pub stretched_hash: [u8; 32],
    pub b1: [u8; 16],
    pub b2: [u8; 16],
    pub b3: [u8; 16],
    pub b4: [u8; 16],
    pub iv: [u8; 16],
    pub ciphertext: &'a [u8],
    pub expected_hmac: [u8; 32],
}

/// Decrypted body bytes together with the unwrapped HMAC key `L` and expected tag.
///
/// The plaintext MUST NOT be treated as authentic until HMAC-SHA256 over all
/// header and record field values matches `expected_hmac` in constant time.
pub struct DecryptedBody {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub hmac_key: Zeroizing<[u8; 32]>,
    pub expected_hmac: [u8; 32],
}

/// Parse and structurally validate a Password Safe V3 file envelope.
pub fn parse_envelope(data: &[u8]) -> Result<Pws3Envelope<'_>, CryptoError> {
    if data.len() < MIN_FILE_LEN {
        return Err(CryptoError::Malformed);
    }
    if &data[0..4] != PWS3_TAG {
        return Err(CryptoError::Malformed);
    }

    let hmac_start = data.len() - HMAC_LEN;
    let eof_start = hmac_start - EOF_LEN;
    if &data[eof_start..hmac_start] != PWS3_EOF {
        return Err(CryptoError::Malformed);
    }

    let ciphertext = &data[HEADER_LEN..eof_start];
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(CryptoError::Malformed);
    }

    let iterations = u32::from_le_bytes(
        data[36..40]
            .try_into()
            .map_err(|_| CryptoError::Malformed)?,
    );
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err(CryptoError::WorkFactorLimit);
    }

    let mut salt = [0u8; 32];
    salt.copy_from_slice(&data[4..36]);
    let mut stretched_hash = [0u8; 32];
    stretched_hash.copy_from_slice(&data[40..72]);
    let mut b1 = [0u8; 16];
    b1.copy_from_slice(&data[72..88]);
    let mut b2 = [0u8; 16];
    b2.copy_from_slice(&data[88..104]);
    let mut b3 = [0u8; 16];
    b3.copy_from_slice(&data[104..120]);
    let mut b4 = [0u8; 16];
    b4.copy_from_slice(&data[120..136]);
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&data[136..152]);
    let mut expected_hmac = [0u8; 32];
    expected_hmac.copy_from_slice(&data[hmac_start..]);

    Ok(Pws3Envelope {
        salt,
        iterations,
        stretched_hash,
        b1,
        b2,
        b3,
        b4,
        iv,
        ciphertext,
        expected_hmac,
    })
}

/// Perform Password Safe V3 iterative SHA-256 key stretching:
/// `X_0 = SHA256(passphrase_utf8 || SALT)`, `X_{i+1} = SHA256(X_i)` for `i in 0..ITER`.
pub fn stretch_key(
    password: &str,
    salt: &[u8; 32],
    iterations: u32,
    cancelled: Option<&AtomicBool>,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err(CryptoError::WorkFactorLimit);
    }
    check_cancelled(cancelled)?;

    let mut initial = Sha256::new();
    initial.update(password.as_bytes());
    initial.update(salt);
    let mut digest = initial.finalize();

    let mut state = Zeroizing::new([0u8; 32]);
    state.copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();

    for i in 0..iterations {
        if i.is_multiple_of(CANCEL_CHECK_INTERVAL_KDF) {
            check_cancelled(cancelled)?;
        }
        let mut next = Sha256::digest(&*state);
        state.copy_from_slice(&next);
        next.as_mut_slice().zeroize();
    }

    check_cancelled(cancelled)?;
    Ok(state)
}

/// Verify `H(P')` in constant time, unwrap `K` and `L` via Twofish-ECB,
/// and decrypt the body blocks in Twofish-CBC.
pub fn decrypt_body(
    envelope: &Pws3Envelope<'_>,
    password: &str,
    cancelled: Option<&AtomicBool>,
) -> Result<DecryptedBody, CryptoError> {
    check_cancelled(cancelled)?;

    let p_prime = stretch_key(password, &envelope.salt, envelope.iterations, cancelled)?;

    let mut verify_digest = Sha256::digest(&*p_prime);
    let mut verify_hash = Zeroizing::new([0u8; 32]);
    verify_hash.copy_from_slice(&verify_digest);
    verify_digest.as_mut_slice().zeroize();

    if !bool::from(verify_hash.ct_eq(&envelope.stretched_hash)) {
        return Err(CryptoError::AuthenticationFailed);
    }
    drop(verify_hash);

    // Unwrap K = Twofish-ECB-Dec(P', B1) || Twofish-ECB-Dec(P', B2)
    // and L = Twofish-ECB-Dec(P', B3) || Twofish-ECB-Dec(P', B4).
    let key_cipher =
        Twofish::new_from_slice(&*p_prime).map_err(|_| CryptoError::AuthenticationFailed)?;
    let mut key_k = Zeroizing::new([0u8; 32]);
    let mut key_l = Zeroizing::new([0u8; 32]);

    decrypt_ecb_block(&key_cipher, &envelope.b1, &mut key_k[0..16]);
    decrypt_ecb_block(&key_cipher, &envelope.b2, &mut key_k[16..32]);
    decrypt_ecb_block(&key_cipher, &envelope.b3, &mut key_l[0..16]);
    decrypt_ecb_block(&key_cipher, &envelope.b4, &mut key_l[16..32]);

    drop(key_cipher);
    drop(p_prime);

    // Decrypt body in Twofish-CBC.
    let body_cipher =
        Twofish::new_from_slice(&*key_k).map_err(|_| CryptoError::AuthenticationFailed)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(envelope.ciphertext.len()));
    let mut prev = Zeroizing::new(envelope.iv);
    let mut block_buf = Zeroizing::new([0u8; 16]);

    for (idx, chunk) in envelope.ciphertext.chunks_exact(16).enumerate() {
        if idx.is_multiple_of(CANCEL_CHECK_INTERVAL_CBC) {
            check_cancelled(cancelled)?;
        }
        let mut ct = [0u8; 16];
        ct.copy_from_slice(chunk);

        let mut block = Block::<Twofish>::from(ct);
        body_cipher.decrypt_block(&mut block);
        block_buf.copy_from_slice(block.as_slice());
        block.as_mut_slice().zeroize();

        for i in 0..16 {
            block_buf[i] ^= prev[i];
        }
        plaintext.extend_from_slice(&*block_buf);
        prev.copy_from_slice(&ct);
    }

    drop(body_cipher);
    drop(key_k);
    check_cancelled(cancelled)?;

    Ok(DecryptedBody {
        plaintext,
        hmac_key: key_l,
        expected_hmac: envelope.expected_hmac,
    })
}

fn decrypt_ecb_block(cipher: &Twofish, input: &[u8; 16], output: &mut [u8]) {
    let mut block = Block::<Twofish>::from(*input);
    cipher.decrypt_block(&mut block);
    output.copy_from_slice(block.as_slice());
    block.as_mut_slice().zeroize();
}

fn check_cancelled(cancelled: Option<&AtomicBool>) -> Result<(), CryptoError> {
    if cancelled.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        Err(CryptoError::Cancelled)
    } else {
        Ok(())
    }
}
