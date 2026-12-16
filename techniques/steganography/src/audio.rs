//! Offline PCM WAV signatures. No audio decoding or payload extraction.
use crate::Finding;

const MAX_CHUNKS: usize = 1024;
const MAX_DATA: usize = 8 * 1024 * 1024;

fn pcm_width(fmt: &[u8]) -> Option<usize> {
    let f = fmt.get(..16)?;
    let tag = u16::from_le_bytes([f[0], f[1]]);
    let channels = u16::from_le_bytes([f[2], f[3]]);
    let align = u16::from_le_bytes([f[12], f[13]]);
    let bits = u16::from_le_bytes([f[14], f[15]]);
    if tag == 0xfffe {
        // WAVE_FORMAT_EXTENSIBLE: require the integer PCM subtype GUID.
        let pcm = [1, 0, 0, 0, 0, 0, 16, 0, 128, 0, 0, 170, 0, 56, 155, 113];
        if fmt.get(24..40)? != pcm || u16::from_le_bytes([fmt[16], fmt[17]]) < 22 {
            return None;
        }
    } else if tag != 1 {
        return None;
    }
    if channels == 0
        || !matches!(bits, 8 | 16 | 24 | 32)
        || channels.checked_mul(bits / 8)? != align
    {
        return None;
    }
    Some(usize::from(bits / 8))
}

fn pcm(bytes: &[u8]) -> Option<(usize, usize, &[u8])> {
    if !bytes.starts_with(b"RIFF") || bytes.get(8..12)? != b"WAVE" {
        return None;
    }
    let size = u32::from_le_bytes(bytes[4..8].try_into().ok()?) as usize;
    let riff = bytes.get(..8usize.checked_add(size)?)?;
    let mut pos = 12usize;
    let mut width = None;
    for _ in 0..MAX_CHUNKS {
        let header = riff.get(pos..)?.get(..8)?;
        let len = u32::from_le_bytes(header[4..8].try_into().ok()?) as usize;
        pos += 8;
        let chunk = riff.get(pos..)?.get(..len)?;
        match &header[..4] {
            b"fmt " => width = Some(pcm_width(chunk)?),
            b"data" => return Some((pos, width?, &chunk[..len.min(MAX_DATA)])),
            _ => {}
        }
        pos += len + (len & 1);
    }
    None
}

/// Inspect the first PCM data chunk; report at most one match per family.
pub fn scan(bytes: &[u8], out: &mut Vec<Finding>) {
    let Some((base, width, data)) = pcm(bytes) else {
        return;
    };
    // Normal DSC2 header: successive low nibbles, high nibble first.
    // Require the mode and flag as well as the magic to avoid chance hits.
    let mut nibbles = 0u64;
    let mut bits = 0u64;
    let mut found_dsc = false;
    let mut found_lsb = false;
    for (i, sample) in data.chunks_exact(width).enumerate() {
        let low = u64::from(sample[0]);
        if !found_dsc {
            nibbles = ((nibbles << 4) | (low & 15)) & 0xffff_ffff_ffff;
            if nibbles >> 16 == u64::from(u32::from_be_bytes(*b"DSC2"))
                && matches!((nibbles >> 8) & 255, 2 | 4 | 8)
                && nibbles & 255 <= 1
            {
                out.push(Finding {
                    method: "DeepSound DSC2".into(),
                    confidence: "high",
                    reason: "DSC2 magic and valid mode/flag in PCM sample low nibbles".into(),
                    offset: Some((base + (i - 11) * width) as u64),
                });
                found_dsc = true;
            }
        }
        // Dither can look like random data. Only report exact 64-bit signatures.
        if !found_lsb {
            bits = (bits << 1) | (low & 1);
            if i >= 63 {
                let marker = match &bits.to_be_bytes() {
                    b"\x89PNG\r\n\x1a\n" => "PNG",
                    b"Rar!\x1a\x07\x01\x00" => "RAR5",
                    b"7z\xbc\xaf\x27\x1c\x00\x04" => "7-Zip",
                    _ => continue,
                };
                out.push(Finding {
                    method: "WAV PCM LSB".into(),
                    confidence: "medium",
                    reason: format!("{marker} signature in consecutive PCM sample LSBs"),
                    offset: Some((base + (i - 63) * width) as u64),
                });
                found_lsb = true;
            }
        }
        if found_lsb && found_dsc {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Mono PCM16, including a padded odd-sized chunk before the samples.
    fn wave(data: &[u8]) -> Vec<u8> {
        let mut bytes = b"RIFF\0\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0\x40\x1f\0\0\x80\x3e\0\0\x02\0\x10\0JUNK\x01\0\0\0x\0data".to_vec();
        bytes.extend_from_slice(&(data.len() as u32).to_le_bytes());
        bytes.extend_from_slice(data);
        let size = (bytes.len() - 8) as u32;
        bytes[4..8].copy_from_slice(&size.to_le_bytes());
        bytes
    }

    const HEADER: [u8; 24] = [
        0xa4, 9, 0xb4, 9, 0xc5, 9, 0xd3, 9, 0xe4, 9, 0xf3, 9, 0x13, 9, 0x22, 9, 0x30, 9, 0x44, 9,
        0x50, 9, 0x61, 9,
    ];

    #[test]
    fn normal_nibbles_at_nonzero_sample() {
        let mut samples = vec![0; 6];
        samples.extend_from_slice(&HEADER);
        samples.extend_from_slice(&HEADER);
        let mut out = vec![];
        scan(&wave(&samples), &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].offset, Some(60));
        assert_eq!(out[0].confidence, "high");
    }

    #[test]
    fn rejects_invalid_fields_non_pcm_and_truncation() {
        let mut out = vec![];
        let mut bad = HEADER;
        bad[18] = 3;
        scan(&wave(&bad), &mut out);
        let mut wav = wave(&HEADER);
        for end in 0..wav.len() {
            scan(&wav[..end], &mut out);
        }
        wav[20] = 3;
        scan(&wav, &mut out);
        scan(&wave(&[0; 4096]), &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn fixed_lsb_signature() {
        let mut samples = vec![];
        for byte in b"\x89PNG\r\n\x1a\n" {
            for shift in (0..8).rev() {
                samples.extend_from_slice(&[(byte >> shift) & 1, 0]);
            }
        }
        let mut out = vec![];
        scan(&wave(&samples), &mut out);
        assert_eq!(out.len(), 1);
        assert!(out[0].reason.contains("PNG"));
        assert_eq!(out[0].offset, Some(54));
    }
}
