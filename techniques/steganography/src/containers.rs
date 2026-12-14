//! Structural triage only. Confidence describes evidence for extra structure,
//! not intent. No decompression, pixel decoding or payload recovery.
use crate::Finding;

const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";
const MIB: usize = 1024 * 1024;
const BLOCKS: usize = 65_536;

fn report(
    out: &mut Vec<Finding>,
    method: &str,
    confidence: &'static str,
    at: usize,
    reason: String,
) {
    out.push(Finding {
        method: method.into(),
        confidence,
        reason,
        offset: Some(at as u64),
    });
}

fn le32(b: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?) as usize)
}

fn boundary(b: &[u8], out: &mut Vec<Finding>) -> Option<(&'static str, usize)> {
    let (kind, end) = if b.starts_with(PNG) {
        ("PNG IEND", png_end(b, out)?)
    } else if b.starts_with(b"GIF89a") || b.starts_with(b"GIF87a") {
        ("GIF trailer", gif_end(b)?)
    } else if b.starts_with(b"\xff\xd8") {
        ("JPEG EOI", jpeg_end(&b[..b.len().min(32 * MIB)])?)
    } else if b.starts_with(b"BM") {
        let size = le32(b, 2)?;
        let pixels = le32(b, 10)?;
        if pixels < 14 || pixels > size {
            return None;
        }
        ("BMP declared size", size)
    } else if b.starts_with(b"RIFF") {
        let kind = match b.get(8..12)? {
            b"WAVE" => "WAV RIFF size",
            b"WEBP" => "WebP RIFF size",
            b"AVI " => "AVI RIFF size",
            _ => return None,
        };
        let size = le32(b, 4)?.checked_add(8)?;
        if size < 12 {
            return None;
        }
        (kind, size)
    } else if b.starts_with(b"%PDF-") {
        // Earlier EOFs are normal in incrementally updated documents.
        let base = b.len().saturating_sub(4 * MIB);
        let eof = b[base..].windows(5).rposition(|w| w == b"%%EOF")? + base;
        if !matches!(b.get(eof.checked_sub(1)?)?, b'\r' | b'\n') {
            return None;
        }
        ("PDF %%EOF", eof + 5)
    } else {
        return None;
    };
    (end <= b.len()).then_some((kind, end))
}

pub fn scan(bytes: &[u8], out: &mut Vec<crate::Finding>) {
    let Some((kind, end)) = boundary(bytes, out) else {
        return;
    };
    let tail = &bytes[end..];
    let sample = &tail[..tail.len().min(MIB)];
    if let Some(skip) = sample
        .iter()
        .position(|v| *v != 0 && !v.is_ascii_whitespace())
    {
        let at = end + skip;
        let count = bytes.len() - at;
        let level = if count < 32 || kind.starts_with("AVI") {
            "low"
        } else {
            "medium"
        };
        report(
            out,
            "container-trailer",
            level,
            at,
            format!(
                "{count} bytes starting after {kind} and {skip} padding bytes; may be metadata or concatenation"
            ),
        );
        signatures(bytes, at, end + sample.len(), kind, true, out);
    }
    // Interior signatures may simply be thumbnails, attachments or metadata.
    signatures(bytes, 1, end.min(MIB), kind, false, out);
}

fn signatures(
    b: &[u8],
    start: usize,
    stop: usize,
    kind: &str,
    trailer: bool,
    out: &mut Vec<Finding>,
) {
    let mut hits = 0;
    for at in start..stop {
        let s = &b[at..if trailer { b.len() } else { stop }];
        let (name, corroborated) = match s[0] {
            b'P' if s.starts_with(b"PK\x03\x04") => {
                let valid = s.len() >= 30 && (10..=63).contains(&s[4]) && s[5] == 0 && {
                    let name = u16::from_le_bytes([s[26], s[27]]) as usize;
                    let extra = u16::from_le_bytes([s[28], s[29]]) as usize;
                    name > 0 && 30 + name + extra <= s.len()
                };
                ("ZIP", valid)
            }
            0x89 if s.starts_with(PNG) => {
                ("PNG", s[8..].starts_with(b"\0\0\0\rIHDR") && s.len() >= 33)
            }
            b'%' if s.starts_with(b"%PDF-") => (
                "PDF",
                matches!(s.get(5..8), Some([b'1' | b'2', b'.', b'0'..=b'9'])),
            ),
            b'G' if s.starts_with(b"GIF89a") || s.starts_with(b"GIF87a") => ("GIF", s.len() >= 13),
            b'7' if s.starts_with(b"7z\xbc\xaf\x27\x1c") => ("7z", s.len() >= 32 && s[6] == 0),
            b'R' if s.starts_with(b"Rar!\x1a\x07") => {
                ("RAR", matches!(s.get(6).copied(), Some(0 | 1)))
            }
            0xff if trailer && s.starts_with(b"\xff\xd8\xff") => (
                "JPEG",
                matches!(s.get(3).copied(), Some(0xe0..=0xef | 0xdb)),
            ),
            _ => continue,
        };
        let (level, context) = if trailer {
            (
                if corroborated && at == start {
                    "high"
                } else {
                    "medium"
                },
                "after",
            )
        } else {
            if !corroborated {
                continue;
            }
            ("low", "inside container before")
        };
        report(
            out,
            "polyglot-signature",
            level,
            at,
            format!(
                "{name} signature {context} {kind}; possible second format, not validated as a complete file"
            ),
        );
        hits += 1;
        if hits == 4 {
            break;
        }
    }
}

fn gif_end(b: &[u8]) -> Option<usize> {
    fn table(flags: u8) -> usize {
        if flags & 128 == 0 {
            0
        } else {
            6 << (flags & 7)
        }
    }
    let mut at = 13 + table(*b.get(10)?);
    let mut sub_blocks = false;
    for _ in 0..BLOCKS {
        let tag = *b.get(at)?;
        at += 1;
        if sub_blocks {
            at += tag as usize;
            sub_blocks = tag != 0;
            continue;
        }
        match tag {
            0x3b => return Some(at),
            0x21 => at += 1,                              // extension label
            0x2c => at += 9 + table(*b.get(at + 8)?) + 1, // descriptor, table, LZW size
            _ => return None,
        }
        sub_blocks = true;
    }
    None
}

fn jpeg_end(b: &[u8]) -> Option<usize> {
    let mut at = 2;
    let mut entropy = false;
    for _ in 0..BLOCKS {
        if entropy {
            at += b.get(at..)?.iter().position(|&x| x == 0xff)?;
        }
        if *b.get(at)? != 0xff {
            return None;
        }
        while b.get(at) == Some(&0xff) {
            at += 1;
        }
        let marker = *b.get(at)?;
        at += 1;
        match marker {
            0xd9 => return Some(at),
            0 | 0xd0..=0xd7 if entropy => continue,
            0x01 => continue,
            0 | 0xd8 => return None,
            _ => {
                let len = u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?) as usize;
                if len < 2 {
                    return None;
                }
                at += len;
                entropy = marker == 0xda;
            }
        }
    }
    None
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb88320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

fn png_end(b: &[u8], out: &mut Vec<Finding>) -> Option<usize> {
    let mut at = 8usize;
    let mut crc_budget = 8 * MIB;
    let mut palette = false;
    let mut data = false;
    let mut color = None;
    let limit = out.len() + 12;
    for _ in 0..BLOCKS {
        let n = u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?) as usize;
        let tag = b.get(at + 4..at + 8)?;
        let payload = at + 8;
        let crc_at = payload.checked_add(n)?;
        let next = crc_at.checked_add(4)?;
        if next > b.len() || n > 0x7fff_ffff {
            if out.len() < limit {
                report(
                    out,
                    "png-chunk",
                    "low",
                    at,
                    format!("Invalid or truncated PNG chunk length {n}"),
                );
            }
            return None;
        }
        if out.len() < limit && n + 4 <= crc_budget {
            crc_budget -= n + 4;
            if crc32(&b[at + 4..crc_at]).to_be_bytes() != b[crc_at..next] {
                report(
                    out,
                    "png-crc",
                    "low",
                    crc_at,
                    format!("PNG {:?} CRC mismatch; possible corruption", tag),
                );
            }
        }
        if tag == b"IHDR" && n == 13 {
            color = Some((b[payload + 9], b[payload + 8]));
        }
        if out.len() < limit {
            match tag {
                b"PLTE" => {
                    let entries = n / 3;
                    let incompatible = match color {
                        Some((0 | 4, _)) => true,
                        Some((3, depth)) if depth <= 8 => entries > (1usize << depth),
                        _ => false,
                    };
                    if palette || data || n == 0 || n > 768 || n % 3 != 0 || incompatible {
                        report(
                            out,
                            "png-palette",
                            "low",
                            at,
                            format!("Invalid, repeated or misplaced PNG PLTE palette ({n} bytes)"),
                        );
                    } else if entries >= 16 {
                        let mut colors = [[0u8; 3]; 256];
                        for (dst, src) in colors.iter_mut().zip(b[payload..crc_at].chunks_exact(3))
                        {
                            dst.copy_from_slice(src);
                        }
                        colors[..entries].sort_unstable();
                        let repeats = colors[..entries]
                            .windows(2)
                            .filter(|w| w[0] == w[1])
                            .count();
                        if repeats * 2 >= entries {
                            report(
                                out,
                                "png-palette",
                                "low",
                                payload,
                                format!(
                                    "PNG palette has {repeats} duplicate RGB entries of {entries}; padding or transparency may explain this"
                                ),
                            );
                        }
                    }
                }
                b"IDAT" if !data && !palette && matches!(color, Some((3, _))) => {
                    report(
                        out,
                        "png-palette",
                        "low",
                        at,
                        "Indexed PNG lacks PLTE before IDAT".into(),
                    );
                }
                b"IHDR" | b"IDAT" | b"IEND" | b"cHRM" | b"gAMA" | b"iCCP" | b"sBIT" | b"sRGB"
                | b"bKGD" | b"hIST" | b"tRNS" | b"pHYs" | b"sPLT" | b"tIME" | b"eXIf" | b"acTL"
                | b"fcTL" | b"fdAT" | b"cICP" | b"mDCV" | b"cLLI" => {}
                b"tEXt" | b"iTXt" | b"zTXt" if n < 256 * 1024 => {}
                _ => {
                    let label = if tag.iter().all(u8::is_ascii_alphabetic) {
                        String::from_utf8_lossy(tag).into_owned()
                    } else {
                        format!("{tag:02x?}")
                    };
                    report(
                        out,
                        "png-chunk",
                        "low",
                        at + 4,
                        format!(
                            "Unrecognized or unusually large PNG metadata chunk {label} ({n} bytes); may be application-specific"
                        ),
                    );
                }
            }
        }
        palette |= tag == b"PLTE";
        data |= tag == b"IDAT";
        if tag == b"IEND" {
            return (n == 0).then_some(next);
        }
        at = next;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn findings(b: &[u8]) -> Vec<Finding> {
        let mut out = Vec::new();
        scan(b, &mut out);
        out
    }

    fn chunk(b: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
        b.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let start = b.len();
        b.extend_from_slice(tag);
        b.extend_from_slice(data);
        let crc = crc32(&b[start..]);
        b.extend_from_slice(&crc.to_be_bytes());
    }

    #[test]
    fn png_weak_signals_and_appended_header() {
        assert_eq!(crc32(b"IEND"), 0xae426082);
        let mut b = PNG.to_vec();
        chunk(&mut b, b"vpAg", b"IEND");
        chunk(&mut b, b"PLTE", &[0; 48]);
        chunk(&mut b, b"IEND", &[]);
        *b.last_mut().unwrap() ^= 1;
        let end = b.len();
        b.extend_from_slice(b"\0%PDF-1.7\n");
        let out = findings(&b);
        for method in ["png-crc", "png-palette", "png-chunk"] {
            assert!(
                out.iter()
                    .any(|f| f.method == method && f.confidence == "low")
            );
        }
        assert!(
            out.iter()
                .any(|f| f.confidence == "high" && f.offset == Some(end as u64 + 1))
        );
    }

    #[test]
    fn structural_ends_ignore_interior_markers_and_padding() {
        let fixtures: &[&[u8]] = &[
            b"GIF89a\x01\0\x01\0\0\0\0\x21\xfe\x01;\0;",
            b"\xff\xd8\xff\xe1\0\x04\xff\xd9\xff\xda\0\x02\xff\0\xd9\xff\xd9",
            b"%PDF-1.4\n%%EOF\nupdate\n%%EOF",
            b"BM\x0e\0\0\0\0\0\0\0\x0e\0\0\0",
            b"RIFF\x04\0\0\0WAVE",
            b"RIFF\x04\0\0\0WEBP",
        ];
        for &base in fixtures {
            let mut b = base.to_vec();
            b.extend_from_slice(b"\r\n\0");
            assert!(findings(&b).is_empty());
            let at = b.len();
            b.extend_from_slice(&[42; 64]);
            let out = findings(&b);
            assert_eq!(out.len(), 1);
            assert_eq!(out[0].offset, Some(at as u64));
            assert_eq!(out[0].confidence, "medium");
        }
    }

    #[test]
    fn bounded_and_no_invented_end_on_truncation() {
        let mut b = PNG.to_vec();
        for _ in 0..100 {
            chunk(&mut b, b"zzZZ", b"");
        }
        b.extend_from_slice(b"\xff\xff\xff\xffIDAT\0\0\0\0IEND");
        assert_eq!(findings(&b).len(), 12);
        assert!(findings(b"RIFF\xff\xff\xff\xffWEBPextra").is_empty());
        assert!(findings(b"\xff\xd8\xff\xe0\0\x20\xff\xd9extra").is_empty());
    }
}
