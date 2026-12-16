//! Non-extracting triage. Tool references are not proof of tool use.
use crate::Finding;

pub fn scan(bytes: &[u8], out: &mut Vec<Finding>) {
    let sample = &bytes[..bytes.len().min(2 << 20)];
    if !sample.contains(&0)
        && let Ok(text) = std::str::from_utf8(sample)
    {
        text_channels(text, out);
    }
    // Restrict weak product-name clues to binary carriers; don't flag articles,
    // source code or tool lists just for mentioning a program.
    if !sample.contains(&0) {
        return;
    }
    let tail = bytes.len().saturating_sub(128 << 10).max(sample.len());
    for (base, region) in [(0, sample), (tail, &bytes[tail..])] {
        for (start, word) in words(region) {
            if let Some(name) = [
                "OpenStego",
                "SilentEye",
                "Steghide",
                "OutGuess",
                "DeepSound",
                "SteganoG",
                "StegSolve",
                "JSteg",
                "JPHS",
                "Steganos",
                "QuickStego",
                "XiaoSteganography",
                "SteganPEG",
                "OpenPuff",
                "wbStego",
                "MP3Stego",
                "OurSecret",
                "CamouflageStego",
            ]
            .iter()
            .find(|s| word.eq_ignore_ascii_case(s.as_bytes()))
            {
                out.push(Finding {
                    method: format!("{name} reference"),
                    confidence: "low",
                    reason: "Product name in binary data; not a validated header or proof of use"
                        .into(),
                    offset: Some((base + start) as u64),
                });
                return;
            }
        }
    }
}

fn words(data: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let mut offset = 0;
    data.split(|b| !b.is_ascii_alphanumeric())
        .filter_map(move |word| {
            let start = offset;
            offset += word.len() + 1;
            (4..=20).contains(&word.len()).then_some((start, word))
        })
}

fn text_channels(text: &str, out: &mut Vec<Finding>) {
    let mut start = 0;
    let mut length = 0;
    let mut first = '\0';
    let mut mixed = false;
    for (i, c) in text.char_indices() {
        if matches!(c, '\u{200b}'..='\u{200f}' | '\u{2060}'..='\u{2064}' | '\u{feff}' | '\u{e0100}'..='\u{e01ef}' | '\u{e0020}'..='\u{e007e}' | '\u{fe00}'..='\u{fe0f}')
        {
            if length == 0 {
                start = i;
                first = c;
                mixed = false;
            }
            length += 1;
            mixed |= c != first;
            if mixed && length >= 24 {
                out.push(Finding { method:"Invisible Unicode channel".into(), confidence:"medium", reason:"Long contiguous sequence of mixed invisible characters or variation selectors".into(), offset:Some(start as u64) });
                break;
            }
        } else {
            length = 0;
        }
    }
    let mut offset = 0;
    let mut first = None;
    let mut tabs = 0;
    let mut mask = 0u16;
    for line in text.split_inclusive('\n') {
        let body = line.trim_end_matches(['\r', '\n']);
        let visible = body.trim_end_matches([' ', '\t']);
        let suffix = &body[visible.len()..];
        if !visible.is_empty()
            && suffix.contains('\t')
            && suffix.split('\t').all(|part| part.len() <= 7)
        {
            first.get_or_insert((offset + visible.len()) as u64);
            for part in suffix.split('\t').skip(1) {
                tabs += 1;
                mask |= 1 << part.len();
            }
        }
        offset += line.len();
    }
    if tabs >= 16 && mask.count_ones() >= 4 {
        out.push(Finding {
            method: "SNOW-like whitespace".into(),
            confidence: "medium",
            reason: format!(
                "{tabs} trailing tab-separated short space groups with varying lengths"
            ),
            offset: first,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invisible_and_trailing_channels_are_independent() {
        let mut out = vec![];
        scan(
            format!(
                "x{}\n{}",
                "\u{200b}\u{200c}".repeat(20),
                "line\t\t \t  \t   \n".repeat(5)
            )
            .as_bytes(),
            &mut out,
        );
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].offset, Some(1));
    }
    #[test]
    fn ordinary_prose_and_indentation_do_not_match() {
        let mut out = vec![];
        scan("\tOpenStego article 👩‍💻\n".repeat(100).as_bytes(), &mut out);
        assert!(out.is_empty());
        scan(b"\0\0OpenStego\0", &mut out);
        assert_eq!(out[0].confidence, "low");
    }
}
