//! Bencoded metainfo and resume records. No peer, tracker or network operations.
use super::Result;
struct Parser<'a> {
    rest: &'a [u8],
    rows: Vec<String>,
    nodes: usize,
}
impl<'a> Parser<'a> {
    fn number(&mut self, end: u8) -> Result<i64> {
        let n = self
            .rest
            .iter()
            .take(21)
            .position(|&b| b == end)
            .ok_or("Missing number delimiter")?;
        let field = std::str::from_utf8(&self.rest[..n]).map_err(|_| "Invalid number")?;
        if field.starts_with('+') || field.starts_with("-0") || (field.starts_with('0') && n > 1) {
            return Err("Noncanonical number".into());
        }
        self.rest = &self.rest[n + 1..];
        field.parse().map_err(|_| "Invalid integer".into())
    }
    fn bytes(&mut self) -> Result<&'a [u8]> {
        let len = usize::try_from(self.number(b':')?).map_err(|_| "Invalid length")?;
        let (value, rest) = self.rest.split_at_checked(len).ok_or("Short string")?;
        self.rest = rest;
        Ok(value)
    }
    fn value(&mut self, depth: usize, key: &[u8], index: usize) -> Result<()> {
        self.nodes += 1;
        if depth > 32 || self.nodes > 200000 {
            return Err("Bencode structure limit".into());
        }
        let token = *self.rest.first().ok_or("Truncated record")?;
        let value = match token {
            b'd' | b'l' => {
                self.rest = &self.rest[1..];
                let mut i = 0;
                while self.rest.first() != Some(&b'e') {
                    let field = if token == b'd' { self.bytes()? } else { key };
                    self.value(
                        depth + 1,
                        field,
                        if token == b'l' && key == b"files" {
                            i + 1
                        } else {
                            index
                        },
                    )?;
                    i += 1;
                }
                self.rest = &self.rest[1..];
                return Ok(());
            }
            b'i' => {
                self.rest = &self.rest[1..];
                self.number(b'e')?.to_string()
            }
            b'0'..=b'9' => {
                let s = self.bytes()?;
                if s.len() > 2048 {
                    return Ok(());
                }
                String::from_utf8_lossy(s).into_owned()
            }
            _ => return Err("Invalid bencode token".into()),
        };
        if self.rows.len() < 500
            && matches!(
                key,
                b"name"
                    | b"name.utf-8"
                    | b"path"
                    | b"path.utf-8"
                    | b"length"
                    | b"piece length"
                    | b"creation date"
                    | b"created by"
                    | b"added_time"
                    | b"completed_time"
                    | b"last_download"
                    | b"save_path"
                    | b"total_downloaded"
                    | b"total_uploaded"
                    | b"added-date"
                    | b"done-date"
                    | b"downloaded"
                    | b"destination"
                    | b"activity-date"
                    | b"qBt-savePath"
                    | b"qBt-name"
            )
        {
            let label = if index > 0 {
                format!("file {index} · ")
            } else {
                String::new()
            };
            self.rows
                .push(format!("{label}{} · {value}", String::from_utf8_lossy(key)));
        }
        Ok(())
    }
}
pub(super) fn read(data: &[u8]) -> Result<Vec<String>> {
    if !data.starts_with(b"d") {
        return Err("Expected bencoded dictionary".into());
    }
    let mut p = Parser {
        rest: data,
        rows: vec![],
        nodes: 0,
    };
    p.value(0, b"", 0)?;
    if !p.rest.is_empty() || p.rows.is_empty() {
        return Err("Trailing bytes or no recognized torrent records".into());
    }
    if p.rows.len() == 500 {
        p.rows.push("First 500 fields shown".into());
    }
    Ok(p.rows)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn metadata_resume_and_malformed() {
        let rows = read(b"d4:infod5:filesld6:lengthi7e4:pathl5:a.txteee4:name4:demoee").unwrap();
        assert!(rows[1].contains("file 1 · path · a.txt"));
        assert!(read(b"d10:added_timei123e9:save_path4:homee").unwrap()[0].contains("123"));
        assert!(read(b"d4:name999:x").is_err());
    }
}
