use martyrdom_recovery::{Input, Result, hex, run};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    io::Read,
};
fn be(b: &[u8]) -> usize {
    u32::from_be_bytes(b[..4].try_into().unwrap()) as usize
}
fn short(b: &[u8]) -> usize {
    u16::from_be_bytes([b[0], b[1]]) as usize
}
fn var(b: &mut &[u8]) -> Option<u64> {
    let mut n = 0;
    for j in 0..9 {
        let (&x, rest) = b.split_first()?;
        *b = rest;
        if j == 8 {
            return Some(n << 8 | x as u64);
        }
        n = n << 7 | (x & 127) as u64;
        if x < 128 {
            return Some(n);
        }
    }
    None
}
// Decode only fully local table cells. Preserve unknown text encodings as bytes.
fn cell(mut data: &[u8], encoding: usize) -> Option<(i64, Vec<Value>)> {
    let size = usize::try_from(var(&mut data)?).ok()?;
    let row = var(&mut data)? as i64;
    let record = data.get(..size)?;
    let mut header = record;
    let h = usize::try_from(var(&mut header)?).ok()?;
    header = record.get(record.len() - header.len()..h)?;
    let mut body = &record[h..];
    let mut values = vec![];
    while !header.is_empty() {
        if values.len() >= 256 {
            return None;
        }
        let t = var(&mut header)?;
        let len = match t {
            0 | 8 | 9 => 0,
            1..=4 => t as usize,
            5 => 6,
            6 | 7 => 8,
            10 | 11 => return None,
            _ => usize::try_from((t - 12) / 2).ok()?,
        };
        let field = body.get(..len)?;
        body = &body[len..];
        values.push(match t {
            0 => Value::Null,
            1..=6 => json!(
                field
                    .iter()
                    .fold(if field[0] >= 128 { -1i64 } else { 0 }, |a, &b| a << 8
                        | b as i64)
            ),
            7 => json!(f64::from_be_bytes(field.try_into().ok()?)),
            8 | 9 => json!(t - 8),
            _ if t % 2 == 1 && encoding <= 1 && std::str::from_utf8(field).is_ok() => {
                json!(std::str::from_utf8(field).ok()?)
            }
            _ => json!({"serial_type":t,"hex":hex(field)}),
        });
    }
    (body.is_empty() && !values.is_empty()).then_some((row, values))
}
fn leaf(
    i: &mut Input,
    p: &[u8],
    page: usize,
    base: usize,
    commit: Option<usize>,
    enc: usize,
) -> Result {
    let h = if page == 1 { 100 } else { 0 };
    if p[h] != 13 {
        return Ok(());
    }
    let n = short(&p[h + 3..]);
    let end = h + 8 + n * 2;
    if end > p.len() {
        return Err("Invalid cell directory".into());
    }
    let mut offsets = p[h + 8..end].chunks_exact(2).map(short).collect::<Vec<_>>();
    offsets.sort_unstable();
    offsets.dedup();
    offsets.push(p.len());
    for pair in offsets.windows(2) {
        let off = pair[0];
        if off < end {
            continue;
        }
        if let Some((row, values)) = p.get(off..pair[1]).and_then(|b| cell(b, enc)) {
            i.emit(if commit.is_some(){"sqlite.wal_record"}else{"sqlite.freelist_record"},(base+off) as u64,json!({"page":page,"rowid":row,"values":values,"commit_frame":commit,"encoding_code":enc}))?;
        } else {
            i.warn("Skipped incomplete, overflow or unsupported table cell")
        }
    }
    Ok(())
}
fn checksum(bytes: &[u8], big: bool, s: &mut [u32; 2]) {
    let word = |b: &[u8]| {
        let a = b.try_into().unwrap();
        if big {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        }
    };
    for p in bytes.chunks_exact(8) {
        s[0] = s[0].wrapping_add(word(&p[..4])).wrapping_add(s[1]);
        s[1] = s[1].wrapping_add(word(&p[4..])).wrapping_add(s[0]);
    }
}
fn valid_size(n: usize) -> bool {
    (512..=65536).contains(&n) && n.is_power_of_two()
}
fn wal(i: &mut Input, b: &[u8]) -> Result {
    let big = b[3] == 0x83;
    let size = be(&b[8..]);
    let mut s = [0, 0];
    checksum(&b[..24], big, &mut s);
    if !valid_size(size)
        || be(&b[4..]) != 3007000
        || s != [be(&b[24..]) as u32, be(&b[28..]) as u32]
    {
        return Err("Invalid SQLite WAL header".into());
    }
    let mut pending = BTreeMap::new();
    let mut enc = 0;
    for (j, f) in b[32..].chunks(size + 24).enumerate() {
        i.check()?;
        if f.len() != size + 24 || f[8..16] != b[16..24] || be(f) == 0 {
            return Err("Stopped at incomplete or stale WAL frame".into());
        }
        checksum(&f[..8], big, &mut s);
        checksum(&f[24..], big, &mut s);
        if s != [be(&f[16..]) as u32, be(&f[20..]) as u32] {
            return Err("Stopped at WAL checksum mismatch".into());
        }
        pending.insert(be(f), 32 + j * (size + 24) + 24);
        let pages = be(&f[4..]);
        if pages != 0 {
            if let Some(&base) = pending.get(&1) {
                enc = be(&b[base + 56..]);
            }
            for (pg, base) in std::mem::take(&mut pending) {
                if pg <= pages {
                    leaf(i, &b[base..base + size], pg, base, Some(j + 1), enc)?
                }
            }
        }
    }
    if !pending.is_empty() {
        i.warn("Ignored uncommitted WAL tail")
    }
    Ok(())
}
fn parse(i: &mut Input) -> Result {
    let mut file = std::fs::File::open(&i.path)?;
    let meta_len = file.metadata()?.len();
    if meta_len > 256 << 20 {
        return Err("Input exceeds 256 MiB".into());
    }
    let mut header = [0u8; 100];
    let mut hlen = 0usize;
    while hlen < header.len() {
        let n = file.read(&mut header[hlen..])?;
        if n == 0 {
            break;
        }
        hlen += n;
    }
    let is_wal = hlen >= 32 && matches!(be(&header), 0x377f0682 | 0x377f0683);
    if !is_wal {
        if hlen < 100 || !header.starts_with(b"SQLite format 3\0") {
            return Ok(());
        }
        let mut size = short(&header[16..]);
        if size == 1 {
            size = 65536
        }
        if !valid_size(size) || meta_len % size as u64 != 0 {
            return Err("Invalid SQLite page size or length".into());
        }
        let trunk = be(&header[32..]);
        if trunk == 0 {
            let total = be(&header[36..]);
            if total != 0 {
                return Err("Incomplete freelist".into());
            }
            return Ok(());
        }
    }
    let mut b = Vec::with_capacity(meta_len as usize);
    b.extend_from_slice(&header[..hlen]);
    file.take(((256 << 20) + 1 - hlen) as u64)
        .read_to_end(&mut b)?;
    if b.len() > 256 << 20 {
        return Err("Input exceeds 256 MiB".into());
    }
    if is_wal {
        return wal(i, &b);
    }
    let mut size = short(&b[16..]);
    if size == 1 {
        size = 65536
    }
    if !valid_size(size) || b.len() % size != 0 {
        return Err("Invalid SQLite page size or length".into());
    }
    let usable = size - b[20] as usize;
    let mut trunk = be(&b[32..]);
    let total = be(&b[36..]);
    let mut seen = HashSet::new();
    let page = |seen: &mut HashSet<usize>, n: usize| -> Result<usize> {
        if n < 2 || n > b.len() / size || !seen.insert(n) || seen.len() > total {
            return Err("Invalid or cyclic freelist".into());
        }
        Ok((n - 1) * size)
    };
    while trunk != 0 {
        i.check()?;
        let base = page(&mut seen, trunk)?;
        let t = &b[base..base + usable];
        let count = be(&t[4..]);
        if count > (usable - 8) / 4 {
            return Err("Invalid trunk count".into());
        }
        for ptr in t[8..8 + count * 4].chunks_exact(4) {
            let n = be(ptr);
            let start = page(&mut seen, n)?;
            leaf(i, &b[start..start + usable], n, start, None, be(&b[56..]))?
        }
        trunk = be(t);
    }
    if seen.len() != total {
        return Err("Incomplete freelist".into());
    }
    Ok(())
}
fn main() -> Result {
    run(parse)
}
