//! Physical scan of 4 KiB RCRD pages, preserving redo/undo provenance.
use martyrdom_recovery::{Input, Result, run};
use serde_json::{Value, json};
use std::io::{BufReader, Read};
fn w(b: &[u8], o: usize) -> usize {
    u16::from_le_bytes(b[o..o + 2].try_into().unwrap()) as usize
}
fn d(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn q(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn fix(b: &mut [u8]) -> bool {
    let off = w(b, 4);
    if w(b, 6) != 9 || off < 40 || off + 18 > 510 {
        return false;
    }
    for n in 1..=8 {
        let p = n * 512 - 2;
        if w(b, p) != w(b, off) {
            return false;
        }
        b.copy_within(off + 2 * n..off + 2 * n + 2, p)
    }
    true
}
fn index(b: &[u8]) -> Option<Value> {
    if b.len() < 82 {
        return None;
    }
    let size = w(b, 8);
    let len = w(b, 10);
    let end = 82 + 2 * b[80] as usize;
    if end > size || size > b.len() || end != 16 + len || end == 82 {
        return None;
    }
    let name = String::from_utf16(
        &b[82..end]
            .chunks_exact(2)
            .map(|p| w(p, 0) as u16)
            .collect::<Vec<_>>(),
    )
    .ok()?;
    Some(json!({"name":name,"file_reference":q(b,0),"parent_reference":q(b,16)}))
}
fn page(i: &mut Input, b: &mut [u8], base: u64) -> Result {
    if &b[..4] != b"RCRD" {
        return Ok(());
    }
    if !fix(b) {
        i.warn("Bad sector fixup or unsupported page geometry");
        return Ok(());
    }
    let end = w(b, 24);
    let mut pos = (w(b, 4) + 18).next_multiple_of(8);
    if end > 4096 || pos > end || w(b, 22) > 1 {
        i.warn("Skipped continuation or incomplete log page");
        return Ok(());
    }
    while pos + 48 <= end {
        let r = &b[pos..end];
        let size = d(r, 24) as usize;
        if size > r.len() - 48 || w(r, 40) & 1 != 0 {
            i.warn("Skipped split or invalid log record");
            break;
        }
        let offset = base + pos as u64;
        pos += (48 + size).next_multiple_of(8);
        if size < 32 || d(r, 32) != 1 || q(r, 0) == 0 {
            continue;
        }
        let data = &r[48..48 + size];
        let mut attrs = json!({"lsn":q(r,0),"previous_lsn":q(r,8),"undo_next_lsn":q(r,16),"transaction_id":d(r,36),"target_attribute":w(data,12),"target_vcn":q(data,24),"redo_op":w(data,0),"undo_op":w(data,2)});
        for (side, k) in [("redo", 0), ("undo", 2)] {
            let op = w(data, k);
            let start = w(data, 4 + 2 * k);
            let len = w(data, 6 + 2 * k);
            if len == 0 {
                continue;
            }
            let Some(payload) = data.get(start..start + len) else {
                i.warn("Invalid operation extent");
                continue;
            };
            if matches!(op, 12..=15)
                && let Some(item) = index(payload)
            {
                attrs[side] = item
            }
            if matches!(op, 2 | 3) && payload.starts_with(b"FILE") && payload.len() >= 48 {
                attrs[side] = json!({"mft_record":d(payload,44),"sequence":w(payload,16),"record_hex":martyrdom_recovery::hex(payload)})
            }
        }
        i.record(
            "fs.log_transaction",
            "File Analysis",
            None,
            attrs,
            json!({"byte_offset":offset}),
        )?;
    }
    Ok(())
}
fn main() -> Result {
    run(|i| {
        let file = std::fs::File::open(&i.path)?;
        let len = file.metadata()?.len();
        if len > 512 << 20 {
            return Err("Log exceeds limit".into());
        }
        let mut reader = BufReader::with_capacity(256 * 1024, file);
        let mut b = [0; 4096];
        for n in 0..len / 4096 {
            i.check()?;
            reader.read_exact(&mut b)?;
            page(i, &mut b, n * 4096)?
        }
        if len % 4096 != 0 {
            i.warn("Ignored partial trailing page")
        }
        Ok(())
    })
}
