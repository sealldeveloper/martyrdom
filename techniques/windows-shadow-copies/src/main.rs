//! Offline VSS differential store reader for an NTFS partition at offset zero.
use martyrdom_recovery::{Input, Result, hex, run};
use serde_json::json;
use std::{
    collections::{BTreeMap, HashSet},
    fs::File,
    io::{Read, Seek, SeekFrom},
};
const SIZE: usize = 16384;
const SIG: [u8; 16] = [
    0x6b, 0x87, 0x08, 0x38, 0x76, 0xc1, 0x48, 0x4e, 0xb7, 0xae, 0x04, 0x04, 0x6e, 0x6c, 0xc7, 0x52,
];
fn q(b: &[u8]) -> u64 {
    u64::from_le_bytes(b[..8].try_into().unwrap())
}
fn d(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}
struct Volume {
    file: File,
    len: u64,
    seen: HashSet<u64>,
}
impl Volume {
    fn block(&mut self, pos: u64) -> Result<[u8; SIZE]> {
        if pos == 0 || pos % 512 != 0 || pos > self.len.saturating_sub(SIZE as u64) {
            return Err("Invalid VSS block extent".into());
        }
        self.file.seek(SeekFrom::Start(pos))?;
        let mut buf = [0; SIZE];
        self.file.read_exact(&mut buf)?;
        Ok(buf)
    }
    fn metadata(&mut self, pos: u64, kind: u32) -> Result<[u8; SIZE]> {
        if self.seen.len() >= 4096 || !self.seen.insert(pos) {
            return Err("Cyclic or excessive VSS metadata".into());
        }
        let b = self.block(pos)?;
        if b[..16] != SIG || d(&b[20..]) != kind || q(&b[32..]) != pos {
            return Err("Invalid VSS metadata header".into());
        }
        Ok(b)
    }
}
#[derive(Default)]
struct Store {
    catalog: u64,
    time: u64,
    size: u64,
    list: u64,
}
fn parse(i: &mut Input) -> Result {
    let mut f = File::open(&i.path)?;
    let len = f.metadata()?.len();
    if len < SIZE as u64 {
        return Ok(());
    }
    let mut buf = [0; 8192];
    f.read_exact(&mut buf)?;
    if &buf[3..11] != b"NTFS    " {
        return Ok(());
    }
    let h = &buf[0x1e00..];
    if h[..16] != SIG {
        return Ok(());
    }
    if d(&h[20..]) != 1 || q(&h[24..]) != 0x1e00 {
        return Err("Invalid VSS volume header".into());
    }
    let mut v = Volume {
        file: f,
        len,
        seen: HashSet::new(),
    };
    let mut next = q(&h[48..]);
    let mut stores = BTreeMap::<String, Store>::new();
    while next != 0 {
        i.check()?;
        let at = next;
        let block = v.metadata(at, 2)?;
        next = q(&block[40..]);
        for (n, e) in block[128..].chunks_exact(128).enumerate() {
            if stores.len() > 1024 {
                return Err("Excessive VSS store count".into());
            }
            match q(e) {
                2 => {
                    let s = stores.entry(hex(&e[16..32])).or_default();
                    s.size = q(&e[8..]);
                    s.time = q(&e[48..]);
                    s.catalog = at + 128 + (n * 128) as u64
                }
                3 => stores.entry(hex(&e[16..32])).or_default().list = q(&e[8..]),
                _ => (),
            }
        }
    }
    for (id, s) in &stores {
        if s.catalog != 0 {
            i.emit("vss.snapshot",s.catalog,json!({"store_id_le":id,"volume_bytes":s.size,"creation_filetime":s.time,"block_list":s.list}))?
        }
    }
    for (id, s) in stores {
        if s.catalog == 0 {
            continue;
        }
        let mut list = s.list;
        let mut skipped = false;
        while list != 0 {
            i.check()?;
            let block = v.metadata(list, 3)?;
            list = q(&block[40..]);
            for e in block[128..].chunks_exact(32) {
                let original = q(e);
                let offset = q(&e[16..]);
                let flags = d(&e[24..]);
                if e.iter().all(|&x| x == 0) {
                    continue;
                }
                // Never substitute live bytes for a forwarder or apply a partial overlay as a full block.
                if flags != 0 || original % SIZE as u64 != 0 || original >= s.size {
                    skipped = true;
                    continue;
                }
                let data = v.block(offset)?;
                i.emit(
                    "vss.preserved_block",
                    offset,
                    json!({"store_id_le":id,"original_offset":original,"data_hex":hex(&data)}),
                )?;
            }
        }
        if skipped {
            i.warn("Skipped VSS overlays, forwarders or invalid mappings")
        }
    }
    Ok(())
}
fn main() -> Result {
    run(parse)
}
