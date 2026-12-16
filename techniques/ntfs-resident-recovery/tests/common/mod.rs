#![allow(dead_code)]
pub const GUID: &str = "11111111-2222-3333-4444-555555555555";
fn put16(b: &mut [u8], o: usize, n: u16) {
    b[o..o + 2].copy_from_slice(&n.to_le_bytes());
}
fn put32(b: &mut [u8], o: usize, n: u32) {
    b[o..o + 4].copy_from_slice(&n.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, n: u64) {
    b[o..o + 8].copy_from_slice(&n.to_le_bytes());
}

pub fn record(name: &str, parent: u64, directory: bool, data: Option<&[u8]>) -> Vec<u8> {
    let mut b = vec![0; 1024];
    b[..4].copy_from_slice(b"FILE");
    put16(&mut b, 4, 48);
    put16(&mut b, 6, 3);
    put16(&mut b, 16, 7);
    put16(&mut b, 20, 56);
    put16(&mut b, 22, if directory { 3 } else { 1 });
    put32(&mut b, 28, 1024);
    let units: Vec<_> = name.encode_utf16().collect();
    let value_size = 66 + units.len() * 2;
    let size = (24 + value_size + 7) / 8 * 8;
    let a = 56;
    put32(&mut b, a, 0x30);
    put32(&mut b, a + 4, size as u32);
    put32(&mut b, a + 16, value_size as u32);
    put16(&mut b, a + 20, 24);
    let v = a + 24;
    put64(&mut b, v, parent | (7u64 << 48));
    b[v + 64] = units.len() as u8;
    b[v + 65] = 1;
    for (i, u) in units.iter().enumerate() {
        put16(&mut b, v + 66 + i * 2, *u);
    }
    let mut cursor = a + size;
    if let Some(data) = data {
        let size = (24 + data.len() + 7) / 8 * 8;
        put32(&mut b, cursor, 0x80);
        put32(&mut b, cursor + 4, size as u32);
        put16(&mut b, cursor + 14, 3);
        put32(&mut b, cursor + 16, data.len() as u32);
        put16(&mut b, cursor + 20, 24);
        b[cursor + 24..cursor + 24 + data.len()].copy_from_slice(data);
        cursor += size;
    }
    put32(&mut b, cursor, 0xffffffff);
    put32(&mut b, 24, (cursor + 8) as u32);
    let first = [b[510], b[511]];
    let second = [b[1022], b[1023]];
    b[48..50].copy_from_slice(b"ZZ");
    b[50..52].copy_from_slice(&first);
    b[52..54].copy_from_slice(&second);
    b[510..512].copy_from_slice(b"ZZ");
    b[1022..1024].copy_from_slice(b"ZZ");
    b
}

pub fn payload() -> Vec<u8> {
    let mut b = vec![b'X'; 468];
    put32(&mut b, 0, 2);
    for (i, u) in GUID.encode_utf16().enumerate() {
        put16(&mut b, 12 + i * 2, u);
    }
    b
}
pub fn mft() -> Vec<u8> {
    let mut bytes = vec![0; 11 * 1024];
    for (index, name, parent, is_dir, data) in [
        (0, "$MFT", 5, false, None),
        (5, ".", 5, true, None),
        (6, "Microsoft", 5, true, None),
        (7, "Protect", 6, true, None),
        (8, "S-1-5-18", 7, true, None),
        (9, "User", 8, true, None),
        (10, GUID, 9, false, Some(payload())),
    ] {
        let r = record(name, parent, is_dir, data.as_deref());
        bytes[index * 1024..(index + 1) * 1024].copy_from_slice(&r);
    }
    bytes
}
