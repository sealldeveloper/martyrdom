pub fn name(out: &mut Vec<u8>, name: &str) {
    out.extend_from_slice(&[255, 255]);
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name.as_bytes());
}
pub fn tag(out: &mut Vec<u8>, name: &str, end: bool) {
    out.push(if end { 0x33 } else { 0x32 });
    self::name(out, name);
}
pub fn string(out: &mut Vec<u8>, key: &str, value: &str) {
    out.push(0x2f);
    name(out, key);
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value.as_bytes());
}
pub fn packages() -> Vec<u8> {
    let mut out = b"ABX\0\x10".to_vec();
    tag(&mut out, "packages", false);
    for package in ["com.example.first", "com.example.second"] {
        tag(&mut out, "package", false);
        string(&mut out, "name", package);
        tag(&mut out, "package", true);
    }
    tag(&mut out, "packages", true);
    out.push(0x11);
    out
}
pub fn policy(two: bool) -> Vec<u8> {
    let mut out = b"ABX\0\x10".to_vec();
    for name in ["notification-policy", "zen", "allow"] {
        tag(&mut out, name, false);
    }
    out.push(0xcf);
    name(&mut out, "calls");
    tag(&mut out, "allow", true);
    if two {
        tag(&mut out, "disallow", false);
        out.push(0x6f);
        name(&mut out, "visualEffects");
        out.extend_from_slice(&1i32.to_be_bytes());
        tag(&mut out, "disallow", true);
    }
    tag(&mut out, "zen", true);
    tag(&mut out, "notification-policy", true);
    out.push(0x11);
    out
}
