//! Static observations, not claims about the running device.
use super::{invalid, tool};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
    time::UNIX_EPOCH,
};

fn elf(data: &[u8]) -> Option<String> {
    if data.len() < 52 || !data.starts_with(b"\x7fELF") || data[6] != 1 {
        return None;
    }
    let bits = match data[4] {
        1 => 32,
        2 if data.len() >= 64 => 64,
        _ => return None,
    };
    let machine = [data[18], data[19]];
    let (order, id) = match data[5] {
        1 => ("LE", u16::from_le_bytes(machine)),
        2 => ("BE", u16::from_be_bytes(machine)),
        _ => return None,
    };
    let cpu = match id {
        3 => "x86",
        8 => "MIPS",
        20 => "PowerPC",
        21 => "PowerPC64",
        40 => "ARM",
        62 => "x86_64",
        94 => "Xtensa",
        183 => "AArch64",
        243 => "RISC-V",
        _ => return None,
    };
    Some(format!("{cpu} ELF{bits} {order} OSABI {}", data[7]))
}

fn identity(path: &str, data: &[u8]) -> Value {
    let fields = match path {
        "etc/openwrt_release" => {
            "DISTRIB_ID DISTRIB_RELEASE DISTRIB_REVISION DISTRIB_TARGET DISTRIB_ARCH"
        }
        "etc/os-release" | "usr/lib/os-release" => {
            "NAME ID VERSION_ID PRETTY_NAME BUILD_ID VARIANT_ID"
        }
        "etc.defaults/VERSION" => {
            "majorversion minorversion productversion buildnumber smallfixnumber"
        }
        "etc.defaults/synoinfo.conf" => "unique upnpmodelname",
        "etc/config/uLinux.conf" => "Model Version Build",
        "etc/board.info" => "board.name board.shortname board.sysid board.revision",
        "etc/device_info" => {
            "DEVICE_MANUFACTURER DEVICE_PRODUCT DEVICE_REVISION DEVICE_MODEL"
        }
        "etc/nvram.conf" => "productid firmver buildno boardtype boardrev router_name",
        "proc/device-tree/model"
        | "sys/firmware/devicetree/base/model"
        | "etc/glversion"
        | "etc/version"
        | "etc/dd-wrt_version"
        | "etc/buildroot-release"
        | "etc/yocto-version"
        | "etc/routeros-version"
        | "proc/sys/kernel/osrelease" => "",
        _ => return Value::Null,
    };
    let Ok(text) = std::str::from_utf8(data) else {
        return Value::Null;
    };
    let mut claims = BTreeMap::new();
    for line in text.lines().take(if fields.is_empty() { 1 } else { 512 }) {
        let (key, value) = if fields.is_empty() {
            ("label", line)
        } else {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            if !fields.split_whitespace().any(|k| k == key.trim()) {
                continue;
            }
            (key.trim(), value)
        };
        let value = value.trim().trim_matches(['\0', '\'', '"']);
        if !value.is_empty()
            && value.len() <= 160
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" ._+-/:,()".contains(&b))
        {
            claims.insert(key, value);
        }
    }
    json!(claims)
}

/// Inspect an extracted firmware directory containing a `rootfs` subdirectory,
/// writing `inventory.jsonl` inside `folder` and returning static metadata.
pub fn inspect(folder: &Path) -> io::Result<Value> {
    let root = folder.join("rootfs");
    let mut stack = vec![root.clone()];
    let mut output = io::BufWriter::new(File::create_new(folder.join("inventory.jsonl"))?);
    let mut architectures = BTreeMap::<String, usize>::new();
    let mut claims = BTreeMap::new();
    let mut cert_attempts = 0;
    let mut buf = vec![0; 65536];
    while let Some(dir) = stack.pop() {
        let mut paths = fs::read_dir(dir)?
            .map(|e| e.map(|v| v.path()))
            .collect::<io::Result<Vec<_>>>()?;
        paths.sort();
        for path in paths {
            let meta = path.symlink_metadata()?;
            if meta.is_dir() {
                stack.push(path);
                continue;
            }
            if !meta.is_file() {
                return Err(invalid("Unexpected non-regular inventory entry"));
            }
            let rel_path = path
                .strip_prefix(&root)
                .map_err(|_| invalid("Inventory entry escaped root"))?;
            let rel_str = rel_path
                .to_str()
                .ok_or_else(|| invalid("Non-UTF-8 inventory path"))?;
            let rel_normalized;
            let rel = if cfg!(windows) {
                rel_normalized = rel_str.replace('\\', "/");
                rel_normalized.as_str()
            } else {
                rel_str
            };
            let mut file = File::open(&path)?;
            let prefix = &mut buf[..meta.len().min(65536) as usize];
            file.read_exact(prefix)?;
            let mut hash = Sha256::new();
            hash.update(&*prefix);
            io::copy(&mut file, &mut hash)?;
            let stamp = meta
                .modified()?
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs())
                .filter(|t| *t != 0);
            let mut record = json!({
                "path": rel,
                "bytes": meta.len(),
                "mtimeUnix": stamp,
                "sha256": format!("{:x}", hash.finalize())
            });
            if let Some(arch) = elf(prefix) {
                *architectures.entry(arch.clone()).or_default() += 1;
                record["elf"] = json!(arch);
            }
            if meta.len() <= 65536 {
                let fields = identity(rel, prefix);
                if fields.as_object().is_some_and(|m| !m.is_empty()) {
                    claims.insert(rel.to_owned(), fields);
                }
            }
            if rel.starts_with("etc/init.d/")
                || rel.starts_with("etc/rc.d/")
                || matches!(rel, "etc/rc.local" | "etc/inittab")
            {
                record["role"] = json!("startup configuration");
            } else if rel.starts_with("etc/cron") || rel.starts_with("var/spool/cron/") {
                record["role"] = json!("scheduled task configuration");
            }
            if prefix.starts_with(b"-----BEGIN CERTIFICATE-----") {
                record["role"] = json!("PEM certificate candidate");
                if cert_attempts < 16
                    && meta.len() <= 65536
                    && Path::new("/usr/bin/openssl").is_file()
                {
                    cert_attempts += 1;
                    if let Ok(data) = tool(
                        &path,
                        &[
                            "/usr/bin/openssl",
                            "x509",
                            "-noout",
                            "-dates",
                            "-sha256",
                            "-fingerprint",
                            "-in",
                        ],
                        4096,
                    ) {
                        record["firstCertificate"] =
                            json!(String::from_utf8_lossy(&data).trim());
                    }
                }
            }
            serde_json::to_writer(&mut output, &record)?;
            output.write_all(b"\n")?;
        }
    }
    output.flush()?;
    Ok(json!({
        "claims": claims,
        "elfCounts": architectures,
        "files": "inventory.jsonl"
    }))
}

/// Convenience wrapper returning `Result<Value, String>` for headless callers.
pub fn inspect_folder(folder: &Path) -> Result<Value, String> {
    inspect(folder).map_err(|e| e.to_string())
}
