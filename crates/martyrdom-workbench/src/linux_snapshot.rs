//! Synthetic Linux metadata tree. Only the numeric release hint reads the dump.
use martyrdom_api::{
    NativeCore,
    models::{ArtifactQuery, ArtifactRecord},
};
use serde::Serialize;
use serde_json::Value;
#[cfg(test)]
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

const PAGE: u64 = 500;
const LIMIT: u64 = 4000;
const SCAN: u64 = 64 * 1024 * 1024;
const PS: &str = "linux.pslist.PsList";
const LS: &str = "linux.lsmod.Lsmod";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxSnapshotProcess {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxSnapshotModule {
    pub name: String,
    pub code_size: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxSnapshotReport {
    pub case_id: String,
    pub source_id: String,
    pub kernel_release: Option<String>,
    pub fingerprint: String,
    pub partial: bool,
    pub process_count: usize,
    pub module_count: usize,
    pub processes: Vec<LinuxSnapshotProcess>,
    pub modules: Vec<LinuxSnapshotModule>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_path: Option<String>,
}

fn numeric_release(data: &[u8]) -> Option<&str> {
    let data = data.strip_prefix(b"Linux version ")?;
    let end = data
        .iter()
        .take(19)
        .position(|&b| matches!(b, b'-' | b'+' | b' ' | b'\0' | b'\n'))?;
    let release = std::str::from_utf8(&data[..end]).ok()?;
    let mut parts = release.split('.');
    for i in 0..3 {
        let field = parts.next()?;
        if field.len() > 5
            || !field.bytes().all(|b| b.is_ascii_digit())
            || (field.len() > 1 && field.starts_with('0'))
        {
            return None;
        }
        if field.parse::<u16>().ok()? == 0 && i == 0 {
            return None;
        }
    }
    parts.next().is_none().then_some(release)
}

#[inline]
fn word_has_byte(word: u64, splat: u64) -> u64 {
    let xored = word ^ splat;
    xored.wrapping_sub(0x0101_0101_0101_0101) & !xored & 0x8080_8080_8080_8080
}

#[inline]
fn find_byte_swar(haystack: &[u8], needle: u8) -> Option<usize> {
    let splat = u64::from_le_bytes([needle; 8]);
    let mut offset = 0;
    let mut blocks = haystack.chunks_exact(32);
    for block in &mut blocks {
        let m0 = word_has_byte(u64::from_le_bytes(block[0..8].try_into().unwrap()), splat);
        let m1 = word_has_byte(u64::from_le_bytes(block[8..16].try_into().unwrap()), splat);
        let m2 = word_has_byte(u64::from_le_bytes(block[16..24].try_into().unwrap()), splat);
        let m3 = word_has_byte(u64::from_le_bytes(block[24..32].try_into().unwrap()), splat);
        if (m0 | m1 | m2 | m3) != 0 {
            if m0 != 0 {
                return Some(offset + (m0.trailing_zeros() >> 3) as usize);
            }
            if m1 != 0 {
                return Some(offset + 8 + (m1.trailing_zeros() >> 3) as usize);
            }
            if m2 != 0 {
                return Some(offset + 16 + (m2.trailing_zeros() >> 3) as usize);
            }
            return Some(offset + 24 + (m3.trailing_zeros() >> 3) as usize);
        }
        offset += 32;
    }
    let mut chunks = blocks.remainder().chunks_exact(8);
    for chunk in &mut chunks {
        let m = word_has_byte(u64::from_le_bytes(chunk.try_into().unwrap()), splat);
        if m != 0 {
            return Some(offset + (m.trailing_zeros() >> 3) as usize);
        }
        offset += 8;
    }
    chunks
        .remainder()
        .iter()
        .position(|&b| b == needle)
        .map(|i| offset + i)
}

fn release(reader: impl Read) -> Option<String> {
    let mut input = reader.take(SCAN);
    let mut buf = vec![0; 256 * 1024];
    let mut carry = 0;
    let mut hint: Option<String> = None;
    loop {
        let n = input.read(&mut buf[carry..]).ok()?;
        if n == 0 {
            return hint;
        }
        let end = carry + n;
        let mut bytes = &buf[..end];
        while let Some(i) = find_byte_swar(bytes, b'L') {
            if let Some(candidate) = numeric_release(&bytes[i..]) {
                if hint.as_deref().is_some_and(|old| old != candidate) {
                    return None;
                }
                hint.get_or_insert_with(|| candidate.to_owned());
            }
            bytes = &bytes[i + 1..];
        }
        carry = end.min(32);
        buf.copy_within(end - carry..end, 0);
    }
}

fn decimal(value: &Value) -> Option<u32> {
    if let Some(s) = value.as_str() {
        return (s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()))
            .then(|| s.parse().ok())
            .flatten();
    }
    value.as_u64()?.try_into().ok()
}

fn module_name(name: &str) -> bool {
    if !(1..=63).contains(&name.len())
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return false;
    }
    // Avoid Windows devices even when exporting from a Unix desktop.
    let upper = name.to_ascii_uppercase();
    !matches!(upper.as_str(), "CON" | "NUL" | "AUX" | "PRN")
        && !matches!(
            upper.as_bytes(),
            [b'C', b'O', b'M', b'0'..=b'9'] | [b'L', b'P', b'T', b'0'..=b'9']
        )
}

#[derive(Default)]
struct Tree {
    processes: BTreeMap<u32, (String, u32)>,
    modules: BTreeMap<String, (String, Option<u32>)>,
    partial: bool,
}

impl Tree {
    fn add(&mut self, row: &ArtifactRecord, plugin: &str) -> Option<()> {
        let a = &row.details["attributes"];
        if row.parser_id != "org.martyrdom.volatility"
            || row.provenance["volatility_plugin"] != plugin
            || a["engine_version"] != 3
            || a["test_only"] == true
        {
            return None;
        }
        match plugin {
            PS => {
                let pid = decimal(&a["pid"]).filter(|p| (1..4_194_304).contains(p))?;
                let ppid = decimal(&a["ppid"]).filter(|&p| p < 4_194_304)?;
                let comm = a["process_name"].as_str()?;
                if !(1..=15).contains(&comm.len())
                    || !comm
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.:+@-".contains(&b))
                    || self.processes.contains_key(&pid)
                {
                    return None;
                }
                self.processes.insert(pid, (comm.to_owned(), ppid));
            }
            LS => {
                let name = a["module_name"].as_str().filter(|n| module_name(n))?;
                let key = name.to_ascii_lowercase();
                if self.modules.contains_key(&key) {
                    return None;
                }
                let size = decimal(&a["code_size"]);
                self.partial |= size.is_none();
                self.modules.insert(key, (name.to_owned(), size));
            }
            _ => return None,
        }
        Some(())
    }

    fn write(&self, root: &Path, kernel: Option<&str>) -> io::Result<()> {
        let proc = root.join("proc");
        fs::create_dir(&proc)?;
        if let Some(version) = kernel {
            fs::create_dir_all(proc.join("sys/kernel"))?;
            fs::write(proc.join("sys/kernel/osrelease"), format!("{version}\n"))?;
        }
        for (pid, (comm, ppid)) in &self.processes {
            let dir = proc.join(pid.to_string());
            fs::create_dir(&dir)?;
            fs::write(
                dir.join("status"),
                format!("Name:\t{comm}\nPid:\t{pid}\nPPid:\t{ppid}\n"),
            )?;
        }
        let modules = root.join("sys/module");
        fs::create_dir_all(&modules)?;
        let mut list = String::new();
        for (name, size) in self.modules.values() {
            list.push_str(name);
            if let Some(size) = size {
                let dir = modules.join(name);
                fs::create_dir(&dir)?;
                fs::write(dir.join("coresize"), format!("{size}\n"))?;
                list.push_str(&format!(" {size}"));
            }
            list.push('\n');
        }
        fs::write(proc.join("modules"), list)
    }

    fn fingerprint(&self, kernel: Option<&str>) -> io::Result<String> {
        let projection =
            serde_json::to_vec(&(&self.processes, &self.modules, kernel, self.partial))?;
        Ok(format!("{:x}", Sha256::digest(projection)))
    }

    fn is_partial(&self) -> bool {
        self.partial || self.processes.is_empty() || self.modules.is_empty()
    }

    fn into_report(
        self,
        case_id: &str,
        source_id: &str,
        kernel_release: Option<String>,
        fingerprint: String,
        snapshot_path: Option<String>,
    ) -> LinuxSnapshotReport {
        let partial = self.is_partial();
        let processes: Vec<LinuxSnapshotProcess> = self
            .processes
            .into_iter()
            .map(|(pid, (name, ppid))| LinuxSnapshotProcess { pid, ppid, name })
            .collect();
        let modules: Vec<LinuxSnapshotModule> = self
            .modules
            .into_values()
            .map(|(name, code_size)| LinuxSnapshotModule { name, code_size })
            .collect();
        LinuxSnapshotReport {
            case_id: case_id.to_owned(),
            source_id: source_id.to_owned(),
            kernel_release,
            fingerprint,
            partial,
            process_count: processes.len(),
            module_count: modules.len(),
            processes,
            modules,
            snapshot_path,
        }
    }
}

struct CollectedTree {
    dump: PathBuf,
    tree: Tree,
    kernel: Option<String>,
    digest: String,
}

fn collect(core: &NativeCore, case: &str, source: &str) -> Result<CollectedTree, String> {
    let dump = core
        .verified_memory_path(case, source)
        .map_err(|e| e.to_string())?;
    let mut tree = Tree::default();
    let mut watermark = None;
    for (kind, plugin) in [("memory.process", PS), ("memory.module", LS)] {
        let mut cursor = None;
        let mut count = 0;
        let mut total = None;
        for page in 1..=LIMIT / PAGE {
            let result = core
                .list_artifacts(
                    case,
                    ArtifactQuery {
                        data_source_id: Some(source.into()),
                        artifact_type: Some(kind.into()),
                        page: Some(page),
                        limit: Some(PAGE),
                        cursor: cursor.take(),
                        ..Default::default()
                    },
                )
                .map_err(|e| e.to_string())?;
            if *watermark.get_or_insert(result.as_of_watermark) != result.as_of_watermark
                || *total.get_or_insert(result.total) != result.total
                || result.items.len() > PAGE as usize
            {
                return Err(
                    "Inventory changed during Linux snapshot. Retry after analysis.".into(),
                );
            }
            for row in result.items {
                if row.case_id != case || row.data_source_id != source || row.artifact_type != kind
                {
                    return Err("Unexpected Linux inventory scope.".into());
                }
                count += 1;
                if tree.add(&row, plugin).is_none() {
                    tree.partial = true;
                }
            }
            if count >= result.total {
                break;
            }
            cursor = result.next_cursor.filter(|c| !c.is_empty());
            if cursor.is_none() || page == LIMIT / PAGE {
                tree.partial = true;
                break;
            }
        }
    }
    if tree.processes.is_empty() && tree.modules.is_empty() {
        return Err("No Linux processes or modules were indexed. Check Job Details for warnings, then run Analyse with Volatility 3 and matching Linux symbols.".into());
    }
    let kernel = fs::File::open(&dump).ok().and_then(release);
    let digest = tree
        .fingerprint(kernel.as_deref())
        .map_err(|e| e.to_string())?;
    Ok(CollectedTree {
        dump,
        tree,
        kernel,
        digest,
    })
}

fn validate_prefix(prefix: &str) -> Result<(), String> {
    if prefix.len() > 128
        || !prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b' '))
    {
        return Err("Invalid Linux snapshot prefix.".into());
    }
    Ok(())
}

pub fn build(
    core: &NativeCore,
    case: &str,
    source: &str,
    parent: &Path,
    prefix: &str,
) -> Result<(tempfile::TempDir, String, bool), String> {
    let (dir, full_prefix, report) = build_with_report(core, case, source, parent, prefix)?;
    Ok((dir, full_prefix, report.partial))
}

pub fn build_with_report(
    core: &NativeCore,
    case_id: &str,
    source_id: &str,
    parent: &Path,
    prefix: &str,
) -> Result<(tempfile::TempDir, String, LinuxSnapshotReport), String> {
    validate_prefix(prefix)?;
    let collected = collect(core, case_id, source_id)?;
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let full_prefix = format!("{prefix}{}-", &collected.digest[..24]);
    let dir = builder
        .prefix(&full_prefix)
        .tempdir_in(parent)
        .map_err(|e| e.to_string())?;
    collected
        .tree
        .write(dir.path(), collected.kernel.as_deref())
        .map_err(|e| e.to_string())?;
    let verified = core
        .verified_memory_path(case_id, source_id)
        .map_err(|e| e.to_string())?;
    if verified != collected.dump {
        return Err("Memory source changed during Linux snapshot.".into());
    }
    let snapshot_path = Some(dir.path().to_string_lossy().into_owned());
    let report = collected.tree.into_report(
        case_id,
        source_id,
        collected.kernel,
        collected.digest,
        snapshot_path,
    );
    Ok((dir, full_prefix, report))
}

pub fn build_for_source(
    core: &NativeCore,
    case_id: &str,
    source_id: &str,
) -> Result<LinuxSnapshotReport, String> {
    let collected = collect(core, case_id, source_id)?;
    let verified = core
        .verified_memory_path(case_id, source_id)
        .map_err(|e| e.to_string())?;
    if verified != collected.dump {
        return Err("Memory source changed during Linux snapshot.".into());
    }
    Ok(collected.tree.into_report(
        case_id,
        source_id,
        collected.kernel,
        collected.digest,
        None,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(plugin: &str, mut attrs: Value) -> ArtifactRecord {
        attrs["engine_version"] = json!(3);
        ArtifactRecord {
            id: "fixture".into(),
            case_id: "case".into(),
            data_source_id: "source".into(),
            file_id: None,
            artifact_type: if plugin == PS {
                "memory.process"
            } else {
                "memory.module"
            }
            .into(),
            title: String::new(),
            value: String::new(),
            source: String::new(),
            timestamp: None,
            domain: None,
            details: json!({"attributes":attrs}),
            parser_id: "org.martyrdom.volatility".into(),
            parser_version: "1".into(),
            provenance: json!({"volatility_plugin":plugin}),
        }
    }

    #[test]
    fn release_hint_is_numeric_and_unambiguous() {
        let mut bytes = vec![0; 256 * 1024 - 5];
        bytes.extend_from_slice(b"Linux version 6.8.1-local (private)");
        assert_eq!(release(&bytes[..]).as_deref(), Some("6.8.1"));
        bytes.extend_from_slice(b"Linux version 6.8.2 ");
        assert_eq!(release(&bytes[..]), None);
        for bad in ["6.1", "6.2.3.4", "6.2.3/private", "6.2.0003", "6.2.3foo"] {
            assert_eq!(
                numeric_release(format!("Linux version {bad} ").as_bytes()),
                None
            );
        }
    }

    #[test]
    fn only_safe_linux_metadata_is_written() {
        let mut tree = Tree::default();
        let process = row(
            PS,
            json!({"pid":"42","ppid":1,"process_name":"demo","cmdline":"hidden"}),
        );
        tree.add(&process, PS).unwrap();
        assert!(tree.add(&process, PS).is_none());
        assert!(
            tree.add(
                &row(
                    "windows.pslist.PsList",
                    json!({"pid":4,"ppid":1,"process_name":"demo"})
                ),
                PS
            )
            .is_none()
        );
        assert!(
            tree.add(
                &row(PS, json!({"pid":3,"ppid":1,"process_name":"a\nb"})),
                PS
            )
            .is_none()
        );
        for name in ["..", "../escape", "x\\y", "COM1", "a:b", "bad\n"] {
            assert!(
                tree.add(&row(LS, json!({"module_name":name})), LS)
                    .is_none()
            );
        }
        tree.add(
            &row(
                LS,
                json!({"module_name":"test_mod","code_size":4096,"path":"hidden"}),
            ),
            LS,
        )
        .unwrap();
        tree.add(&row(LS, json!({"module_name":"unknown"})), LS)
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        tree.write(dir.path(), Some("6.8.1")).unwrap();
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
        let text = |p: &str| fs::read_to_string(dir.path().join(p)).unwrap();
        assert_eq!(text("proc/42/status"), "Name:\tdemo\nPid:\t42\nPPid:\t1\n");
        assert_eq!(text("proc/modules"), "test_mod 4096\nunknown\n");
        assert_eq!(text("sys/module/test_mod/coresize"), "4096\n");
        assert!(!dir.path().join("sys/module/unknown/coresize").exists());
        assert_eq!(text("proc/sys/kernel/osrelease"), "6.8.1\n");
    }

    #[test]
    fn stable_fingerprint_tracks_metadata_changes() {
        let manifest = |tree: &Tree| tree.fingerprint(None).unwrap();
        let mut tree = Tree::default();
        tree.processes.insert(42, ("demo".into(), 1));
        let first = manifest(&tree);
        assert_eq!(first, manifest(&tree));
        tree.processes.insert(42, ("other".into(), 1));
        assert_ne!(first, manifest(&tree));
    }

    #[test]
    fn fingerprint_distinguishes_kernel_hints() {
        let tree = Tree::default();
        assert_ne!(
            tree.fingerprint(None).unwrap(),
            tree.fingerprint(Some("6.8.1")).unwrap()
        );
    }

    #[test]
    fn report_serializes_with_camel_case() {
        let mut tree = Tree::default();
        tree.processes.insert(42, ("demo".into(), 1));
        tree.modules
            .insert("test_mod".into(), ("test_mod".into(), Some(4096)));
        let fp = tree.fingerprint(Some("6.8.1")).unwrap();
        let report = tree.into_report("case-1", "src-1", Some("6.8.1".into()), fp, None);
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["caseId"], "case-1");
        assert_eq!(value["sourceId"], "src-1");
        assert_eq!(value["kernelRelease"], "6.8.1");
        assert_eq!(value["processCount"], 1);
        assert_eq!(value["moduleCount"], 1);
        assert_eq!(value["modules"][0]["codeSize"], 4096);
        assert!(value.get("snapshotPath").is_none());
    }
}
