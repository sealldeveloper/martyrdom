//! Durable, source-scoped VMDK -> RAW representation. Original paths remain
//! evidence identities; only the completed, reconstructed owned RAW feeds TSK.
use crate::{
    error::{AppError, AppResult},
    image::{DiskImageSpec, validate_disk_image},
    models::DataSourceRecord,
};
use serde_json::Value;
use std::{
    fs,
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
const MANIFEST_MAX: u64 = 128 * 1024;
const INPUT_MAX: u64 = 8 * 1024 * 1024 * 1024;
const VIRTUAL_MAX: u64 = 128 * 1024 * 1024 * 1024;
fn refused(message: &str) -> AppError {
    AppError::Conflict(format!("disk representation: {message}"))
}
fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
fn scoped_root(data_dir: &Path, case: &str, source: &str) -> AppResult<PathBuf> {
    if !valid_id(case) || !valid_id(source) {
        return Err(refused("invalid scoped identity"));
    }
    Ok(data_dir
        .join("cases")
        .join(case)
        .join("sources")
        .join(source)
        .join("image-representation"))
}
/// Refuse symlink ancestors rather than canonicalizing through them. Configured
/// app storage and same-user mutation are explicit trust assumptions.
fn checked_path(path: &Path) -> AppResult<()> {
    if !path.is_absolute() {
        return Err(refused("absolute paths required"));
    }
    let mut current = PathBuf::new();
    for part in path.components() {
        match part {
            #[cfg(windows)]
            Component::Prefix(prefix) => {
                use std::path::Prefix;
                // Validate a local drive together with its root separator. A
                // bare C: refers to the drive's working directory, not C:\.
                if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) {
                    return Err(refused("local drive path required"));
                }
                current.push(prefix.as_os_str());
                continue;
            }
            Component::RootDir => current.push(part.as_os_str()),
            Component::Normal(name) => current.push(name),
            _ => return Err(refused("noncanonical path component")),
        }
        let info = fs::symlink_metadata(&current)?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            if info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(refused("reparse point refused"));
            }
        }
        if info.file_type().is_symlink() {
            return Err(refused("symlink path refused"));
        }
    }
    Ok(())
}
#[cfg(unix)]
fn private_file(path: &Path, maximum: u64) -> AppResult<fs::Metadata> {
    use std::os::unix::fs::MetadataExt;
    checked_path(path)?;
    let info = fs::symlink_metadata(path)?;
    if !info.is_file()
        || info.len() > maximum
        || info.nlink() != 1
        || info.mode() & 0o777 != 0o600
        || info.uid() != unsafe { libc::geteuid() }
    {
        return Err(refused("expected private owned single-link regular file"));
    }
    Ok(info)
}
#[cfg(not(unix))]
fn private_file(_: &Path, _: u64) -> AppResult<fs::Metadata> {
    Err(refused("platform unsupported"))
}
#[cfg(unix)]
fn matches_metadata(info: &fs::Metadata, value: &Value, original: bool) -> bool {
    use std::os::unix::fs::MetadataExt;
    let nanos = |sec: i64, ns: i64| -> Option<u64> {
        sec.checked_mul(1_000_000_000)?
            .checked_add(ns)?
            .try_into()
            .ok()
    };
    value["device"].as_u64() == Some(info.dev())
        && value["inode"].as_u64() == Some(info.ino())
        && value["uid"].as_u64() == Some(info.uid().into())
        && value["mode"].as_u64() == Some((info.mode() & 0o7777).into())
        && value["links"].as_u64() == Some(info.nlink())
        && value["bytes"].as_u64() == Some(info.len())
        && value["mtimeNs"].as_u64() == nanos(info.mtime(), info.mtime_nsec())
        && value["ctimeNs"].as_u64() == nanos(info.ctime(), info.ctime_nsec())
        && (!original || value["atimeNs"].as_u64() == nanos(info.atime(), info.atime_nsec()))
}
#[cfg(not(unix))]
fn matches_metadata(_: &fs::Metadata, _: &Value, _: bool) -> bool {
    false
}
fn read_manifest(path: &Path) -> AppResult<Value> {
    read_record(path).map(|(value, _)| value)
}
fn read_record(path: &Path) -> AppResult<(Value, String)> {
    use sha2::{Digest, Sha256};
    let before = private_file(path, MANIFEST_MAX)?;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NOATIME | libc::O_NONBLOCK);
    }
    let mut file = options.open(path)?;
    let opened = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.ino() != opened.ino() || before.dev() != opened.dev() {
            return Err(refused("manifest identity changed"));
        }
    }
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take(MANIFEST_MAX + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MANIFEST_MAX {
        return Err(refused("manifest exceeds bound"));
    }
    let value = serde_json::from_slice(&bytes).map_err(|_| refused("invalid manifest"))?;
    Ok((value, format!("{:x}", Sha256::digest(&bytes))))
}
fn hash(value: &Value) -> bool {
    value.as_str().is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}
fn workflow_pending(root: &Path) -> AppResult<bool> {
    match fs::symlink_metadata(root.join("workflow.json")) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}
fn unit_entries(root: &Path) -> AppResult<Vec<PathBuf>> {
    let units = root.join("units");
    if !units.try_exists()? {
        return Ok(Vec::new());
    }
    checked_path(&units)?;
    let mut entries = Vec::new();
    for entry in fs::read_dir(&units)? {
        entries.push(entry?.path());
        if entries.len() > 16 {
            return Err(refused("unit journal exceeds bound"));
        }
    }
    Ok(entries)
}
/// Called by deletion before it records any destructive intent. Unresolved
/// converter journals are never discarded as ordinary derived content.
pub fn ensure_quiescent(data_dir: &Path, case: &str, source: Option<&str>) -> AppResult<()> {
    let sources = if let Some(source) = source {
        vec![source.to_owned()]
    } else {
        let base = data_dir.join("cases").join(case).join("sources");
        if !base.try_exists()? {
            return Ok(());
        }
        checked_path(&base)?;
        let mut ids = Vec::new();
        for entry in fs::read_dir(base)? {
            let name = entry?
                .file_name()
                .into_string()
                .map_err(|_| refused("invalid source workspace identity"))?;
            if !valid_id(&name) {
                return Err(refused("invalid source workspace identity"));
            }
            ids.push(name);
            if ids.len() > 100_000 {
                return Err(refused("workspace source bound exceeded"));
            }
        }
        ids
    };
    for source in sources {
        let root = scoped_root(data_dir, case, &source)?;
        if workflow_pending(&root)? || !unit_entries(&root)?.is_empty() {
            return Err(refused("converter cleanup remains pending"));
        }
    }
    Ok(())
}
/// Resolve only; never converts, repairs, follows a stored raw path, or falls
/// back to interpreting a sparse VMDK as raw bytes.
pub fn resolve(data_dir: &Path, source: &DataSourceRecord) -> AppResult<DiskImageSpec> {
    let source_path = Path::new(&source.canonical_path);
    if crate::image::is_zip(source_path) || crate::image::is_archive(source_path) {
        let root = scoped_root(data_dir, &source.case_id, &source.id)?;
        if root.join("zip-manifest.json").try_exists()? {
            return resolve_zip_wrapped(data_dir, source);
        }
        let info = fs::symlink_metadata(source_path)?;
        if info.file_type().is_symlink() || !info.is_file() {
            return Err(refused("archive disk-image source must be a regular file"));
        }
        let canonical = source_path.canonicalize()?;
        let format = crate::image::image_type_for_path(&canonical).unwrap_or("ZIP logical image");
        return Ok(DiskImageSpec {
            primary: canonical.clone(),
            segments: vec![canonical],
            format,
            tsk_image_type: None,
            requires_representation: false,
            requires_zip_extraction: false,
        });
    }
    let original = validate_disk_image(source_path)?;
    if original.requires_zip_extraction {
        return resolve_zip_wrapped(data_dir, source);
    }
    if !original.requires_representation {
        return Ok(original);
    }
    let root = scoped_root(data_dir, &source.case_id, &source.id)?;
    checked_path(&root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let info = fs::symlink_metadata(&root)?;
        if !info.is_dir()
            || info.mode() & 0o777 != 0o700
            || info.uid() != unsafe { libc::geteuid() }
        {
            return Err(refused("invalid private workspace"));
        }
    }
    ensure_quiescent(data_dir, &source.case_id, Some(&source.id))?;
    let (manifest, manifest_digest) = read_record(&root.join("manifest.json"))?;
    if manifest["schemaVersion"] != 1
        || manifest["profile"] != "standalone-streamOptimized-v1"
        || manifest["caseId"] != source.case_id
        || manifest["sourceId"] != source.id
        || manifest["sourcePath"] != source.canonical_path
        || !hash(&manifest["sourceSha256"])
        || manifest["sourceSha256"] != manifest["stagedSha256"]
        || !hash(&manifest["rawSha256"])
        || manifest["probe"]["verified"] != true
        || manifest["execution"]["verified"] != true
    {
        return Err(refused("lineage or completed controls mismatch"));
    }
    let raw = root.join("disk.raw");
    let raw_info = private_file(&raw, VIRTUAL_MAX)?;
    let source_info = fs::symlink_metadata(&source.canonical_path)?;
    if source_info.len() > INPUT_MAX || !matches_metadata(&source_info, &manifest["source"], true) {
        return Err(refused(
            "Original VMDK metadata differs from the conversion record. Verify the original image before retrying.",
        ));
    }
    if !matches_metadata(&raw_info, &manifest["raw"], false) {
        // Never silently accept a different file. An explicit offline verification
        // may bind a byte-identical copy to the unchanged conversion record.
        let receipt = read_manifest(&root.join("verified-copy.json")).map_err(|_| refused(
            "Derived disk.raw identity or timestamps changed. Verify its SHA-256 against the conversion manifest before recovery. The original VMDK metadata still matches."
        ))?;
        if receipt["schemaVersion"] != 1
            || receipt["manifestSha256"] != manifest_digest
            || receipt["sourceSha256"] != manifest["sourceSha256"]
            || receipt["rawSha256"] != manifest["rawSha256"]
            || receipt["raw"]["bytes"] != manifest["raw"]["bytes"]
            || !matches_metadata(&raw_info, &receipt["raw"], false)
        {
            return Err(refused(
                "Verified copy no longer matches the conversion record or disk.raw",
            ));
        }
    }
    if raw_info.len() == 0
        || raw_info.len() % 512 != 0
        || manifest["nativeHeader"]["virtualBytes"].as_u64() != Some(raw_info.len())
    {
        return Err(refused(
            "Derived disk.raw capacity does not match the VMDK virtual disk.",
        ));
    }
    Ok(DiskImageSpec {
        primary: raw.clone(),
        segments: vec![raw],
        format: "VMware stream-optimized disk (derived RAW)",
        tsk_image_type: Some("raw"),
        requires_representation: false,
        requires_zip_extraction: false,
    })
}

fn zip_source_stamp(path: &Path) -> AppResult<String> {
    let info = fs::symlink_metadata(path)?;
    if info.file_type().is_symlink() || !info.is_file() {
        return Err(refused("ZIP source must be a regular file"));
    }
    let modified = info
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| refused("invalid ZIP modification time"))?
        .as_nanos();
    #[cfg(unix)]
    let key = {
        use std::os::unix::fs::MetadataExt;
        format!(
            "{}:{}:{}:{}",
            info.dev(),
            info.ino(),
            info.ctime(),
            info.ctime_nsec()
        )
    };
    #[cfg(not(unix))]
    let key = path.to_string_lossy();
    Ok(format!("{key}:{}:{modified}", info.len()))
}

fn zip_stamp_matches(saved: &str, current: &str) -> bool {
    if saved == current {
        return true;
    }
    #[cfg(unix)]
    if let (Some((device, old)), Some((_, new))) = (saved.split_once(':'), current.split_once(':'))
    {
        return device.parse::<u64>().is_ok() && old == new;
    }
    false
}

fn resolve_zip_wrapped(data_dir: &Path, source: &DataSourceRecord) -> AppResult<DiskImageSpec> {
    let root = scoped_root(data_dir, &source.case_id, &source.id)?;
    let extracted_dir = root.join("zip-extracted");
    checked_path(&extracted_dir)?;
    let manifest_path = root.join("zip-manifest.json");
    checked_path(&manifest_path)?;
    let bytes = fs::read(&manifest_path)?;
    if bytes.len() as u64 > MANIFEST_MAX {
        return Err(refused("ZIP manifest exceeds bound"));
    }
    let manifest: Value =
        serde_json::from_slice(&bytes).map_err(|_| refused("invalid ZIP manifest"))?;
    if manifest["schemaVersion"] != 1
        || manifest["profile"] != "zip-wrapped-disk-image-v1"
        || manifest["caseId"] != source.case_id
        || manifest["sourceId"] != source.id
        || manifest["sourcePath"] != source.canonical_path
    {
        return Err(refused("ZIP manifest lineage mismatch"));
    }
    let saved_stamp = manifest["sourceStamp"]
        .as_str()
        .ok_or_else(|| refused("missing ZIP source stamp"))?;
    let current_stamp = zip_source_stamp(Path::new(&source.canonical_path))?;
    if !zip_stamp_matches(saved_stamp, &current_stamp) {
        return Err(refused(
            "Original ZIP archive changed since indexing; re-verify before retrying",
        ));
    }
    let files = manifest["files"]
        .as_array()
        .filter(|arr| !arr.is_empty())
        .ok_or_else(|| refused("ZIP manifest contains no extracted files"))?;
    let mut primary = None;
    for entry in files {
        let name = entry["name"]
            .as_str()
            .filter(|n| !n.is_empty() && !n.contains(['/', '\\', '\0']) && !matches!(*n, "." | ".."))
            .ok_or_else(|| refused("invalid extracted filename in ZIP manifest"))?;
        let expected_bytes = entry["bytes"]
            .as_u64()
            .ok_or_else(|| refused("missing extracted byte count in ZIP manifest"))?;
        let candidate = extracted_dir.join(name);
        checked_path(&candidate)?;
        let info = fs::symlink_metadata(&candidate)?;
        if info.file_type().is_symlink() || !info.is_file() || info.len() != expected_bytes {
            return Err(refused("extracted ZIP disk image changed or missing"));
        }
        if primary.is_none() {
            primary = Some(candidate);
        }
    }
    let primary = primary.ok_or_else(|| refused("missing primary extracted disk image"))?;
    let spec = validate_disk_image(&primary)?;
    if spec.requires_representation || spec.requires_zip_extraction {
        return Err(refused(
            "nested archives or sparse VMDK inside ZIP are unsupported",
        ));
    }
    Ok(spec)
}

fn prepare_zip_wrapped(
    data_dir: &Path,
    source: &DataSourceRecord,
    on_progress: &mut dyn FnMut(crate::zip_image::ZipExtractionProgress),
) -> AppResult<DiskImageSpec> {
    let root = scoped_root(data_dir, &source.case_id, &source.id)?;
    let manifest_path = root.join("zip-manifest.json");
    if manifest_path.try_exists()? {
        return resolve_zip_wrapped(data_dir, source);
    }
    let archive_path = Path::new(&source.canonical_path);
    let stamp = zip_source_stamp(archive_path)?;
    let is_zip = crate::image::is_zip(archive_path);
    let zip_members = if is_zip {
        match crate::zip_image::validate_zip(archive_path)? {
            crate::zip_image::ZipLayout::WrappedDiskImage(members) => Some(members),
            crate::zip_image::ZipLayout::Logical => {
                return Err(refused("ZIP archive no longer wraps a disk image"));
            }
        }
    } else {
        None
    };
    let archive_members = if !is_zip {
        let (kind, layout) = crate::archive_image::validate_archive(archive_path)?;
        match layout {
            crate::archive_image::ArchiveLayout::WrappedDiskImage(members) => Some((kind, members)),
            crate::archive_image::ArchiveLayout::Logical => {
                return Err(refused("archive no longer wraps a disk image"));
            }
        }
    } else {
        None
    };
    let parent = root
        .parent()
        .ok_or_else(|| refused("missing workspace parent"))?;
    fs::create_dir_all(parent)?;
    checked_path(parent)?;
    if root.try_exists()? {
        fs::remove_dir_all(&root)?;
    }
    fs::create_dir(&root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
    }
    let extracted_dir = root.join("zip-extracted");
    fs::create_dir(&extracted_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&extracted_dir, fs::Permissions::from_mode(0o700))?;
    }
    let extract_result = if let Some(members) = zip_members {
        crate::zip_image::extract_wrapped_members_with_progress(
            archive_path,
            &members,
            &extracted_dir,
            on_progress,
        )
    } else if let Some((kind, members)) = archive_members {
        crate::archive_image::extract_wrapped_members_with_progress(
            archive_path,
            kind,
            &members,
            &extracted_dir,
            on_progress,
        )
    } else {
        Err(refused("unsupported wrapped archive container"))
    };
    let extracted = match extract_result {
        Ok(items) => items,
        Err(error) => {
            let _ = fs::remove_dir_all(&root);
            return Err(error);
        }
    };
    if zip_source_stamp(archive_path)? != stamp {
        let _ = fs::remove_dir_all(&root);
        return Err(refused("archive changed during extraction"));
    }
    let files_json: Vec<Value> = extracted
        .iter()
        .map(|(name, _, bytes, sha256)| {
            serde_json::json!({"name": name, "bytes": bytes, "sha256": sha256})
        })
        .collect();
    let manifest = serde_json::json!({
        "schemaVersion": 1,
        "profile": "zip-wrapped-disk-image-v1",
        "caseId": source.case_id,
        "sourceId": source.id,
        "sourcePath": source.canonical_path,
        "sourceStamp": stamp,
        "files": files_json,
    });
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options.open(&manifest_path)?;
    file.write_all(&serde_json::to_vec(&manifest)?)?;
    file.sync_all()?;
    resolve_zip_wrapped(data_dir, source)
}
fn helper() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/convert_vmdk_derived.py")
}
fn run_bridge(
    root: &Path,
    case: &str,
    source_id: &str,
    source: Option<&Path>,
    generation: Option<&str>,
) -> AppResult<()> {
    if !cfg!(target_os = "linux") {
        return Err(refused("Linux isolation is required"));
    }
    let helper = helper();
    checked_path(&helper.canonicalize()?)?;
    let mut command = Command::new("/usr/bin/python3");
    command
        .args(["-I", "-S"])
        .arg(helper)
        .arg("--root")
        .arg(root)
        .arg("--case-id")
        .arg(case)
        .arg("--source-id")
        .arg(source_id)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_clear()
        .env("PATH", "/usr/bin")
        .env("LANG", "C");
    if let Some(source) = source {
        command
            .arg("--source")
            .arg(source)
            .arg("--generation")
            .arg(generation.ok_or_else(|| refused("missing workflow generation"))?);
    } else {
        command.arg("--recover");
    }
    let mut child = command
        .spawn()
        .map_err(|_| refused("could not launch installed representation bridge"))?;
    let deadline = Instant::now() + Duration::from_secs(if source.is_some() { 3670 } else { 60 });
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(refused(
                    "isolated bridge refused or failed; no tool text emitted",
                ))
            };
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(refused(
                "bridge deadline exceeded; owned unit recovery required",
            ));
        }
        thread::sleep(Duration::from_millis(50));
    }
}
fn invoke(
    root: &Path,
    case: &str,
    source_id: &str,
    source: Option<&Path>,
    generation: Option<&str>,
) -> AppResult<()> {
    let result = run_bridge(root, case, source_id, source, generation);
    if source.is_some() {
        // Wrapper never clears its lifetime fence. Only after observed exit
        // (or owned-child termination+reaping) may under-lock recovery cancel
        // this generation and verify all inner converter units empty.
        run_bridge(root, case, source_id, None, None)?;
    }
    result
}
fn create_workflow(root: &Path, case: &str, source: &str) -> AppResult<String> {
    let generation = ulid::Ulid::new()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    for (name, bytes) in [
        ("workflow.lock", Vec::new()),
        (
            "workflow.json",
            serde_json::to_vec(
                &serde_json::json!({"schemaVersion":1,"caseId":case,"sourceId":source,"generation":generation,"state":"active"}),
            )?,
        ),
    ] {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let mut file = options.open(root.join(name))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    fs::File::open(root)?.sync_all()?;
    Ok(generation)
}
/// Existing completed representations are immutable and reused, not overwritten.
/// Any partial publication is a failure requiring explicit owned cleanup.
pub fn prepare(data_dir: &Path, source: &DataSourceRecord) -> AppResult<DiskImageSpec> {
    prepare_with_progress(data_dir, source, &mut |_| {})
}

pub(crate) fn prepare_with_progress(
    data_dir: &Path,
    source: &DataSourceRecord,
    on_progress: &mut dyn FnMut(crate::zip_image::ZipExtractionProgress),
) -> AppResult<DiskImageSpec> {
    let original = validate_disk_image(Path::new(&source.canonical_path))?;
    if original.requires_zip_extraction {
        return prepare_zip_wrapped(data_dir, source, on_progress);
    }
    if !original.requires_representation {
        return Ok(original);
    }
    let root = scoped_root(data_dir, &source.case_id, &source.id)?;
    if root.try_exists()? {
        checked_path(&root)?;
        if workflow_pending(&root)? || !unit_entries(&root)?.is_empty() {
            return Err(refused("unfinished converter requires startup recovery"));
        }
        return resolve(data_dir, source);
    }
    let parent = root
        .parent()
        .ok_or_else(|| refused("missing workspace parent"))?;
    fs::create_dir_all(parent)?;
    checked_path(parent)?;
    fs::create_dir(&root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
    }
    let generation = create_workflow(&root, &source.case_id, &source.id)?;
    invoke(
        &root,
        &source.case_id,
        &source.id,
        Some(Path::new(&source.canonical_path)),
        Some(&generation),
    )?;
    resolve(data_dir, source)
}
/// Quiesce known owned units BEFORE startup reconciles jobs/leases. Never
/// resubmit conversion or remove/reuse incomplete output; a retry fails closed.
pub fn recover_owned_conversions(data_dir: &Path) -> AppResult<()> {
    let cases = data_dir.join("cases");
    if !cases.try_exists()? {
        return Ok(());
    }
    checked_path(&cases)?;
    let mut count = 0usize;
    for case in fs::read_dir(&cases)? {
        let case = case?;
        // Finder can create metadata in either index directory. Never ignore
        // a directory or symlink, or skip any converter journal entries.
        #[cfg(target_os = "macos")]
        if case.file_name() == ".DS_Store" && case.file_type()?.is_file() {
            continue;
        }
        let c = case
            .file_name()
            .into_string()
            .map_err(|_| refused("invalid case workspace identity"))?;
        if !valid_id(&c) {
            return Err(refused("invalid case workspace identity"));
        }
        let sources = case.path().join("sources");
        if !sources.try_exists()? {
            continue;
        }
        checked_path(&sources)?;
        for source in fs::read_dir(sources)? {
            count += 1;
            if count > 100_000 {
                return Err(refused("recovery workspace bound exceeded"));
            }
            let source = source?;
            #[cfg(target_os = "macos")]
            if source.file_name() == ".DS_Store" && source.file_type()?.is_file() {
                continue;
            }
            let id = source
                .file_name()
                .into_string()
                .map_err(|_| refused("invalid source identity"))?;
            let root = scoped_root(data_dir, &c, &id)?;
            if root.try_exists()? {
                checked_path(&root)?;
                if workflow_pending(&root)? || !unit_entries(&root)?.is_empty() {
                    invoke(&root, &c, &id, None, None)?;
                    ensure_quiescent(data_dir, &c, Some(&id))?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(all(test, any(windows, target_os = "macos")))]
#[test]
fn desktop_recovery_accepts_local_workspace_but_not_pending_conversions() {
    let temp = tempfile::tempdir().unwrap();
    let data = temp.path().canonicalize().unwrap();
    let root = scoped_root(&data, "case1", "source1").unwrap();
    fs::create_dir_all(&root).unwrap();
    #[cfg(windows)]
    {
        recover_owned_conversions(temp.path()).unwrap();
        assert!(checked_path(Path::new(r"C:relative")).is_err());
        assert!(checked_path(Path::new(r"\\server\share\cases")).is_err());
    }
    #[cfg(target_os = "macos")]
    {
        let finder = data.join("cases/.DS_Store");
        fs::create_dir(&finder).unwrap();
        assert!(recover_owned_conversions(&data).is_err());
        fs::remove_dir(&finder).unwrap();
        fs::write(finder, b"metadata").unwrap();
        fs::write(data.join("cases/case1/sources/.DS_Store"), b"metadata").unwrap();
    }
    recover_owned_conversions(&data).unwrap();
    let pending = root.join("workflow.json");
    fs::write(&pending, b"pending").unwrap();
    assert!(recover_owned_conversions(&data).is_err());
    assert_eq!(fs::read(pending).unwrap(), b"pending");
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    fn metadata(info: &fs::Metadata) -> Value {
        json!({"device":info.dev(),"inode":info.ino(),"uid":info.uid(),"mode":info.mode()&0o7777,"links":info.nlink(),"bytes":info.len(),"atimeNs":info.atime()*1_000_000_000+info.atime_nsec(),"mtimeNs":info.mtime()*1_000_000_000+info.mtime_nsec(),"ctimeNs":info.ctime()*1_000_000_000+info.ctime_nsec()})
    }
    fn fixture() -> (tempfile::TempDir, PathBuf, DataSourceRecord, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("state");
        fs::create_dir(&data).unwrap();
        let input = temp.path().join("synthetic.vmdk");
        let mut header = vec![0; 65536];
        header[..4].copy_from_slice(b"KDMV");
        header[4..8].copy_from_slice(&3u32.to_le_bytes());
        header[8..12].copy_from_slice(&0x30001u32.to_le_bytes());
        header[12..20].copy_from_slice(&2048u64.to_le_bytes());
        header[77..79].copy_from_slice(&1u16.to_le_bytes());
        fs::write(&input, header).unwrap();
        fs::set_permissions(&input, fs::Permissions::from_mode(0o600)).unwrap();
        let source = DataSourceRecord {
            id: "SOURCE".into(),
            case_id: "CASE".into(),
            name: "Synthetic".into(),
            path: input.display().to_string(),
            canonical_path: input.canonicalize().unwrap().display().to_string(),
            kind: "disk-image".into(),
            status: "ready".into(),
            file_count: 1,
            artifact_count: 0,
            technique_ids: vec![],
            error: None,
            created_at: String::new(),
            updated_at: String::new(),
        };
        let root = scoped_root(&data, "CASE", "SOURCE").unwrap();
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(root.join("units")).unwrap();
        let raw = root.join("disk.raw");
        fs::write(&raw, vec![0; 1024 * 1024]).unwrap();
        fs::set_permissions(&raw, fs::Permissions::from_mode(0o600)).unwrap();
        let value = json!({"schemaVersion":1,"profile":"standalone-streamOptimized-v1","caseId":"CASE","sourceId":"SOURCE","sourcePath":source.canonical_path,"source":metadata(&input.metadata().unwrap()),"raw":metadata(&raw.metadata().unwrap()),"sourceSha256":"a".repeat(64),"stagedSha256":"a".repeat(64),"rawSha256":"b".repeat(64),"probe":{"verified":true},"execution":{"verified":true},"nativeHeader":{"virtualBytes":1024*1024}});
        fs::write(
            root.join("manifest.json"),
            serde_json::to_vec(&value).unwrap(),
        )
        .unwrap();
        fs::set_permissions(
            root.join("manifest.json"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        (temp, data, source, root)
    }
    #[test]
    fn valid_completed_representation_reused_and_raw_used_not_original() {
        let (_temp, data, source, root) = fixture();
        let spec = resolve(&data, &source).unwrap();
        assert_eq!(spec.primary, root.join("disk.raw"));
        assert_eq!(spec.tsk_image_type, Some("raw"));
        assert!(!spec.requires_representation);
        assert_eq!(prepare(&data, &source).unwrap().primary, spec.primary);
        ensure_quiescent(&data, "CASE", None).unwrap();
    }
    #[test]
    fn replaced_raw_is_distinguished_from_original_changes() {
        let (_temp, data, source, root) = fixture();
        let raw = root.join("disk.raw");
        fs::rename(&raw, root.join("prior.raw")).unwrap();
        fs::copy(root.join("prior.raw"), &raw).unwrap();
        let err = resolve(&data, &source).err().unwrap().to_string();
        assert!(err.contains("Derived disk.raw identity"), "{err}");
    }
    #[test]
    fn verified_copy_is_bound_to_original_manifest_and_current_raw() {
        let (_tmp, data, source, root) = fixture();
        let raw = root.join("disk.raw");
        fs::rename(&raw, root.join("prior.raw")).unwrap();
        fs::copy(root.join("prior.raw"), &raw).unwrap();
        let (m, digest) = read_record(&root.join("manifest.json")).unwrap();
        let receipt = json!({"schemaVersion":1,"manifestSha256":digest,"rawSha256":m["rawSha256"],
            "sourceSha256":m["sourceSha256"],"raw":metadata(&raw.metadata().unwrap())});
        let path = root.join("verified-copy.json");
        fs::write(&path, serde_json::to_vec(&receipt).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(resolve(&data, &source).unwrap().primary, raw);
        let original = fs::read(root.join("manifest.json")).unwrap();
        fs::write(
            root.join("manifest.json"),
            [original.as_slice(), b" "].concat(),
        )
        .unwrap();
        assert!(resolve(&data, &source).is_err());
        fs::write(root.join("manifest.json"), original).unwrap();
        fs::write(&raw, vec![1; 1024 * 1024]).unwrap();
        assert!(resolve(&data, &source).is_err());
    }
    #[test]
    fn incomplete_wrong_scope_changed_raw_and_source_fail_closed() {
        let (_temp, data, mut source, root) = fixture();
        source.id = "OTHER".into();
        assert!(resolve(&data, &source).is_err());
        source.id = "SOURCE".into();
        let manifest = fs::read(root.join("manifest.json")).unwrap();
        fs::remove_file(root.join("manifest.json")).unwrap();
        assert!(resolve(&data, &source).is_err());
        fs::write(root.join("manifest.json"), manifest).unwrap();
        fs::set_permissions(
            root.join("manifest.json"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let mut value = read_manifest(&root.join("manifest.json")).unwrap();
        value["sourceId"] = json!("OTHER");
        fs::write(
            root.join("manifest.json"),
            serde_json::to_vec(&value).unwrap(),
        )
        .unwrap();
        assert!(resolve(&data, &source).is_err());
        value["sourceId"] = json!("SOURCE");
        fs::write(
            root.join("manifest.json"),
            serde_json::to_vec(&value).unwrap(),
        )
        .unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(root.join("disk.raw"))
            .unwrap()
            .set_len(512)
            .unwrap();
        assert!(resolve(&data, &source).is_err());
    }
    #[test]
    fn raw_symlink_hardlink_public_mode_and_any_pending_intent_refused() {
        let (_temp, data, source, root) = fixture();
        fs::write(root.join("units/invalid"), b"not a valid journal").unwrap();
        assert!(resolve(&data, &source).is_err());
        assert!(ensure_quiescent(&data, "CASE", None).is_err());
        fs::remove_file(root.join("units/invalid")).unwrap();
        let raw = root.join("disk.raw");
        let saved = root.join("saved");
        fs::rename(&raw, &saved).unwrap();
        std::os::unix::fs::symlink(&saved, &raw).unwrap();
        assert!(resolve(&data, &source).is_err());
        fs::remove_file(&raw).unwrap();
        fs::rename(&saved, &raw).unwrap();
        fs::hard_link(&raw, &saved).unwrap();
        assert!(resolve(&data, &source).is_err());
        fs::remove_file(saved).unwrap();
        fs::set_permissions(raw, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(resolve(&data, &source).is_err());
    }
    #[test]
    fn no_stored_path_or_case_alias_is_followed() {
        let (_temp, data, source, _root) = fixture();
        assert!(scoped_root(&data, "../CASE", "SOURCE").is_err());
        assert!(scoped_root(&data, "CASE", "SOURCE/alias").is_err());
        let mut foreign = source.clone();
        foreign.case_id = "OTHER".into();
        assert!(resolve(&data, &foreign).is_err());
    }
}
