use super::*;
use std::collections::{BTreeMap, BTreeSet};
use serde_json::{Value, json};

// Only walk trees already created by materialize inside the private import.
type Files = BTreeMap<PathBuf, String>;
fn collect(base: &Path, dir: &Path, files: &mut Files, dirs: &mut BTreeSet<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let rel = path.strip_prefix(base).unwrap().to_owned();
        let ty = entry.file_type()?;
        if ty.is_dir() {
            dirs.insert(rel);
            collect(base, &path, files, dirs)?;
        } else if ty.is_file() {
            let mut hash = Sha256::new();
            io::copy(&mut File::open(path)?, &mut hash)?;
            files.insert(rel, format!("{:x}", hash.finalize()));
        } else { return Err(invalid("Unexpected special file in layer")); }
    }
    Ok(())
}

pub(super) fn merge(folder: &Path, compare: bool) -> io::Result<(usize, Value)> {
    let factory = folder.join("factory");
    let second = folder.join("second");
    let root = folder.join("rootfs");
    let prefix = if compare { "" } else {
        ["overlay/upper", "upper"].into_iter().find(|p| second.join(p).is_dir()).unwrap_or("")
    };
    let upper = second.join(prefix);
    let (mut base, mut top, mut dirs) = (Files::new(), Files::new(), BTreeSet::new());
    collect(&factory, &factory, &mut base, &mut BTreeSet::new())?;
    collect(&upper, &upper, &mut top, &mut dirs)?;
    let mut hidden = BTreeSet::new();
    if !compare {
        for path in top.keys() {
            if let Some(name) = path.file_name().unwrap().to_str().unwrap().strip_prefix(".wh.") {
                let parent = path.parent().unwrap();
                if matches!(name, "" | "." | "..") || upper.join(path).metadata()?.len() != 0 {
                    return Err(invalid("Ambiguous whiteout marker"));
                }
                hidden.insert(if name == ".wh..opq" { parent.to_owned() } else { parent.join(name) });
            }
        }
        top.retain(|p,_| !p.file_name().unwrap().to_str().unwrap().starts_with(".wh."));
    }
    let mut changes = Vec::new();
    let mut count = 0;
    let mut bytes = 0;
    fs::create_dir(&root)?;
    for path in base.keys().chain(top.keys().filter(|p| !base.contains_key(*p))) {
        let before = base.get(path);
        let replaced = top.get(path);
        let deleted = compare || dirs.contains(path) || path.ancestors().any(|p| hidden.contains(p) || top.contains_key(p));
        let after = replaced.or(if deleted { None } else { before });
        if before != after {
            let action = if before.is_none() { "added" } else if after.is_none() { "deleted" } else { "changed" };
            changes.push(json!({"path":path,"action":action,"beforeSha256":before,"afterSha256":after}));
        }
        if after.is_some() {
            let src = if replaced.is_some() { &upper } else { &factory }.join(path);
            let dest = root.join(path);
            let meta = src.metadata()?;
            bytes += meta.len();
            count += 1;
            if count > 50000 || bytes > LIMIT { return Err(invalid("Merged tree exceeds import limit")); }
            fs::create_dir_all(dest.parent().unwrap())?;
            let mut out = File::create_new(dest)?;
            io::copy(&mut File::open(src)?, &mut out)?;
            out.set_modified(meta.modified()?)?;
        }
    }
    if count == 0 { return Err(invalid("Result contains no regular files")); }
    Ok((count, json!({"mode":if compare {"snapshot"} else {"overlay"},"upperPrefix":prefix,"changes":changes,
        "scope":"Regular file content only. No device whiteouts, links or opaque xattrs."})))
}
