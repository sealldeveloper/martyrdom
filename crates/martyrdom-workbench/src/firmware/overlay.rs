//! Regular-file overlay and snapshot comparison for extracted firmware trees.
use super::{LIMIT, invalid};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

// Only walk trees already created by materialize inside the private import.
type Files = BTreeMap<PathBuf, String>;

fn collect(
    base: &Path,
    dir: &Path,
    files: &mut Files,
    dirs: &mut BTreeSet<PathBuf>,
) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let rel = path
            .strip_prefix(base)
            .map_err(|_| invalid("Layer entry escaped base directory"))?
            .to_owned();
        let ty = entry.file_type()?;
        if ty.is_dir() {
            dirs.insert(rel);
            collect(base, &path, files, dirs)?;
        } else if ty.is_file() {
            let mut hash = Sha256::new();
            io::copy(&mut File::open(path)?, &mut hash)?;
            files.insert(rel, format!("{:x}", hash.finalize()));
        } else {
            return Err(invalid("Unexpected special file in layer"));
        }
    }
    Ok(())
}

fn merge_trees(
    lower: &Path,
    upper: &Path,
    output: &Path,
    upper_prefix: &str,
    compare: bool,
) -> io::Result<(usize, Value)> {
    let (mut base, mut top, mut dirs) = (Files::new(), Files::new(), BTreeSet::new());
    collect(lower, lower, &mut base, &mut BTreeSet::new())?;
    collect(upper, upper, &mut top, &mut dirs)?;
    let mut hidden = BTreeSet::new();
    if !compare {
        for path in top.keys() {
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| invalid("Non-UTF-8 path in overlay"))?;
            if let Some(name) = file_name.strip_prefix(".wh.") {
                let parent = path
                    .parent()
                    .ok_or_else(|| invalid("Ambiguous whiteout marker"))?;
                if matches!(name, "" | "." | "..") || upper.join(path).metadata()?.len() != 0 {
                    return Err(invalid("Ambiguous whiteout marker"));
                }
                hidden.insert(if name == ".wh..opq" {
                    parent.to_owned()
                } else {
                    parent.join(name)
                });
            }
        }
        top.retain(|p, _| {
            !p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(".wh."))
        });
    }
    let mut changes = Vec::new();
    let mut count = 0;
    let mut bytes = 0;
    fs::create_dir(output)?;
    for path in base.keys().chain(top.keys().filter(|p| !base.contains_key(*p))) {
        let before = base.get(path);
        let replaced = top.get(path);
        let deleted = compare
            || dirs.contains(path)
            || path
                .ancestors()
                .any(|p| hidden.contains(p) || top.contains_key(p));
        let after = replaced.or(if deleted { None } else { before });
        if before != after {
            let action = if before.is_none() {
                "added"
            } else if after.is_none() {
                "deleted"
            } else {
                "changed"
            };
            changes.push(json!({
                "path": path,
                "action": action,
                "beforeSha256": before,
                "afterSha256": after
            }));
        }
        if after.is_some() {
            let src = if replaced.is_some() { upper } else { lower }.join(path);
            let dest = output.join(path);
            let meta = src.metadata()?;
            bytes += meta.len();
            count += 1;
            if count > 50000 || bytes > LIMIT {
                return Err(invalid("Merged tree exceeds import limit"));
            }
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = File::create_new(dest)?;
            io::copy(&mut File::open(src)?, &mut out)?;
            out.set_modified(meta.modified()?)?;
        }
    }
    if count == 0 {
        return Err(invalid("Result contains no regular files"));
    }
    Ok((
        count,
        json!({
            "mode": if compare { "snapshot" } else { "overlay" },
            "upperPrefix": upper_prefix,
            "changes": changes,
            "scope": "Regular file content only. No device whiteouts, links or opaque xattrs."
        }),
    ))
}

/// Merge `factory` and `second` subdirectories inside `folder` into `folder/rootfs`.
/// Matches the exact signature used by Martyrdom Desktop.
pub fn merge(folder: &Path, compare: bool) -> io::Result<(usize, Value)> {
    let factory = folder.join("factory");
    let second = folder.join("second");
    let root = folder.join("rootfs");
    let prefix = if compare {
        ""
    } else {
        ["overlay/upper", "upper"]
            .into_iter()
            .find(|p| second.join(p).is_dir())
            .unwrap_or("")
    };
    let upper = second.join(prefix);
    merge_trees(&factory, &upper, &root, prefix, compare)
}

/// Merge explicit `lower` and `upper` trees into a fresh `output` directory.
pub fn merge_layers(
    lower: &Path,
    upper: &Path,
    output: &Path,
    compare: bool,
) -> Result<(usize, Value), String> {
    let prefix = if compare {
        ""
    } else {
        ["overlay/upper", "upper"]
            .into_iter()
            .find(|p| upper.join(p).is_dir())
            .unwrap_or("")
    };
    let resolved_upper = upper.join(prefix);
    merge_trees(lower, &resolved_upper, output, prefix, compare).map_err(|e| e.to_string())
}
