//! Resolve worker executables beside the native GUI, not in a build checkout.
//!
//! All three supported package layouts put each worker executable *beside*
//! `martyrdom-desktop[.exe]`, not in the catalog's manifest directories. Pass
//! the executable's directory to `Config::technique_bin_dir` for installed
//! packages so the coordinator cannot fall back to checkout paths or PATH.

use std::{
    fs,
    path::{Path, PathBuf},
};

pub fn packaged_worker_root(executable: &Path) -> Result<PathBuf, &'static str> {
    let parent = executable
        .parent()
        .ok_or("native executable has no parent directory")?;
    let metadata =
        fs::symlink_metadata(parent).map_err(|_| "native executable directory is missing")?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err("native executable directory must be a real directory");
    }
    Ok(parent.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        env,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn temporary_root() -> PathBuf {
        let id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = env::temp_dir().join(format!("martyrdom-workers-{}-{id}", std::process::id()));
        fs::create_dir(&root).unwrap();
        root
    }

    #[test]
    fn package_layouts_resolve_worker_bin_directory() {
        let root = temporary_root();
        for (relative, binary) in [
            ("linux/bin", "martyrdom-desktop"),
            ("windows", "martyrdom-desktop.exe"),
            ("Martyrdom.app/Contents/MacOS", "martyrdom-desktop"),
        ] {
            let bin = root.join(relative);
            fs::create_dir_all(&bin).unwrap();
            assert_eq!(packaged_worker_root(&bin.join(binary)), Ok(bin));
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_and_non_directory_binary_directories_fail_closed() {
        let root = temporary_root();
        assert!(packaged_worker_root(&root.join("missing/martyrdom-desktop")).is_err());
        fs::write(root.join("not-directory"), b"not a directory").unwrap();
        assert!(packaged_worker_root(&root.join("not-directory/martyrdom-desktop")).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_binary_directory_is_rejected() {
        let root = temporary_root();
        fs::create_dir(root.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(root.join("elsewhere"), root.join("linked")).unwrap();
        assert!(packaged_worker_root(&root.join("linked/martyrdom-desktop")).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
