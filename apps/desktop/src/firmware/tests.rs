use super::*;
use std::os::unix::fs::PermissionsExt;

#[test]
fn rejects_unsafe_names_and_inconsistent_payloads() {
    for record in ["../outside R 1 644 0 0 1 0 0", "/outside R 1 644 0 0 1 0 0", "bad R 1 644 0 0 1 9 0", "bad R 1 644 0 0 2 0 0", "dir S 1 777 0 0 ..\ndir/outside R 1 644 0 0 1 0 0"] {
        let temp = tempfile::tempdir().unwrap();
        let data = format!("/ D 1 755 0 0\n{record}\n#\n# START OF DATA - DO NOT MODIFY\n#\nx");
        assert!(materialize(data.as_bytes(), &temp.path().join("tree")).is_err());
        assert!(!temp.path().join("outside").exists());
    }
}

#[test]
fn regular_files_only() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("tree");
    let data = b"/ D 1 755 0 0\netc D 1 755 0 0\netc/a\\ b R 42 755 0 0 1 0 0\nlink S 1 777 0 0 /tmp\n#\n# START OF DATA - DO NOT MODIFY\n#\nx";
    assert_eq!(materialize(data, &root).unwrap(), (1,1));
    assert!(!root.join("link").exists());
    assert_eq!(fs::read(root.join("etc/a b")).unwrap(), b"x");
    let meta = root.join("etc/a b").metadata().unwrap();
    assert_eq!(meta.permissions().mode() & 0o111, 0);
    assert_eq!(meta.modified().unwrap(), UNIX_EPOCH + Duration::from_secs(42));
}

#[test]
#[ignore = "requires mksquashfs, mkfs.jffs2 and Linux sandbox tools"]
fn openwrt_flash_layout() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let root = dir.join("base");
    fs::create_dir_all(root.join("etc"))?;
    let release = include_bytes!("../../../../techniques/openwrt-config/fixtures/openwrt_release");
    fs::write(root.join("etc/openwrt_release"), release)?;
    std::os::unix::fs::symlink("/tmp", root.join("tmp"))?;
    let overlay = dir.join("upper");
    fs::create_dir(&overlay)?;
    fs::write(overlay.join("overlay-only"), b"separate layer")?;
    assert!(Command::new("mksquashfs").current_dir(dir)
        .args(["base", "base.sqfs", "-processors", "1", "-quiet", "-no-progress", "-comp", "xz"])
        .status()?.success());
    assert!(Command::new("mkfs.jffs2").current_dir(dir)
        .args(["-r", "upper", "-o", "overlay.bin"]).status()?.success());
    let mut dump = vec![0; 4096];
    dump.extend(fs::read(dir.join("base.sqfs"))?);
    let overlay_offset = dump.len() as u64;
    dump.extend(fs::read(dir.join("overlay.bin"))?);
    let path = dir.join("flash.bin");
    fs::write(&path, &dump)?;
    let image = scan(&path)?;
    assert_eq!(image.roots.len(), 1);
    assert_eq!(image.roots[0].0, 4096);
    assert!(image.other.contains(&(overlay_offset, "jffs2")));
    assert_eq!(fs::read(&path)?, dump);
    // Changing the original must never silently change the selected snapshot.
    fs::write(&path, b"replacement")?;
    let out = extract(&image, 0, dir, path.to_str().unwrap())?;
    assert_eq!((out.files, out.skipped), (1, 1));
    let tree = out.folder.path().join("rootfs");
    assert_eq!(fs::read(tree.join("etc/openwrt_release"))?, release);
    assert!(!tree.join("tmp").is_symlink());
    assert!(!tree.join("overlay-only").exists());
    let manifest: serde_json::Value = serde_json::from_slice(&fs::read(out.folder.path().join("firmware.json"))?)?;
    assert_eq!(manifest["sha256"], format!("{:x}", Sha256::digest(&dump)));
    assert_eq!(manifest["offset"], 4096);
    assert!(scan(&path)?.roots.is_empty());
    Ok(())
}

#[test]
#[ignore = "requires local HatLab 2021 fixtures and Linux sandbox tools"]
fn hatlab_images() -> io::Result<()> {
    let dir = PathBuf::from(std::env::var_os("MARTYRDOM_HATLAB_DIR").unwrap());
    let temp = tempfile::tempdir()?;
    let combined = temp.path().join("combined.bin");
    let mut bytes = vec![0;123];
    let cases = [
        ("tinyhttpd", "be36fefbeeba32b3e732a3c48c592cbb021f85ccc9850fdf07d28a5ab3088eb1", 39574, 7, "www/index.html", 221),
        ("diagnosis", "137bc4325ab4a70b9b36023ca763bcfe8a7068f40ca2d0cf4257feaddbf7044e", 480114, 4, "config.ini", 24),
        ("XHLink", "f0e2b3be82eaf2ca91cfc1adc6615961398c1ea74f7808163698d99a563a7352", 435748, 4, "busybox", 781276),
    ];
    for (name, digest, size, count, sample, length) in cases {
        let path = dir.join(format!("{name}.hsqs"));
        let data = fs::read(&path)?;
        assert_eq!(format!("{:x}",Sha256::digest(&data)), digest);
        let image = scan(&path)?;
        assert_eq!(image.roots, [(0,size)]);
        let out = extract(&image,0,temp.path(), name)?;
        assert_eq!(out.files, count);
        assert_eq!(out.folder.path().join("rootfs").join(sample).metadata()?.len(), length);
        bytes.extend(data);
    }
    fs::write(&combined, bytes)?;
    let image = scan(&combined)?;
    assert_eq!(image.roots, [(123,39574),(41083,480114),(524411,435748)]);
    for (i, (_,_,_,count,sample,length)) in cases.iter().enumerate() {
        let out = extract(&image,i,temp.path(), "combined.bin")?;
        assert_eq!(out.files, *count);
        assert_eq!(out.folder.path().join("rootfs").join(sample).metadata()?.len(), *length);
    }
    Ok(())
}
