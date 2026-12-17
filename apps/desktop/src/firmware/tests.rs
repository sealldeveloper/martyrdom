use super::*;
use sha2::{Digest, Sha256};
use std::{fs, process::Command};

fn scan(path: &Path) -> io::Result<FirmwareScan> {
    scan_image(path).map_err(io::Error::other)
}

fn extract(
    image: &FirmwareScan,
    index: usize,
    parent: &Path,
    original: &str,
    second: Option<usize>,
    compare: bool,
) -> io::Result<PreparedFirmware> {
    extract_scan(image, index, parent, original, second, compare).map_err(io::Error::other)
}

#[test]
fn overlay_whiteouts_and_independent_snapshots() -> io::Result<()> {
    for compare in [false, true] {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        let top = dir.join(if compare { "second" } else { "second/upper" });
        fs::create_dir_all(top.join("cache"))?;
        fs::create_dir_all(dir.join("factory/cache"))?;
        for p in ["keep", "remove", "change", "cache/old"] {
            fs::write(dir.join("factory").join(p), b"old")?;
        }
        fs::write(top.join("change"), b"new")?;
        if !compare {
            fs::write(top.join(".wh.remove"), b"")?;
            fs::write(top.join("cache/.wh..wh..opq"), b"")?;
        }
        let (_, report) = overlay::merge(dir, compare)?;
        assert_eq!(dir.join("rootfs/keep").exists(), !compare);
        assert!(!dir.join("rootfs/cache/old").exists());
        assert!(!dir.join("rootfs/remove").exists());
        assert_eq!(fs::read(dir.join("rootfs/change"))?, b"new");
        assert_eq!(
            report["changes"].as_array().unwrap().len(),
            if compare { 4 } else { 3 }
        );
        fs::write(dir.join("rootfs/change"), b"modified")?;
        assert_eq!(fs::read(top.join("change"))?, b"new");
        assert_eq!(fs::read(dir.join("factory/change"))?, b"old");
    }
    Ok(())
}

#[test]
#[ignore = "requires mkfs tools, 7z and configured flash readers"]
fn filesystem_readers() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    fs::create_dir(dir.join("base"))?;
    fs::write(dir.join("base/probe.txt"), b"fixture")?;
    for (kind, cmd) in [
        ("UBIFS", "mkfs.ubifs -r base -m 2048 -e 126976 -c 32 -o UBIFS"),
        ("CramFS", "mkfs.cramfs base CramFS"),
        ("Ext", "truncate -s 8M Ext && mkfs.ext4 -q -d base Ext"),
        ("FAT", "mkfs.fat -C FAT 2048 && mcopy -i FAT base/probe.txt ::probe.txt"),
    ] {
        assert!(
            Command::new("sh")
                .args(["-c", cmd])
                .current_dir(dir)
                .status()?
                .success()
        );
        let image = scan(&dir.join(kind))?;
        assert_eq!(image.roots()[0].2, kind);
        let out = extract(&image, 0, dir, kind, None, false)
            .unwrap_or_else(|e| panic!("{kind}: {e}"));
        assert_eq!(
            fs::read(out.folder.path().join("rootfs/probe.txt"))?,
            b"fixture"
        );
    }
    Ok(())
}

#[test]
fn inventory_scopes_identity_and_records_elf() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("rootfs");
    fs::create_dir_all(root.join("etc/cron.d"))?;
    fs::write(
        root.join("etc/device_info"),
        "DEVICE_MANUFACTURER='Test'\nPASSWORD=hidden\n",
    )?;
    fs::write(root.join("etc/cron.d/sample"), "hidden")?;
    let mut elf = [0u8; 52];
    elf[..7].copy_from_slice(b"\x7fELF\x01\x02\x01");
    elf[19] = 8;
    fs::write(root.join("sample"), elf)?;
    let info = inventory::inspect(temp.path())?;
    assert_eq!(
        info["claims"]["etc/device_info"]["DEVICE_MANUFACTURER"],
        "Test"
    );
    assert_eq!(info["elfCounts"]["MIPS ELF32 BE OSABI 0"], 1);
    let listing = fs::read_to_string(temp.path().join("inventory.jsonl"))?;
    assert!(listing.contains("scheduled task configuration"));
    assert!(listing.contains(&format!("{:x}", Sha256::digest(elf))));
    assert!(!listing.contains("hidden") && !info.to_string().contains("hidden"));
    Ok(())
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
    assert!(
        Command::new("mksquashfs")
            .current_dir(dir)
            .args([
                "base",
                "base.sqfs",
                "-processors",
                "1",
                "-quiet",
                "-no-progress",
                "-comp",
                "xz",
            ])
            .status()?
            .success()
    );
    assert!(
        Command::new("mkfs.jffs2")
            .current_dir(dir)
            .args(["-r", "upper", "-o", "overlay.bin"])
            .status()?
            .success()
    );
    let mut dump = vec![0; 4096];
    dump.extend(fs::read(dir.join("base.sqfs"))?);
    let overlay_offset = dump.len() as u64;
    dump.extend(fs::read(dir.join("overlay.bin"))?);
    let path = dir.join("flash.bin");
    fs::write(&path, &dump)?;
    let image = scan(&path)?;
    assert_eq!(image.roots().len(), 2);
    assert_eq!(image.roots()[0].0, 4096);
    assert_eq!(image.roots()[1].0, overlay_offset);
    assert_eq!(image.roots()[1].2, "JFFS2");
    assert_eq!(fs::read(&path)?, dump);
    // Changing the original must never silently change the selected snapshot.
    fs::write(&path, b"replacement")?;
    let out = extract(&image, 0, dir, path.to_str().unwrap(), None, false)?;
    assert_eq!((out.files, out.skipped), (1, 1));
    let tree = out.folder.path().join("rootfs");
    assert_eq!(fs::read(tree.join("etc/openwrt_release"))?, release);
    assert!(!tree.join("tmp").is_symlink());
    assert!(!tree.join("overlay-only").exists());
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(out.folder.path().join("firmware.json"))?)?;
    assert_eq!(manifest["sha256"], format!("{:x}", Sha256::digest(&dump)));
    assert_eq!(manifest["offset"], 4096);
    assert!(scan(&path)?.roots().is_empty());
    let merged = extract(&image, 0, dir, "flash", Some(1), false)?;
    assert_eq!(merged.files, 2);
    assert_eq!(
        fs::read(merged.folder.path().join("rootfs/overlay-only"))?,
        b"separate layer"
    );
    assert!(!merged.folder.path().join("factory/overlay-only").exists());
    Ok(())
}

#[test]
#[ignore = "requires local HatLab 2021 fixtures and Linux sandbox tools"]
fn hatlab_images() -> io::Result<()> {
    let dir = PathBuf::from(std::env::var_os("MARTYRDOM_HATLAB_DIR").unwrap());
    let temp = tempfile::tempdir()?;
    let combined = temp.path().join("combined.bin");
    let mut bytes = vec![0; 123];
    let cases = [
        (
            "tinyhttpd",
            "be36fefbeeba32b3e732a3c48c592cbb021f85ccc9850fdf07d28a5ab3088eb1",
            39574,
            7,
            "www/index.html",
            221,
        ),
        (
            "diagnosis",
            "137bc4325ab4a70b9b36023ca763bcfe8a7068f40ca2d0cf4257feaddbf7044e",
            480114,
            4,
            "config.ini",
            24,
        ),
        (
            "XHLink",
            "f0e2b3be82eaf2ca91cfc1adc6615961398c1ea74f7808163698d99a563a7352",
            435748,
            4,
            "busybox",
            781276,
        ),
    ];
    for (name, digest, size, count, sample, length) in cases {
        let path = dir.join(format!("{name}.hsqs"));
        let data = fs::read(&path)?;
        assert_eq!(format!("{:x}", Sha256::digest(&data)), digest);
        let image = scan(&path)?;
        assert_eq!(image.roots(), [(0, size, "SquashFS 4")]);
        let out = extract(&image, 0, temp.path(), name, None, false)?;
        assert_eq!(out.files, count);
        assert_eq!(
            out.folder
                .path()
                .join("rootfs")
                .join(sample)
                .metadata()?
                .len(),
            length
        );
        bytes.extend(data);
    }
    fs::write(&combined, bytes)?;
    let image = scan(&combined)?;
    assert_eq!(
        image.roots(),
        [
            (123, 39574, "SquashFS 4"),
            (41083, 480114, "SquashFS 4"),
            (524411, 435748, "SquashFS 4")
        ]
    );
    for (i, (_, _, _, count, sample, length)) in cases.iter().enumerate() {
        let out = extract(&image, i, temp.path(), "combined.bin", None, false)?;
        assert_eq!(out.files, *count);
        assert_eq!(
            out.folder
                .path()
                .join("rootfs")
                .join(sample)
                .metadata()?
                .len(),
            *length
        );
    }
    Ok(())
}
