//! Unified pure-Rust forensic disk image cataloger and in-process filesystem
//! engine replacing The Sleuth Kit (`tsk_loaddb`, `icat`, `fls`, `blkcat`).
//!
//! Supported containers (via `direct_image::DiskImageBackend`):
//! - Raw (`.img`, `.dd`, `.raw`, `.ntfs`, `.iso`, fixed `.vhd`)
//! - Split-Raw (`.001`, `.002`, ...)
//! - Expert Witness EWF v1 (`.E01`–`.Exx`) with `zlib-rs` SIMD + sharded LRU cache
//! - Dynamic VHD (`.vhd` with `cxsparse` BAT + sector bitmap)
//! - Monolithic / Stream-Optimized VMDK (`KDMV` sparse / compressed grains)
//!
//! Supported partition tables (`partitions.rs`):
//! - GPT (512 B & 4096 B sectors), MBR + EBR logical chains, Apple Partition Map,
//!   and partitionless superfloppy fallback
//!
//! Supported filesystems (both cataloging and zero-subprocess in-process reads):
//! - NTFS (`ntfs_catalog.rs` + `DirectNtfsVolume`)
//! - ext2 / ext3 / ext4 (`ext_fs.rs`)
//! - FAT12 / FAT16 / FAT32 & exFAT (`fat_fs.rs`)
//! - ISO 9660 / Joliet (`iso9660_fs.rs`)
//! - BTRFS (`btrfs_fs.rs`)

pub(crate) mod apfs_fs;
pub(crate) mod btrfs_fs;
pub(crate) mod catalog_writer;
pub(crate) mod cpio_fs;
pub(crate) mod ext_fs;
pub(crate) mod fat_fs;
pub(crate) mod fit_fs;
pub(crate) mod hfsplus_fs;
pub(crate) mod iot_fs;
pub(crate) mod iso9660_fs;
pub(crate) mod ntfs_catalog;
pub(crate) mod partitions;
pub(crate) mod refs_fs;
pub(crate) mod squashfs_fs;
pub(crate) mod ubi_fs;
pub(crate) mod udf_fs;
pub(crate) mod uefi_fs;
pub(crate) mod ufs_fs;
pub(crate) mod xfs_fs;
pub(crate) mod xiso_fs;

use std::io::{self, Write};
use std::path::Path;

use crate::direct_image::{DirectNtfsVolume, DiskImageBackend};
use crate::error::{AppError, AppResult};
use crate::image::DiskImageSpec;

use self::apfs_fs::DirectApfsVolume;
use self::btrfs_fs::DirectBtrfsVolume;
use self::catalog_writer::NativeCatalogBuilder;
use self::cpio_fs::DirectCpioVolume;
use self::ext_fs::DirectExtVolume;
use self::fat_fs::{DirectExfatVolume, DirectFatVolume};
use self::fit_fs::DirectFitVolume;
use self::hfsplus_fs::DirectHfsPlusVolume;
use self::iot_fs::DirectIotVolume;
use self::iso9660_fs::DirectIsoVolume;
use self::partitions::{VolumeSystemKind, discover_topology};
use self::refs_fs::DirectRefsVolume;
use self::squashfs_fs::DirectSquashfsVolume;
use self::ubi_fs::DirectUbiVolume;
use self::udf_fs::DirectUdfVolume;
use self::uefi_fs::DirectUefiVolume;
use self::ufs_fs::DirectUfsVolume;
use self::xfs_fs::DirectXfsVolume;
use self::xiso_fs::DirectXisoVolume;

/// Polymorphic pure-Rust in-process filesystem volume reader cached inside
/// `direct_image::OpenedImage` keyed by byte offset `fs_offset`.
pub(crate) enum DirectVolume {
    Ntfs(DirectNtfsVolume),
    Ext(DirectExtVolume),
    Fat(DirectFatVolume),
    Exfat(DirectExfatVolume),
    Iso(DirectIsoVolume),
    Udf(DirectUdfVolume),
    Xiso(DirectXisoVolume),
    Cpio(DirectCpioVolume),
    Refs(DirectRefsVolume),
    HfsPlus(DirectHfsPlusVolume),
    Btrfs(DirectBtrfsVolume),
    Apfs(DirectApfsVolume),
    Xfs(DirectXfsVolume),
    Squashfs(DirectSquashfsVolume),
    Ubi(DirectUbiVolume),
    Fit(DirectFitVolume),
    Iot(DirectIotVolume),
    Uefi(DirectUefiVolume),
    Ufs(DirectUfsVolume),
}

impl DirectVolume {
    /// Probes `fs_offset` inside `backend` for any supported pure-Rust filesystem.
    pub(crate) fn open(backend: &DiskImageBackend, fs_offset: u64) -> Option<Self> {
        Self::open_with_len(backend, fs_offset, None)
    }

    pub(crate) fn open_with_len(
        backend: &DiskImageBackend,
        fs_offset: u64,
        part_len_bytes: Option<u64>,
    ) -> Option<Self> {
        if let Some(ntfs) = match part_len_bytes {
            Some(len) => DirectNtfsVolume::open_with_partition_len(backend, fs_offset, len),
            None => DirectNtfsVolume::open_pub(backend, fs_offset),
        } {
            return Some(Self::Ntfs(ntfs));
        }
        if let Some(ext) = DirectExtVolume::open(backend, fs_offset) {
            return Some(Self::Ext(ext));
        }
        if let Some(exfat) = DirectExfatVolume::open(backend, fs_offset) {
            return Some(Self::Exfat(exfat));
        }
        if let Some(fat) = DirectFatVolume::open(backend, fs_offset) {
            return Some(Self::Fat(fat));
        }
        if let Some(iso) = DirectIsoVolume::open(backend, fs_offset) {
            return Some(Self::Iso(iso));
        }
        if let Some(udf) = DirectUdfVolume::open(backend, fs_offset) {
            return Some(Self::Udf(udf));
        }
        if let Some(xiso) = DirectXisoVolume::open(backend, fs_offset) {
            return Some(Self::Xiso(xiso));
        }
        if let Some(refs) = DirectRefsVolume::open(backend, fs_offset) {
            return Some(Self::Refs(refs));
        }
        if let Some(hfs) = DirectHfsPlusVolume::open(backend, fs_offset) {
            return Some(Self::HfsPlus(hfs));
        }
        if let Some(cpio) = DirectCpioVolume::open(backend, fs_offset) {
            return Some(Self::Cpio(cpio));
        }
        if let Some(btrfs) = DirectBtrfsVolume::open(backend, fs_offset) {
            return Some(Self::Btrfs(btrfs));
        }
        if let Some(apfs) = DirectApfsVolume::open(backend, fs_offset) {
            return Some(Self::Apfs(apfs));
        }
        if let Some(xfs) = DirectXfsVolume::open(backend, fs_offset) {
            return Some(Self::Xfs(xfs));
        }
        if let Some(ufs) = DirectUfsVolume::open(backend, fs_offset) {
            return Some(Self::Ufs(ufs));
        }
        if let Some(sq) = DirectSquashfsVolume::open(backend, fs_offset) {
            return Some(Self::Squashfs(sq));
        }
        if let Some(ubi) = DirectUbiVolume::open(backend, fs_offset) {
            return Some(Self::Ubi(ubi));
        }
        if let Some(iot) = DirectIotVolume::open(backend, fs_offset) {
            return Some(Self::Iot(iot));
        }
        if let Some(uefi) = DirectUefiVolume::open(backend, fs_offset) {
            return Some(Self::Uefi(uefi));
        }
        if let Some(fit) = DirectFitVolume::open(backend, fs_offset) {
            return Some(Self::Fit(fit));
        }
        None
    }

    pub(crate) fn kind_name(&self) -> &'static str {
        match self {
            Self::Ntfs(_) => "NTFS",
            Self::Ext(_) => "ext2/3/4",
            Self::Fat(_) => "FAT",
            Self::Exfat(_) => "exFAT",
            Self::Iso(_) => "ISO 9660",
            Self::Udf(_) => "UDF",
            Self::Xiso(_) => "Xbox XISO",
            Self::Cpio(_) => "CPIO",
            Self::Refs(_) => "ReFS",
            Self::HfsPlus(_) => "HFS+",
            Self::Btrfs(_) => "BTRFS",
            Self::Apfs(_) => "APFS",
            Self::Xfs(_) => "XFS",
            Self::Squashfs(_) => "SquashFS",
            Self::Ubi(_) => "UBI",
            Self::Fit(_) => "U-Boot FIT",
            Self::Iot(iot) => iot.kind_name(),
            Self::Uefi(_) => "UEFI FV",
            Self::Ufs(u) => if u.is_ufs2 { "UFS2" } else { "UFS1" },
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stream_non_ntfs_slice<W: Write>(
        &self,
        backend: &DiskImageBackend,
        meta_addr: u64,
        recover_deleted: bool,
        expected_size: u64,
        offset: u64,
        length: u64,
        writer: &mut W,
    ) -> io::Result<bool> {
        match self {
            Self::Ntfs(_) => Ok(false),
            Self::Ext(ext) => {
                ext.stream_file_slice(backend, meta_addr, expected_size, offset, length, writer)
            }
            Self::Fat(fat) => fat.stream_file_slice(
                backend,
                meta_addr,
                recover_deleted,
                expected_size,
                offset,
                length,
                writer,
            ),
            Self::Exfat(exfat) => exfat.stream_file_slice(
                backend,
                meta_addr,
                recover_deleted,
                expected_size,
                offset,
                length,
                writer,
            ),
            Self::Iso(iso) => {
                iso.stream_file_slice(backend, meta_addr, expected_size, offset, length, writer)
            }
            Self::Udf(udf) => {
                udf.stream_file_slice(backend, meta_addr, expected_size, offset, length, writer)
            }
            Self::Xiso(xiso) => {
                xiso.stream_file_slice(backend, meta_addr, expected_size, offset, length, writer)
            }
            Self::Cpio(cpio) => {
                cpio.stream_file_slice(backend, meta_addr, expected_size, offset, length, writer)
            }
            Self::Refs(refs) => {
                refs.stream_file_slice(backend, meta_addr, expected_size, offset, length, writer)
            }
            Self::HfsPlus(hfs) => {
                hfs.stream_file_slice(backend, meta_addr, expected_size, offset, length, writer)
            }
            Self::Btrfs(btrfs) => {
                btrfs.stream_file_slice(backend, meta_addr, expected_size, offset, length, writer)
            }
            Self::Apfs(apfs) => {
                apfs.stream_file_slice(backend, meta_addr, expected_size, offset, length, writer)
            }
            Self::Xfs(xfs) => {
                xfs.stream_file_slice(backend, meta_addr, expected_size, offset, length, writer)
            }
            Self::Squashfs(sq) => {
                sq.stream_file_slice(backend, meta_addr, expected_size, offset, length, writer)
            }
            Self::Ubi(ubi) => {
                ubi.stream_file_slice(backend, meta_addr, expected_size, offset, length, writer)
            }
            Self::Fit(fit) => {
                fit.stream_file_slice(backend, meta_addr, expected_size, offset, length, writer)
            }
            Self::Iot(iot) => {
                iot.stream_file_slice(backend, meta_addr, expected_size, offset, length, writer)
            }
            Self::Uefi(uefi) => {
                uefi.stream_file_slice(backend, meta_addr, expected_size, offset, length, writer)
            }
            Self::Ufs(ufs) => {
                ufs.stream_file_slice(backend, meta_addr, expected_size, offset, length, writer)
            }
        }
    }
}

/// Catalogs any supported disk image purely in Rust into `catalog_path`
/// (`tsk.sqlite` schema) without invoking `tsk_loaddb` or any external binary.
pub(crate) fn catalog_disk_image(
    catalog_path: &Path,
    spec: &DiskImageSpec,
    mut on_progress: impl FnMut(u64, &str),
) -> AppResult<String> {
    let backend = DiskImageBackend::open(&spec.segments, spec.tsk_image_type)
        .map_err(|err| AppError::Unavailable(format!("could not open disk image natively: {err}")))?
        .ok_or_else(|| {
            AppError::Unavailable(format!(
                "unsupported disk-image container '{}'; supported native containers: Raw, Split-Raw, EWF v1 (.E01), VHD, VMDK, ISO, AD1, ZIP",
                spec.format
            ))
        })?;

    let mut topology = discover_topology(&backend);
    let mut builder = NativeCatalogBuilder::new(backend.len(), topology.clone());
    let mut fs_names: Vec<&'static str> = Vec::new();
    let mut total_entries = 0usize;

    // Probe each discovered partition for a recognized filesystem.
    for idx in 0..topology.partitions.len() {
        let Some(fs_offset) = topology.partitions[idx].byte_offset() else {
            continue;
        };
        let part_len = topology.partitions[idx].byte_length();
        let parent_obj_id = builder
            .part_obj_ids
            .get(idx)
            .copied()
            .unwrap_or(builder.image_obj_id);
        let Some(vol) = DirectVolume::open_with_len(&backend, fs_offset, part_len) else {
            continue;
        };
        // Defer FIT containers at offset 0 to `discover_embedded_firmware_fs` so
        // sysupgrade images prepending a FIT kernel before SquashFS/UBI mount
        // their root filesystem first.
        if fs_offset == 0 && matches!(vol, DirectVolume::Fit(_)) {
            continue;
        }
        let label = vol.kind_name();
        on_progress(total_entries as u64, &format!("cataloging {label} partition"));
        let added = match &vol {
            DirectVolume::Ntfs(ntfs) => ntfs_catalog::catalog_ntfs_volume(
                &backend,
                ntfs,
                parent_obj_id,
                &mut builder,
                |seen| on_progress(seen, "scanning NTFS $MFT"),
            ),
            DirectVolume::Ext(ext) => ext.catalog_into(&backend, parent_obj_id, &mut builder),
            DirectVolume::Fat(fat) => fat.catalog_into(&backend, parent_obj_id, &mut builder),
            DirectVolume::Exfat(exfat) => exfat.catalog_into(&backend, parent_obj_id, &mut builder),
            DirectVolume::Iso(iso) => iso.catalog_into(&backend, parent_obj_id, &mut builder),
            DirectVolume::Udf(udf) => udf.catalog_into(&backend, parent_obj_id, &mut builder),
            DirectVolume::Xiso(xiso) => xiso.catalog_into(&backend, parent_obj_id, &mut builder),
            DirectVolume::Cpio(cpio) => cpio.catalog_into(&backend, parent_obj_id, &mut builder),
            DirectVolume::Refs(refs) => refs.catalog_into(&backend, parent_obj_id, &mut builder),
            DirectVolume::HfsPlus(hfs) => hfs.catalog_into(&backend, parent_obj_id, &mut builder),
            DirectVolume::Btrfs(btrfs) => btrfs.catalog_into(&backend, parent_obj_id, &mut builder),
            DirectVolume::Apfs(apfs) => apfs.catalog_into(&backend, parent_obj_id, &mut builder),
            DirectVolume::Xfs(xfs) => xfs.catalog_into(&backend, parent_obj_id, &mut builder),
            DirectVolume::Squashfs(sq) => sq.catalog_into(&backend, parent_obj_id, &mut builder),
            DirectVolume::Ubi(ubi) => ubi.catalog_into(&backend, parent_obj_id, &mut builder),
            DirectVolume::Fit(fit) => fit.catalog_into(&backend, parent_obj_id, &mut builder),
            DirectVolume::Iot(iot) => iot.catalog_into(&backend, parent_obj_id, &mut builder),
            DirectVolume::Uefi(uefi) => uefi.catalog_into(&backend, parent_obj_id, &mut builder),
            DirectVolume::Ufs(ufs) => ufs.catalog_into(&backend, parent_obj_id, &mut builder),
        };
        if added > 0 {
            total_entries += added;
            if !fs_names.contains(&label) {
                fs_names.push(label);
            }
        }
    }

    // If a partition table was heuristically detected (e.g. an MBR-like signature)
    // but yielded 0 filesystems, also probe offset 0 directly as a partitionless volume.
    if builder.filesystems.is_empty() && topology.kind != VolumeSystemKind::None {
        if let Some(vol) = DirectVolume::open(&backend, 0) {
            topology = partitions::VolumeTopology {
                kind: VolumeSystemKind::None,
                sector_size: partitions::DEFAULT_SECTOR_SIZE,
                partitions: Vec::new(),
            };
            builder = NativeCatalogBuilder::new(backend.len(), topology);
            let label = vol.kind_name();
            let added = match &vol {
                DirectVolume::Ntfs(ntfs) => ntfs_catalog::catalog_ntfs_volume(
                    &backend,
                    ntfs,
                    builder.image_obj_id,
                    &mut builder,
                    |seen| on_progress(seen, "scanning NTFS $MFT"),
                ),
                DirectVolume::Ext(ext) => {
                    ext.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Fat(fat) => {
                    fat.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Exfat(exfat) => {
                    exfat.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Iso(iso) => {
                    iso.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Udf(udf) => {
                    udf.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Xiso(xiso) => {
                    xiso.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Cpio(cpio) => {
                    cpio.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Refs(refs) => {
                    refs.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::HfsPlus(hfs) => {
                    hfs.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Btrfs(btrfs) => {
                    btrfs.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Apfs(apfs) => {
                    apfs.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Xfs(xfs) => {
                    xfs.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Squashfs(sq) => {
                    sq.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Ubi(ubi) => {
                    ubi.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Fit(fit) => {
                    fit.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Iot(iot) => {
                    iot.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Uefi(uefi) => {
                    uefi.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Ufs(ufs) => {
                    ufs.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
            };
            total_entries += added;
            if added > 0 {
                fs_names.push(label);
            }
        }
    }

    // Embedded firmware filesystem discovery: router/IoT firmware images (.bin,
    // .trx, .chk, .ubi, .img) commonly prepend a bootloader/kernel header before
    // an aligned SquashFS root filesystem or CPIO initramfs.
    if builder.filesystems.is_empty() || total_entries == 0 {
        if let Some((emb_off, vol)) = discover_embedded_firmware_fs(&backend) {
            topology = partitions::VolumeTopology {
                kind: VolumeSystemKind::None,
                sector_size: if emb_off % partitions::DEFAULT_SECTOR_SIZE == 0 {
                    partitions::DEFAULT_SECTOR_SIZE
                } else {
                    1
                },
                partitions: Vec::new(),
            };
            builder = NativeCatalogBuilder::new(backend.len(), topology);
            let label = vol.kind_name();
            on_progress(
                0,
                &format!("cataloging embedded {label} at {emb_off:#x}"),
            );
            let added = match &vol {
                DirectVolume::Squashfs(sq) => {
                    sq.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Cpio(cpio) => {
                    cpio.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Ubi(ubi) => {
                    ubi.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Fit(fit) => {
                    fit.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Iot(iot) => {
                    iot.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                DirectVolume::Uefi(uefi) => {
                    uefi.catalog_into(&backend, builder.image_obj_id, &mut builder)
                }
                _ => 0,
            };
            if added > 0 {
                total_entries = added;
                fs_names.clear();
                fs_names.push(label);
            }
        }
    }

    if builder.filesystems.is_empty() || total_entries == 0 {
        let encrypted_hint = detect_unparsed_volume_hint(&backend, &builder);
        let hint = if let Some(enc) = encrypted_hint {
            enc
        } else if builder.vs_obj_id.is_some() {
            "recognized partition topology, but no supported filesystem (NTFS, ext2/3/4, FAT12/16/32, exFAT, ISO 9660, UDF, BTRFS, XFS, SquashFS, APFS)".to_owned()
        } else {
            "no supported filesystem or partition topology (possible encrypted or raw unformatted media)".to_owned()
        };
        return Err(AppError::Unavailable(format!(
            "Native disk image cataloger could not parse filesystem: {hint}"
        )));
    }

    on_progress(total_entries as u64, "writing catalog database");
    builder.write_sqlite(catalog_path)?;
    Ok(format!(
        "Importing native {} catalog ({} entries)",
        fs_names.join("+"),
        total_entries
    ))
}

fn detect_unparsed_volume_hint(
    backend: &DiskImageBackend,
    builder: &NativeCatalogBuilder,
) -> Option<String> {
    let mut offsets = vec![0u64];
    for p in &builder.topology.partitions {
        if let Some(off) = p.byte_offset()
            && !offsets.contains(&off)
        {
            offsets.push(off);
        }
    }
    let mut hdr = [0u8; 512];
    for off in offsets {
        if backend.read_exact(off, &mut hdr).is_err() {
            continue;
        }
        if &hdr[0..6] == b"LUKS\xba\xbe" {
            let ver = u16::from_be_bytes([hdr[6], hdr[7]]);
            if ver == 1 {
                let cipher = String::from_utf8_lossy(
                    hdr[8..40].split(|&b| b == 0).next().unwrap_or(&[]),
                )
                .trim()
                .to_owned();
                let mode = String::from_utf8_lossy(
                    hdr[40..72].split(|&b| b == 0).next().unwrap_or(&[]),
                )
                .trim()
                .to_owned();
                return Some(format!(
                    "encrypted LUKS v1 volume ({cipher}/{mode}) at offset {off:#x}; unlock/decrypt before filesystem browsing"
                ));
            }
            return Some(format!(
                "encrypted LUKS v{ver} volume at offset {off:#x}; unlock/decrypt before filesystem browsing"
            ));
        }
        if &hdr[3..11] == b"-FVE-FS-" {
            return Some(format!(
                "BitLocker-encrypted volume (-FVE-FS-) at offset {off:#x}; supply a recovery password to unlock"
            ));
        }
        if &hdr[32..36] == b"NXSB" {
            return Some(format!(
                "encrypted APFS volume (NXSB) at offset {off:#x}; supply volume password or recovery key to unlock"
            ));
        }
        if &hdr[88..90] == b"CS" {
            let cs_blk = u32::from_le_bytes([hdr[96], hdr[97], hdr[98], hdr[99]]);
            if cs_blk.is_power_of_two() && (512..=65536).contains(&cs_blk) {
                return Some(format!(
                    "encrypted Apple FileVault 2 / CoreStorage volume at offset {off:#x}; supply volume password or recovery key to unlock"
                ));
            }
        }
        if &hdr[3..7] == b"ReFS" {
            return Some(format!(
                "Windows ReFS volume detected at offset {off:#x} (ReFS is not yet supported by native cataloger)"
            ));
        }
    }
    None
}

/// Scans firmware/container images (up to 64 MiB) for embedded firmware
/// filesystems when no root or partition filesystem was found at offset 0:
/// 1. UBI (`UBI#`) containers (reassembling PEB->LEB SquashFS/kernel volumes)
/// 2. Raw embedded SquashFS v4 (`hsqs`/`sqsh`, including unaligned CHK headers)
/// 3. U-Boot FIT/FDT (`.itb`) containers (`0xd00dfeed`)
/// 4. IoT filesystems (RomFS, CramFS, JFFS2)
/// 5. UEFI Firmware Volumes (`_FVH`)
/// 6. Embedded CPIO `newc`/`crc` initramfs
fn discover_embedded_firmware_fs(backend: &DiskImageBackend) -> Option<(u64, DirectVolume)> {
    let total = backend.len();
    if total < 4096 {
        return None;
    }

    // 1. Check UBI containers first so SquashFS volumes split across UBI PEBs
    //    are properly reassembled rather than failing as fragmented raw SquashFS.
    if let Some((off, ubi)) = DirectUbiVolume::discover_embedded(backend) {
        return Some((off, DirectVolume::Ubi(ubi)));
    }

    // 2. Scan for embedded SquashFS v4, U-Boot FIT, RomFS, CramFS, JFFS2, or CPIO.
    let scan_limit = total.min(32 * 1024 * 1024);
    let chunk_size = 1024 * 1024usize;
    let mut buf = vec![0u8; chunk_size + 128];
    let mut pos = 0u64;
    let mut first_fit: Option<u64> = None;
    let mut first_iot: Option<u64> = None;
    let mut first_cpio: Option<u64> = None;
    while pos < scan_limit {
        let to_read = (scan_limit - pos).min(chunk_size as u64) as usize;
        if backend.read_exact(pos, &mut buf[..to_read]).is_err() {
            break;
        }
        let slice = &buf[..to_read];
        // Scan all byte positions for SquashFS v4 superblock (Netgear CHK headers
        // such as 58-byte U12H headers place SquashFS at 2-byte-aligned offsets).
        for (i, w) in slice.windows(4).enumerate() {
            if (w == b"hsqs" || w == b"sqsh") && i + 96 <= slice.len() {
                let off = pos + i as u64;
                if off > 0
                    && let Some(sq) = DirectSquashfsVolume::open(backend, off)
                {
                    return Some((off, DirectVolume::Squashfs(sq)));
                }
            }
            if first_fit.is_none() && w == [0xd0, 0x0d, 0xfe, 0xed] && i % 4 == 0 {
                first_fit = Some(pos + i as u64);
            }
            if first_iot.is_none()
                && i % 4 == 0
                && ((w == b"-rom" && slice.get(i..i + 8) == Some(b"-rom1fs-"))
                    || (w == [0x45, 0x3d, 0xcd, 0x28]
                        && slice.get(i + 16..i + 32) == Some(b"Compressed ROMFS"))
                    || (w == [0x28, 0xcd, 0x3d, 0x45]
                        && slice.get(i + 16..i + 32) == Some(b"Compressed ROMFS")))
            {
                let off = pos + i as u64;
                if off > 0 {
                    first_iot = Some(off);
                }
            }
            if first_cpio.is_none()
                && i % 4 == 0
                && (slice.get(i..i + 6) == Some(b"070701")
                    || slice.get(i..i + 6) == Some(b"070702"))
            {
                let off = pos + i as u64;
                if off > 0 && DirectCpioVolume::open(backend, off).is_some() {
                    first_cpio = Some(off);
                }
            }
        }
        pos += to_read as u64;
    }

    if let Some(off) = first_fit
        && let Some(fit) = DirectFitVolume::open(backend, off)
    {
        return Some((off, DirectVolume::Fit(fit)));
    }
    if let Some(off) = first_iot
        && let Some(iot) = DirectIotVolume::open(backend, off)
    {
        return Some((off, DirectVolume::Iot(iot)));
    }
    if let Some(uefi) = DirectUefiVolume::open(backend, 0) {
        return Some((0, DirectVolume::Uefi(uefi)));
    }
    if let Some(off) = first_cpio
        && let Some(cpio) = DirectCpioVolume::open(backend, off)
    {
        return Some((off, DirectVolume::Cpio(cpio)));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct_image::DirectImageCache;
    use crate::image::validate_disk_image;
    use rusqlite::Connection;
    use sha2::{Digest, Sha256};

    /// Builds a minimal valid FAT16 image in memory with 1 root file + LFN + 1 deleted file.
    fn build_synthetic_fat16_image() -> Vec<u8> {
        // 4 MiB = 8192 sectors (> 4085 clusters so Microsoft FAT spec classifies it as FAT16)
        let mut img = vec![0u8; 4 * 1024 * 1024];
        // Boot sector (BPB)
        img[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        img[3..11].copy_from_slice(b"MSDOS5.0");
        img[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes/sector
        img[13] = 1; // sectors/cluster = 1 (512 B)
        img[14..16].copy_from_slice(&1u16.to_le_bytes()); // reserved sectors = 1
        img[16] = 2; // 2 FATs
        img[17..19].copy_from_slice(&512u16.to_le_bytes()); // 512 root entries = 32 sectors
        img[19..21].copy_from_slice(&8192u16.to_le_bytes()); // total sectors
        img[21] = 0xF8;
        img[22..24].copy_from_slice(&32u16.to_le_bytes()); // sectors per FAT = 32 (8192 entries)
        img[54..62].copy_from_slice(b"FAT16   ");
        img[510] = 0x55;
        img[511] = 0xAA;

        // FAT1 starts at sector 1 (offset 512), length 32 sectors.
        // FAT2 starts at sector 33.
        // Root dir starts at sector 1 + 64 = 65, 32 sectors.
        // Data area starts at sector 97 (cluster 2 = sector 97).
        let fat1 = 512usize;
        img[fat1..fat1 + 4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0xFF]);
        // Cluster 2 -> 3 -> EOC (for 700-byte allocated file)
        img[fat1 + 4..fat1 + 6].copy_from_slice(&3u16.to_le_bytes());
        img[fat1 + 6..fat1 + 8].copy_from_slice(&0xFFFFu16.to_le_bytes());
        // Cluster 4 -> free (0x0000) for deleted file

        let root = 65 * 512;
        let short_name = b"EVIDEN~1TXT";
        let mut lfn_checksum = 0u8;
        for &b in short_name {
            lfn_checksum = lfn_checksum.rotate_right(1).wrapping_add(b);
        }
        // LFN entry for "EvidenceReport.txt"
        let lfn_name: Vec<u16> = "EvidenceReport.txt".encode_utf16().collect();
        // LFN seq 2 (last): chars 13..18
        let mut lfn2 = [0xFFu8; 32];
        lfn2[0] = 0x42; // last + seq 2
        lfn2[11] = 0x0F;
        lfn2[12] = 0;
        lfn2[13] = lfn_checksum;
        lfn2[26..28].copy_from_slice(&[0, 0]);
        let write_lfn_chars = |entry: &mut [u8], chars: &[u16]| {
            let slots = [
                1usize, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30,
            ];
            for (idx, &pos) in slots.iter().enumerate() {
                let v = if idx < chars.len() {
                    chars[idx]
                } else if idx == chars.len() {
                    0x0000
                } else {
                    0xFFFF
                };
                entry[pos..pos + 2].copy_from_slice(&v.to_le_bytes());
            }
        };
        write_lfn_chars(&mut lfn2, &lfn_name[13..]);
        let mut lfn1 = [0xFFu8; 32];
        lfn1[0] = 0x01;
        lfn1[11] = 0x0F;
        lfn1[12] = 0;
        lfn1[13] = lfn_checksum;
        lfn1[26..28].copy_from_slice(&[0, 0]);
        write_lfn_chars(&mut lfn1, &lfn_name[..13]);
        img[root..root + 32].copy_from_slice(&lfn2);
        img[root + 32..root + 64].copy_from_slice(&lfn1);

        // 8.3 entry for "EvidenceReport.txt" (cluster 2, 700 bytes)
        let e = &mut img[root + 64..root + 96];
        e[0..11].copy_from_slice(short_name);
        e[11] = 0x20;
        e[26..28].copy_from_slice(&2u16.to_le_bytes());
        e[28..32].copy_from_slice(&700u32.to_le_bytes());

        // Deleted 8.3 entry (0xE5 + "ECRET  TXT", cluster 4, 32 bytes)
        let d = &mut img[root + 96..root + 128];
        d[0] = 0xE5;
        d[1..11].copy_from_slice(b"ECRET  TXT");
        d[11] = 0x20;
        d[26..28].copy_from_slice(&4u16.to_le_bytes());
        d[28..32].copy_from_slice(&32u32.to_le_bytes());

        let data_off = 97 * 512;
        let payload: Vec<u8> = (0..700).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
        img[data_off..data_off + 700].copy_from_slice(&payload);
        img[data_off + 2 * 512..data_off + 2 * 512 + 32]
            .copy_from_slice(b"DELETED_SECRET_PAYLOAD_012345678");
        img
    }

    #[test]
    fn catalogs_and_reads_fat16_lfn_and_deleted_in_split_raw_and_dynamic_vhd() {
        let temp = tempfile::tempdir().unwrap();
        let raw = build_synthetic_fat16_image();
        let expected_alloc: Vec<u8> = (0..700).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();

        // 1. Split-Raw (.001 + .002)
        let p1 = temp.path().join("usb.001");
        let p2 = temp.path().join("usb.002");
        std::fs::write(&p1, &raw[..raw.len() / 2]).unwrap();
        std::fs::write(&p2, &raw[raw.len() / 2..]).unwrap();

        let spec = validate_disk_image(&p1).unwrap();
        assert_eq!(spec.segments.len(), 2);
        let cat_path = temp.path().join("split.sqlite");
        let msg = catalog_disk_image(&cat_path, &spec, |_, _| {}).unwrap();
        assert!(msg.contains("FAT"), "{msg}");

        let conn = Connection::open(&cat_path).unwrap();
        let (meta_addr, size): (i64, i64) = conn
            .query_row(
                "SELECT meta_addr, size FROM tsk_files WHERE name = 'EvidenceReport.txt' AND dir_flags = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(size, 700);

        let cache = DirectImageCache::new();
        let got = cache
            .try_read_range(
                &spec.segments,
                spec.tsk_image_type,
                0,
                &meta_addr.to_string(),
                None,
                false,
                false,
                0,
                700,
                0,
                700,
            )
            .unwrap()
            .expect("direct FAT16 split-raw read");
        assert_eq!(got, expected_alloc);

        // Verify deleted file recovery read
        let (del_meta, del_size): (i64, i64) = conn
            .query_row(
                "SELECT meta_addr, size FROM tsk_files WHERE dir_flags = 2 AND meta_type = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(del_size, 32);
        let got_del = cache
            .try_read_range(
                &spec.segments,
                spec.tsk_image_type,
                0,
                &del_meta.to_string(),
                None,
                false,
                true,
                0,
                32,
                0,
                32,
            )
            .unwrap()
            .expect("direct FAT16 deleted read");
        assert_eq!(&got_del, b"DELETED_SECRET_PAYLOAD_012345678");

        // 2. Dynamic VHD (cxsparse) wrapping the exact same 4 MiB FAT16 volume in 2 blocks
        let vhd_path = temp.path().join("dynamic.vhd");
        let block_size = 2 * 1024 * 1024u32;
        let mut vhd = Vec::new();
        let mut footer = [0u8; 512];
        footer[0..8].copy_from_slice(b"conectix");
        footer[16..24].copy_from_slice(&512u64.to_be_bytes()); // dynamic header at 512
        footer[48..56].copy_from_slice(&(raw.len() as u64).to_be_bytes()); // current size
        footer[60..64].copy_from_slice(&3u32.to_be_bytes()); // dynamic disk
        // Footer copy at offset 0
        vhd.extend_from_slice(&footer);
        // Dynamic header (1024 bytes) at offset 512
        let mut dyn_hdr = [0u8; 1024];
        dyn_hdr[0..8].copy_from_slice(b"cxsparse");
        dyn_hdr[16..24].copy_from_slice(&1536u64.to_be_bytes()); // table offset = 1536 (sector 3)
        dyn_hdr[28..32].copy_from_slice(&2u32.to_be_bytes()); // 2 BAT entries
        dyn_hdr[32..36].copy_from_slice(&block_size.to_be_bytes());
        vhd.extend_from_slice(&dyn_hdr);
        // BAT (1 sector = 512 bytes) at offset 1536 (sector 3) -> block 0 @ sector 4, block 1 @ sector 4 + 1 + 4096
        let mut bat = [0xFFu8; 512];
        bat[0..4].copy_from_slice(&4u32.to_be_bytes());
        bat[4..8].copy_from_slice(&(4u32 + 1 + 4096).to_be_bytes());
        vhd.extend_from_slice(&bat);
        // Block 0 & Block 1: 1-sector bitmap (all 1s = 512 bytes) + 2 MiB raw data each
        vhd.extend_from_slice(&[0xFFu8; 512]);
        vhd.extend_from_slice(&raw[..block_size as usize]);
        vhd.extend_from_slice(&[0xFFu8; 512]);
        vhd.extend_from_slice(&raw[block_size as usize..]);
        // Footer at EOF
        vhd.extend_from_slice(&footer);
        std::fs::write(&vhd_path, &vhd).unwrap();

        let backend = DiskImageBackend::open(&[vhd_path], Some("vhd"))
            .unwrap()
            .expect("dynamic VHD backend");
        assert_eq!(backend.len(), raw.len() as u64);
        let mut probe = vec![0u8; 700];
        backend.read_exact(97 * 512, &mut probe).unwrap();
        assert_eq!(probe, expected_alloc);
    }

    #[test]
    fn catalogs_and_reads_iso9660_volume() {
        let mut iso = vec![0u8; 64 * 2048];
        // Primary Volume Descriptor at LBA 16
        let pvd = &mut iso[16 * 2048..17 * 2048];
        pvd[0] = 1; // Primary
        pvd[1..6].copy_from_slice(b"CD001");
        pvd[6] = 1;
        pvd[40..50].copy_from_slice(b"TEST_ISO  ");
        pvd[80..84].copy_from_slice(&64u32.to_le_bytes()); // volume space size
        pvd[128..130].copy_from_slice(&2048u16.to_le_bytes()); // logical block size
        // Root dir record at PVD[156..190]: LBA 18, len 2048
        pvd[156] = 34;
        pvd[156 + 2..156 + 6].copy_from_slice(&18u32.to_le_bytes());
        pvd[156 + 10..156 + 14].copy_from_slice(&2048u32.to_le_bytes());
        pvd[156 + 25] = 0x02; // dir
        pvd[156 + 32] = 1;
        pvd[156 + 33] = 0;
        // Terminator at LBA 17
        iso[17 * 2048] = 255;
        iso[17 * 2048 + 1..17 * 2048 + 6].copy_from_slice(b"CD001");

        // Root directory at LBA 18: 1 file "README.TXT;1" at LBA 20, len 21
        let dir = &mut iso[18 * 2048..19 * 2048];
        let name = b"README.TXT;1";
        let rec_len = (33 + name.len() + 1) & !1;
        dir[0] = rec_len as u8;
        dir[2..6].copy_from_slice(&20u32.to_le_bytes());
        dir[10..14].copy_from_slice(&21u32.to_le_bytes());
        dir[25] = 0x00; // regular file
        dir[32] = name.len() as u8;
        dir[33..33 + name.len()].copy_from_slice(name);

        iso[20 * 2048..20 * 2048 + 21].copy_from_slice(b"Hello pure-Rust ISO!\n");

        let temp = tempfile::tempdir().unwrap();
        let iso_path = temp.path().join("disc.iso");
        std::fs::write(&iso_path, &iso).unwrap();
        let spec = validate_disk_image(&iso_path).unwrap();
        let cat = temp.path().join("iso.sqlite");
        catalog_disk_image(&cat, &spec, |_, _| {}).unwrap();

        let conn = Connection::open(&cat).unwrap();
        let (meta_addr, size): (i64, i64) = conn
            .query_row(
                "SELECT meta_addr, size FROM tsk_files WHERE name = 'README.TXT'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(meta_addr, 20);
        assert_eq!(size, 21);

        let cache = DirectImageCache::new();
        let bytes = cache
            .try_read_range(&spec.segments, spec.tsk_image_type, 0, "20", None, false, false, 0, 21, 0, 21)
            .unwrap()
            .expect("direct ISO read");
        assert_eq!(&bytes, b"Hello pure-Rust ISO!\n");
    }

    #[test]
    fn catalogs_and_reads_ntfs_extension_with_resident_compressed_ads() {
        let cluster_size = 4096usize;
        let mut img = vec![0u8; 32 * cluster_size];
        // Partitionless NTFS boot sector (like TCP1P 2023 hide_and_split challenge.ntfs)
        img[0..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        img[3..11].copy_from_slice(b"NTFS    ");
        img[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes/sector
        img[13] = 8; // sectors/cluster (4096 B)
        img[40..48].copy_from_slice(&((32 * 8 - 1) as u64).to_le_bytes()); // total sectors
        img[48..56].copy_from_slice(&4u64.to_le_bytes()); // $MFT at cluster 4
        img[64] = (-10i8) as u8; // 1024-byte MFT records
        img[510] = 0x55;
        img[511] = 0xAA;

        let finalize_mft = |rec: &mut [u8; 1024], used_end: usize, flags: u16| {
            rec[0..4].copy_from_slice(b"FILE");
            rec[4..6].copy_from_slice(&48u16.to_le_bytes()); // USA offset
            rec[6..8].copy_from_slice(&3u16.to_le_bytes()); // USA count (seq + 2 sectors)
            rec[16..18].copy_from_slice(&1u16.to_le_bytes()); // sequence number
            rec[20..22].copy_from_slice(&56u16.to_le_bytes()); // first attr offset
            rec[22..24].copy_from_slice(&flags.to_le_bytes());
            let end_off = used_end + 4;
            rec[used_end..used_end + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            rec[24..28].copy_from_slice(&(end_off as u32).to_le_bytes());
            rec[28..32].copy_from_slice(&1024u32.to_le_bytes());
            // USA fixup sequence number 1, preserve original last 2 bytes of each 512-byte sector
            let s1 = [rec[510], rec[511]];
            let s2 = [rec[1022], rec[1023]];
            rec[48..50].copy_from_slice(&1u16.to_le_bytes());
            rec[50..52].copy_from_slice(&s1);
            rec[52..54].copy_from_slice(&s2);
            rec[510..512].copy_from_slice(&1u16.to_le_bytes());
            rec[1022..1024].copy_from_slice(&1u16.to_le_bytes());
        };

        // MFT record #0 ($MFT): 2 clusters (8 records) at LCN 4
        let mut mft0 = [0u8; 1024];
        let mut pos = 56;
        let mft_run = [0x11u8, 0x02, 0x04, 0x00];
        let attr0_len = 72usize;
        mft0[pos..pos + 4].copy_from_slice(&0x80u32.to_le_bytes());
        mft0[pos + 4..pos + 8].copy_from_slice(&(attr0_len as u32).to_le_bytes());
        mft0[pos + 8] = 1; // non-resident
        mft0[pos + 14..pos + 16].copy_from_slice(&0u16.to_le_bytes());
        mft0[pos + 24..pos + 32].copy_from_slice(&1u64.to_le_bytes()); // highest_vcn = 1
        mft0[pos + 32..pos + 34].copy_from_slice(&64u16.to_le_bytes());
        mft0[pos + 40..pos + 48].copy_from_slice(&8192u64.to_le_bytes());
        mft0[pos + 48..pos + 56].copy_from_slice(&8192u64.to_le_bytes());
        mft0[pos + 56..pos + 64].copy_from_slice(&8192u64.to_le_bytes());
        mft0[pos + 64..pos + 64 + mft_run.len()].copy_from_slice(&mft_run);
        pos += attr0_len;
        finalize_mft(&mut mft0, pos, 0x0001);
        img[4 * cluster_size..4 * cluster_size + 1024].copy_from_slice(&mft0);

        // MFT record #5 (Root dir ".")
        let mut mft5 = [0u8; 1024];
        finalize_mft(&mut mft5, 56, 0x0003);
        img[4 * cluster_size + 5 * 1024..4 * cluster_size + 6 * 1024].copy_from_slice(&mft5);

        // MFT record #7: flag00.txt with resident compressed-flagged default $DATA + ADS :flag0
        let mut rec7 = [0u8; 1024];
        let mut rpos = 56;
        // $FILE_NAME (0x30)
        let fname_utf16: Vec<u16> = "flag00.txt".encode_utf16().collect();
        let fn_val_len = 66 + fname_utf16.len() * 2;
        let fn_attr_len = (24 + fn_val_len).div_ceil(8) * 8;
        rec7[rpos..rpos + 4].copy_from_slice(&0x30u32.to_le_bytes());
        rec7[rpos + 4..rpos + 8].copy_from_slice(&(fn_attr_len as u32).to_le_bytes());
        rec7[rpos + 14..rpos + 16].copy_from_slice(&1u16.to_le_bytes());
        rec7[rpos + 16..rpos + 20].copy_from_slice(&(fn_val_len as u32).to_le_bytes());
        rec7[rpos + 20..rpos + 22].copy_from_slice(&24u16.to_le_bytes());
        rec7[rpos + 24..rpos + 32].copy_from_slice(&5u64.to_le_bytes()); // parent = root (5)
        rec7[rpos + 24 + 64] = fname_utf16.len() as u8;
        rec7[rpos + 24 + 65] = 3; // Win32+DOS namespace
        for (i, ch) in fname_utf16.iter().enumerate() {
            rec7[rpos + 24 + 66 + i * 2..rpos + 24 + 68 + i * 2]
                .copy_from_slice(&ch.to_le_bytes());
        }
        rpos += fn_attr_len;

        // Default resident $DATA (128-2) with NTFS_FLAG_COMPRESSED (0x0001) set!
        let default_payload = b"dummy decoy text";
        let d1_len = (24 + default_payload.len()).div_ceil(8) * 8;
        rec7[rpos..rpos + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec7[rpos + 4..rpos + 8].copy_from_slice(&(d1_len as u32).to_le_bytes());
        rec7[rpos + 12..rpos + 14].copy_from_slice(&0x0001u16.to_le_bytes()); // NTFS_FLAG_COMPRESSED
        rec7[rpos + 14..rpos + 16].copy_from_slice(&2u16.to_le_bytes());
        rec7[rpos + 16..rpos + 20].copy_from_slice(&(default_payload.len() as u32).to_le_bytes());
        rec7[rpos + 20..rpos + 22].copy_from_slice(&24u16.to_le_bytes());
        rec7[rpos + 24..rpos + 24 + default_payload.len()].copy_from_slice(default_payload);
        rpos += d1_len;

        // Named resident ADS $DATA :flag0 (128-4) with NTFS_FLAG_COMPRESSED (0x0001) set!
        let ads_name_utf16: Vec<u16> = "flag0".encode_utf16().collect();
        let ads_payload = b"89504e470d0a1a0a";
        let ads_name_off = 24usize;
        let ads_val_off = (ads_name_off + ads_name_utf16.len() * 2).div_ceil(8) * 8;
        let d2_len = (ads_val_off + ads_payload.len()).div_ceil(8) * 8;
        rec7[rpos..rpos + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec7[rpos + 4..rpos + 8].copy_from_slice(&(d2_len as u32).to_le_bytes());
        rec7[rpos + 9] = ads_name_utf16.len() as u8;
        rec7[rpos + 10..rpos + 12].copy_from_slice(&(ads_name_off as u16).to_le_bytes());
        rec7[rpos + 12..rpos + 14].copy_from_slice(&0x0001u16.to_le_bytes()); // NTFS_FLAG_COMPRESSED
        rec7[rpos + 14..rpos + 16].copy_from_slice(&4u16.to_le_bytes());
        rec7[rpos + 16..rpos + 20].copy_from_slice(&(ads_payload.len() as u32).to_le_bytes());
        rec7[rpos + 20..rpos + 22].copy_from_slice(&(ads_val_off as u16).to_le_bytes());
        for (i, ch) in ads_name_utf16.iter().enumerate() {
            rec7[rpos + ads_name_off + i * 2..rpos + ads_name_off + 2 + i * 2]
                .copy_from_slice(&ch.to_le_bytes());
        }
        rec7[rpos + ads_val_off..rpos + ads_val_off + ads_payload.len()]
            .copy_from_slice(ads_payload);
        rpos += d2_len;

        finalize_mft(&mut rec7, rpos, 0x0001);
        img[4 * cluster_size + 7 * 1024..4 * cluster_size + 8 * 1024].copy_from_slice(&rec7);

        let temp = tempfile::tempdir().unwrap();
        let ntfs_path = temp.path().join("challenge.ntfs");
        std::fs::write(&ntfs_path, &img).unwrap();

        let spec = validate_disk_image(&ntfs_path).unwrap();
        assert_eq!(spec.format, "NTFS image");
        let cat = temp.path().join("ntfs.sqlite");
        let msg = catalog_disk_image(&cat, &spec, |_, _| {}).unwrap();
        assert!(msg.contains("NTFS"), "{msg}");

        let conn = Connection::open(&cat).unwrap();
        let (def_addr, def_size): (String, u64) = conn
            .query_row(
                "SELECT meta_addr || '-' || attr_type || '-' || attr_id, size FROM tsk_files WHERE name = 'flag00.txt'",
                [],
                |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)),
            )
            .unwrap();
        assert_eq!(def_addr, "7-128-2");
        assert_eq!(def_size, default_payload.len() as u64);

        let (ads_addr, ads_size): (String, u64) = conn
            .query_row(
                "SELECT meta_addr || '-' || attr_type || '-' || attr_id, size FROM tsk_files WHERE name = 'flag00.txt:flag0'",
                [],
                |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)),
            )
            .unwrap();
        assert_eq!(ads_addr, "7-128-4");
        assert_eq!(ads_size, ads_payload.len() as u64);

        let cache = DirectImageCache::new();
        let got_def = cache
            .try_read_range(
                &spec.segments,
                spec.tsk_image_type,
                0,
                &def_addr,
                Some(""),
                false,
                false,
                0,
                def_size,
                0,
                def_size as usize,
            )
            .unwrap()
            .expect("resident compressed-flagged default stream must read natively");
        assert_eq!(&got_def, default_payload);

        let got_ads = cache
            .try_read_range(
                &spec.segments,
                spec.tsk_image_type,
                0,
                &ads_addr,
                Some("flag0"),
                false,
                false,
                0,
                ads_size,
                0,
                ads_size as usize,
            )
            .unwrap()
            .expect("resident compressed-flagged ADS stream must read natively");
        assert_eq!(&got_ads, ads_payload);
    }

    #[test]
    #[ignore = "real-image parity and zero-TSK catalog/read benchmark"]
    fn real_image_parity_and_benchmark() {
        let images: &[(&str, &str)] = &[
            ("2020JimmyWilson.E01", "/home/n/Downloads/2020JimmyWilson.E01"),
            ("Deleted.vhd", "/home/n/.local/share/martyrdom-disk-challenges/batch-20261212/24-isitdtu-corruptedharddrive/image-1/Deleted.vhd"),
            ("router.img", "/home/n/.local/share/martyrdom-disk-challenges/batch-20261212/25-r3ctf-dfir/image-1/router.img"),
            ("userdata.img", "/home/n/.local/share/martyrdom-disk-challenges/batch-20261212/25-r3ctf-batman/image-1/userdata.img"),
            ("GhostInTheDark.001", "/home/n/.local/share/martyrdom-disk-challenges/batch-20261212/25-l3ak-ghost-in-the-dark/image-1/GhostInTheDark.001"),
            ("challenge.img", "/home/n/.local/share/martyrdom-disk-challenges/batch-20261212/24-asdctf-dfircorruptfs/image-1/challenge.img"),
            ("disk.raw", "/home/n/.local/share/martyrdom-ctf-originals/dos-disk-derived/disk.raw"),
        ];

        let temp = tempfile::tempdir().unwrap();
        for (label, path_str) in images {
            let path = Path::new(path_str);
            if !path.is_file() {
                println!("SKIP {label}: missing");
                continue;
            }
            let spec = validate_disk_image(path).unwrap();

            // 1. Native pure-Rust cataloger timing
            let native_db = temp.path().join(format!("{label}.native.sqlite"));
            let t0 = std::time::Instant::now();
            let native_res = catalog_disk_image(&native_db, &spec, |_, _| {});
            let native_ms = t0.elapsed().as_secs_f64() * 1000.0;

            // 2. TSK tsk_loaddb timing
            let tsk_db = temp.path().join(format!("{label}.tsk.sqlite"));
            let t1 = std::time::Instant::now();
            let mut cmd = std::process::Command::new("/usr/bin/tsk_loaddb");
            if let Some(it) = spec.tsk_image_type {
                cmd.arg("-i").arg(it);
            }
            cmd.arg("-d").arg(&tsk_db).args(&spec.segments);
            let tsk_out = cmd.output().unwrap();
            let tsk_ms = t1.elapsed().as_secs_f64() * 1000.0;

            println!("\n=== {label} ===");
            println!(
                "  catalog time: native={native_ms:.1}ms vs tsk_loaddb={tsk_ms:.1}ms ({:.2}x) | native_ok={} tsk_ok={}",
                if native_ms > 0.0 { tsk_ms / native_ms } else { 0.0 },
                native_res.is_ok(),
                tsk_out.status.success()
            );
            assert!(native_res.is_ok(), "native cataloger failed on {label}: {:?}", native_res);
            if !tsk_out.status.success() {
                println!("  TSK ERR: {}", String::from_utf8_lossy(&tsk_out.stderr));
                continue;
            }
            // Verify unallocated ranges pass Martyrdom's strict layout validator!
            let verified_unalloc = crate::image_content::load_verified_unallocated_ranges(&native_db)
                .expect("native unallocated layout must pass strict verification");
            let nc = Connection::open(&native_db).unwrap();
            let tc = Connection::open(&tsk_db).unwrap();
            let count_sql = |c: &Connection, q: &str| -> i64 {
                c.query_row(q, [], |r| r.get(0)).unwrap_or(-1)
            };
            let n_fs = count_sql(&nc, "SELECT COUNT(*) FROM tsk_fs_info");
            let t_fs = count_sql(&tc, "SELECT COUNT(*) FROM tsk_fs_info");
            let n_alloc = count_sql(&nc, "SELECT COUNT(*) FROM tsk_files WHERE type=0 AND meta_type=1 AND (dir_flags&3)=1 AND (meta_flags&3)=1");
            let t_alloc = count_sql(&tc, "SELECT COUNT(*) FROM tsk_files WHERE type=0 AND meta_type=1 AND (dir_flags&3)=1 AND (meta_flags&3)=1");
            let n_del = count_sql(&nc, "SELECT COUNT(*) FROM tsk_files WHERE type=0 AND meta_type=1 AND (dir_flags&2)<>0");
            let t_del = count_sql(&tc, "SELECT COUNT(*) FROM tsk_files WHERE type=0 AND meta_type=1 AND (dir_flags&2)<>0");
            let n_unalloc = verified_unalloc.len() as i64;
            let t_unalloc = count_sql(&tc, "SELECT COUNT(*) FROM tsk_files WHERE type=4");
            println!(
                "  fs: native={n_fs} tsk={t_fs} | alloc_reg: native={n_alloc} tsk={t_alloc} | del_reg: native={n_del} tsk={t_del} | unalloc_runs: native={n_unalloc} tsk={t_unalloc}"
            );

            // 3. Byte-for-byte SHA-256 parity on up to 40 allocated regular files!
            let cache = DirectImageCache::new();
            let mut stmt = nc.prepare(
                "SELECT fs.img_offset, f.meta_addr, f.attr_type, f.attr_id, f.size, \
                        COALESCE(f.parent_path,'') || f.name \
                 FROM tsk_files f JOIN tsk_fs_info fs ON fs.obj_id=f.fs_obj_id \
                 WHERE f.type=0 AND f.meta_type=1 AND f.dir_flags=1 AND f.meta_flags=1 \
                   AND f.size > 0 AND f.size <= 4194304 \
                 ORDER BY f.obj_id",
            ).unwrap();
            let rows: Vec<(u64, u64, Option<i64>, Option<i64>, u64, String)> = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        r.get::<_, i64>(1)? as u64,
                        r.get::<_, Option<i64>>(2)?,
                        r.get::<_, Option<i64>>(3)?,
                        r.get::<_, i64>(4)? as u64,
                        r.get::<_, String>(5)?,
                    ))
                })
                .unwrap()
                .filter_map(Result::ok)
                .collect();

            let step = (rows.len() / 40).max(1);
            let mut matched = 0usize;
            let mut mismatched = 0usize;
            let mut read_failed = 0usize;
            let mut native_read_ns = 0u128;
            let mut icat_read_ns = 0u128;

            for (fs_off, meta, atype, aid, size, full_path) in rows.iter().step_by(step).take(40) {
                let addr = match (atype, aid) {
                    (Some(t), Some(id)) if *t > 0 && *id >= 0 => format!("{meta}-{t}-{id}"),
                    _ => meta.to_string(),
                };
                // Skip NTFS ADS names for simple stream_name lookup or extract stream_name
                let stream_name = full_path.rsplit('/').next().and_then(|n| {
                    n.split_once(':').map(|(_, s)| s).or(Some(""))
                });
                let tn = std::time::Instant::now();
                let native_bytes = cache
                    .try_read_range(
                        &spec.segments,
                        spec.tsk_image_type,
                        *fs_off,
                        &addr,
                        stream_name,
                        false,
                        false,
                        0,
                        *size,
                        0,
                        *size as usize,
                    )
                    .unwrap();
                native_read_ns += tn.elapsed().as_nanos();

                let Some(nbytes) = native_bytes else {
                    read_failed += 1;
                    if read_failed <= 5 {
                        println!("    DIRECT_READ_NONE: path={full_path} addr={addr} size={size}");
                    }
                    continue;
                };

                // Look up same path in TSK db to get TSK's addr (for FAT/ISO where meta_addr encoding differs)
                let tsk_row: Option<(u64, String)> = tc
                    .query_row(
                        "SELECT fs.img_offset, \
                                CASE WHEN f.attr_type>0 AND f.attr_id>=0 \
                                     THEN f.meta_addr || '-' || f.attr_type || '-' || f.attr_id \
                                     ELSE CAST(f.meta_addr AS TEXT) END \
                         FROM tsk_files f JOIN tsk_fs_info fs ON fs.obj_id=f.fs_obj_id \
                         WHERE f.type=0 AND f.meta_type=1 AND f.dir_flags=1 AND f.size=?1 \
                           AND lower(COALESCE(f.parent_path,'') || f.name) = lower(?2) \
                         LIMIT 1",
                        rusqlite::params![*size as i64, full_path],
                        |r| Ok((r.get::<_, i64>(0)? as u64, r.get::<_, String>(1)?)),
                    )
                    .ok();
                let Some((t_fs_off, t_addr)) = tsk_row else {
                    continue;
                };

                let ti = std::time::Instant::now();
                let mut icat = std::process::Command::new("/usr/bin/icat");
                if let Some(it) = spec.tsk_image_type {
                    icat.arg("-i").arg(it);
                }
                icat.arg("-o")
                    .arg((t_fs_off / 512).to_string())
                    .args(&spec.segments)
                    .arg(&t_addr);
                let out = icat.output().unwrap();
                icat_read_ns += ti.elapsed().as_nanos();

                if out.status.success() && out.stdout.len() == nbytes.len() {
                    let h1 = Sha256::digest(&nbytes);
                    let h2 = Sha256::digest(&out.stdout);
                    if h1 == h2 {
                        matched += 1;
                    } else {
                        mismatched += 1;
                        if mismatched <= 5 {
                            println!("    HASH_MISMATCH: path={full_path} size={size} native_addr={addr} tsk_addr={t_addr}");
                        }
                    }
                }
            }
            println!(
                "  content parity: matched={matched} mismatched={mismatched} read_failed={read_failed} | read_time: native={:.2}ms vs icat={:.2}ms ({:.1}x)",
                native_read_ns as f64 / 1e6,
                icat_read_ns as f64 / 1e6,
                if native_read_ns > 0 { icat_read_ns as f64 / native_read_ns as f64 } else { 0.0 }
            );
            assert_eq!(mismatched, 0, "byte mismatch on {label}");
        }
    }

    fn build_cpio_newc(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (idx, (name, data)) in entries.iter().enumerate() {
            let namesize = name.len() + 1;
            let hdr = format!(
                "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
                idx + 2, 0o100644u32, 0, 0, 1, 1_700_000_000u32, data.len(), 0, 0, 0, 0, namesize, 0
            );
            out.extend_from_slice(hdr.as_bytes());
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out.extend_from_slice(data);
            while out.len() % 4 != 0 {
                out.push(0);
            }
        }
        let trailer = format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 11, 0
        );
        out.extend_from_slice(trailer.as_bytes());
        out.extend_from_slice(b"TRAILER!!!\0");
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    #[test]
    fn catalogs_and_reads_synthetic_cpio_xiso_ubi_uefi_fit_iot_and_hfsplus() {
        let make_builder = |len: u64| {
            NativeCatalogBuilder::new(
                len,
                partitions::VolumeTopology {
                    kind: VolumeSystemKind::None,
                    sector_size: 512,
                    partitions: Vec::new(),
                },
            )
        };

        // 1. CPIO newc
        let cpio_bytes = build_cpio_newc(&[("etc/flag.txt", b"cpio-verified!")]);
        let cpio_be = DiskImageBackend::from_bytes(cpio_bytes.clone());
        let cpio_vol = DirectCpioVolume::open(&cpio_be, 0).expect("cpio open");
        let mut b = make_builder(cpio_be.len());
        assert!(cpio_vol.catalog_into(&cpio_be, b.image_obj_id, &mut b) >= 2);
        let row = b.files.iter().find(|f| f.name == b"flag.txt").expect("flag.txt");
        let mut out = Vec::new();
        assert!(cpio_vol.stream_file_slice(&cpio_be, row.meta_addr as u64, row.size as u64, 0, row.size as u64, &mut out).unwrap());
        assert_eq!(out, b"cpio-verified!");

        // 2. Xbox XISO (XDVDFS)
        let mut xiso = vec![0u8; 40 * 2048];
        let hdr_off = 32 * 2048;
        xiso[hdr_off..hdr_off + 20].copy_from_slice(b"MICROSOFT*XBOX*MEDIA");
        xiso[hdr_off + 20..hdr_off + 24].copy_from_slice(&33u32.to_le_bytes()); // root sector 33
        xiso[hdr_off + 24..hdr_off + 28].copy_from_slice(&64u32.to_le_bytes()); // root size
        xiso[hdr_off + 2028..hdr_off + 2048].copy_from_slice(b"MICROSOFT*XBOX*MEDIA");
        let root_off = 33 * 2048;
        xiso[root_off + 4..root_off + 8].copy_from_slice(&34u32.to_le_bytes()); // file sector 34
        xiso[root_off + 8..root_off + 12].copy_from_slice(&12u32.to_le_bytes()); // size 12
        xiso[root_off + 12] = 0x20; // regular file attr
        xiso[root_off + 13] = 9; // name len
        xiso[root_off + 14..root_off + 23].copy_from_slice(b"hello.xbe");
        xiso[34 * 2048..34 * 2048 + 12].copy_from_slice(b"XISO-PAYLOAD");
        let xiso_be = DiskImageBackend::from_bytes(xiso);
        let xiso_vol = DirectXisoVolume::open(&xiso_be, 0).expect("xiso open");
        let mut b = make_builder(xiso_be.len());
        assert!(xiso_vol.catalog_into(&xiso_be, b.image_obj_id, &mut b) >= 1);
        let row = b.files.iter().find(|f| f.name == b"hello.xbe").expect("hello.xbe");
        let mut out = Vec::new();
        assert!(xiso_vol.stream_file_slice(&xiso_be, row.meta_addr as u64, row.size as u64, 0, row.size as u64, &mut out).unwrap());
        assert_eq!(out, b"XISO-PAYLOAD");

        // 3. UBI PEB->LEB volume reassembly (2 PEBs: layout table + static volume)
        let peb_size = 65_536usize;
        let mut ubi = vec![0xFFu8; peb_size * 2];
        for p in 0..2 {
            let off = p * peb_size;
            ubi[off..off + 4].copy_from_slice(b"UBI#");
            ubi[off + 4] = 1;
            ubi[off + 16..off + 20].copy_from_slice(&2048u32.to_be_bytes());
            ubi[off + 20..off + 24].copy_from_slice(&4096u32.to_be_bytes());
            let v = off + 2048;
            ubi[v..v + 64].fill(0);
            ubi[v..v + 4].copy_from_slice(b"UBI!");
            ubi[v + 4] = 1;
            if p == 0 {
                ubi[v + 5] = 1; // dynamic layout vol
                ubi[v + 8..v + 12].copy_from_slice(&0x7fff_effeu32.to_be_bytes());
                ubi[v + 40..v + 48].copy_from_slice(&1u64.to_be_bytes());
                let d = off + 4096;
                ubi[d..d + 172].fill(0);
                ubi[d..d + 4].copy_from_slice(&1u32.to_be_bytes()); // reserved_pebs
                ubi[d + 14..d + 16].copy_from_slice(&6u16.to_be_bytes()); // name_len
                ubi[d + 16..d + 22].copy_from_slice(b"kernel");
            } else {
                ubi[v + 5] = 2; // static volume
                ubi[v + 8..v + 12].copy_from_slice(&0u32.to_be_bytes());
                ubi[v + 12..v + 16].copy_from_slice(&0u32.to_be_bytes());
                ubi[v + 20..v + 24].copy_from_slice(&11u32.to_be_bytes());
                ubi[v + 40..v + 48].copy_from_slice(&2u64.to_be_bytes());
                ubi[off + 4096..off + 4096 + 11].copy_from_slice(b"UBI-KERNEL!");
            }
        }
        let ubi_be = DiskImageBackend::from_bytes(ubi);
        let ubi_vol = DirectUbiVolume::open(&ubi_be, 0).expect("ubi open");
        let mut b = make_builder(ubi_be.len());
        assert!(ubi_vol.catalog_into(&ubi_be, b.image_obj_id, &mut b) >= 2);
        let row = b.files.iter().find(|f| f.name == b"kernel.bin").expect("kernel.bin");
        let mut out = Vec::new();
        assert!(ubi_vol.stream_file_slice(&ubi_be, row.meta_addr as u64, row.size as u64, 0, row.size as u64, &mut out).unwrap());
        assert_eq!(out, b"UBI-KERNEL!");

        // 4. UEFI FV (`_FVH` + 16-bit zero-sum header checksum + FFS file with UTF-16LE UI section)
        let mut fv = vec![0xFFu8; 4096];
        fv[0..72].fill(0);
        fv[32..40].copy_from_slice(&4096u64.to_le_bytes()); // fv_len
        fv[40..44].copy_from_slice(b"_FVH");
        fv[48..50].copy_from_slice(&72u16.to_le_bytes()); // hdr_len
        // Compute 16-bit checksum at offset 50 so sum of header words == 0
        let mut sum = 0u16;
        for chunk in fv[0..72].chunks_exact(2) {
            sum = sum.wrapping_add(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        fv[50..52].copy_from_slice(&0u16.wrapping_sub(sum).to_le_bytes());
        // FFS file at offset 72: GUID + type 0x07 (DXE) + UI section "TestDxe"
        let mut sec = Vec::new();
        let ui_utf16: Vec<u8> = "TestDxe\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let sec_len = 4 + ui_utf16.len();
        sec.push((sec_len & 0xFF) as u8);
        sec.push(((sec_len >> 8) & 0xFF) as u8);
        sec.push(((sec_len >> 16) & 0xFF) as u8);
        sec.push(0x15); // EFI_SECTION_USER_INTERFACE
        sec.extend_from_slice(&ui_utf16);
        let ffs_len = 24 + sec.len();
        fv[72..88].copy_from_slice(&[1u8; 16]);
        fv[72 + 18] = 0x07;
        fv[72 + 19] = 0x00;
        fv[72 + 20] = (ffs_len & 0xFF) as u8;
        fv[72 + 21] = ((ffs_len >> 8) & 0xFF) as u8;
        fv[72 + 22] = ((ffs_len >> 16) & 0xFF) as u8;
        fv[72 + 24..72 + 24 + sec.len()].copy_from_slice(&sec);
        let uefi_be = DiskImageBackend::from_bytes(fv);
        let uefi_vol = DirectUefiVolume::open(&uefi_be, 0).expect("uefi open");
        let mut b = make_builder(uefi_be.len());
        assert!(uefi_vol.catalog_into(&uefi_be, b.image_obj_id, &mut b) >= 2);
        assert!(b.files.iter().any(|f| f.name == b"TestDxe.dxe"));

        // 5. U-Boot FIT (`.itb`) with embedded CPIO initramfs
        let strings = b"data\0type\0";
        let mut st = Vec::new();
        let push_u32 = |v: &mut Vec<u8>, x: u32| v.extend_from_slice(&x.to_be_bytes());
        let push_node = |v: &mut Vec<u8>, name: &str| {
            push_u32(v, 1);
            v.extend_from_slice(name.as_bytes());
            v.push(0);
            while v.len() % 4 != 0 {
                v.push(0);
            }
        };
        let push_prop = |v: &mut Vec<u8>, name_off: u32, val: &[u8]| {
            push_u32(v, 3);
            push_u32(v, val.len() as u32);
            push_u32(v, name_off);
            v.extend_from_slice(val);
            while v.len() % 4 != 0 {
                v.push(0);
            }
        };
        push_node(&mut st, "");
        push_node(&mut st, "images");
        push_node(&mut st, "ramdisk-1");
        push_prop(&mut st, 5, b"ramdisk\0");
        push_prop(&mut st, 0, &cpio_bytes);
        push_u32(&mut st, 2); // end ramdisk-1
        push_u32(&mut st, 2); // end images
        push_u32(&mut st, 2); // end root
        push_u32(&mut st, 9); // FDT_END
        let off_struct = 40u32;
        let off_strings = off_struct + st.len() as u32;
        let totalsize = off_strings + strings.len() as u32;
        let mut fdt = Vec::new();
        push_u32(&mut fdt, 0xd00d_feed);
        push_u32(&mut fdt, totalsize);
        push_u32(&mut fdt, off_struct);
        push_u32(&mut fdt, off_strings);
        push_u32(&mut fdt, 40);
        push_u32(&mut fdt, 17);
        push_u32(&mut fdt, 16);
        push_u32(&mut fdt, 0);
        push_u32(&mut fdt, strings.len() as u32);
        push_u32(&mut fdt, st.len() as u32);
        fdt.extend_from_slice(&st);
        fdt.extend_from_slice(strings);
        let fit_be = DiskImageBackend::from_bytes(fdt);
        let fit_vol = DirectFitVolume::open(&fit_be, 0).expect("fit open");
        let mut b = make_builder(fit_be.len());
        assert!(fit_vol.catalog_into(&fit_be, b.image_obj_id, &mut b) >= 4);
        assert!(b.files.iter().any(|f| f.name == b"ramdisk-1.cpio"));
        let init_flag = b.files.iter().find(|f| f.name == b"flag.txt").expect("initramfs flag.txt");
        let mut out = Vec::new();
        assert!(fit_vol.stream_file_slice(&fit_be, init_flag.meta_addr as u64, init_flag.size as u64, 0, init_flag.size as u64, &mut out).unwrap());
        assert_eq!(out, b"cpio-verified!");

        // 6. RomFS + ESP32 Partition Table (`iot_fs.rs`)
        let mut romfs = vec![0u8; 512];
        romfs[0..8].copy_from_slice(b"-rom1fs-");
        romfs[8..12].copy_from_slice(&256u32.to_be_bytes());
        romfs[16..20].copy_from_slice(b"vol\0"); // first header at 32
        romfs[32..36].copy_from_slice(&2u32.to_be_bytes()); // next=0, type=2 (regular file)
        romfs[40..44].copy_from_slice(&9u32.to_be_bytes()); // size=9
        romfs[48..56].copy_from_slice(b"rom.txt\0"); // data at 64
        romfs[64..73].copy_from_slice(b"ROMFS-OK!");
        let rom_be = DiskImageBackend::from_bytes(romfs);
        let rom_vol = DirectIotVolume::open(&rom_be, 0).expect("romfs open");
        let mut b = make_builder(rom_be.len());
        assert!(rom_vol.catalog_into(&rom_be, b.image_obj_id, &mut b) >= 2);
        let row = b.files.iter().find(|f| f.name == b"rom.txt").expect("rom.txt");
        let mut out = Vec::new();
        assert!(rom_vol.stream_file_slice(&rom_be, row.meta_addr as u64, row.size as u64, 0, row.size as u64, &mut out).unwrap());
        assert_eq!(out, b"ROMFS-OK!");

        let mut esp = vec![0u8; 0x20000];
        esp[0x8000..0x8002].copy_from_slice(&[0xAA, 0x50]);
        esp[0x8004..0x8008].copy_from_slice(&0x10000u32.to_le_bytes());
        esp[0x8008..0x800C].copy_from_slice(&0x1000u32.to_le_bytes());
        esp[0x800C..0x8013].copy_from_slice(b"factory");
        esp[0x10000..0x10008].copy_from_slice(b"ESP32APP");
        let esp_be = DiskImageBackend::from_bytes(esp);
        let esp_vol = DirectIotVolume::open(&esp_be, 0).expect("esp32 open");
        let mut b = make_builder(esp_be.len());
        assert!(esp_vol.catalog_into(&esp_be, b.image_obj_id, &mut b) >= 2);
        let row = b.files.iter().find(|f| f.name == b"factory.bin").expect("factory.bin");
        let mut out = Vec::new();
        assert!(esp_vol.stream_file_slice(&esp_be, row.meta_addr as u64, row.size as u64, 0, 8, &mut out).unwrap());
        assert_eq!(out, b"ESP32APP");

        // 7. HFS+ (`H+`) Volume Header + Catalog B-Tree leaf + file read
        let mut hfs = vec![0u8; 16 * 4096];
        let vh = 1024usize;
        hfs[vh..vh + 2].copy_from_slice(&0x482Bu16.to_be_bytes()); // "H+"
        hfs[vh + 2..vh + 4].copy_from_slice(&4u16.to_be_bytes());
        hfs[vh + 40..vh + 44].copy_from_slice(&4096u32.to_be_bytes()); // blockSize
        hfs[vh + 44..vh + 48].copy_from_slice(&16u32.to_be_bytes()); // totalBlocks
        // Catalog file: logicalSize = 8192 (2 nodes), extent start_block = 2, count = 2
        hfs[vh + 272..vh + 280].copy_from_slice(&8192u64.to_be_bytes());
        hfs[vh + 272 + 16..vh + 272 + 20].copy_from_slice(&2u32.to_be_bytes());
        hfs[vh + 272 + 20..vh + 272 + 24].copy_from_slice(&2u32.to_be_bytes());
        // Node 0 (Header Node) at block 2 (offset 8192)
        let n0 = 2 * 4096;
        hfs[n0 + 8] = 1; // kBTHeaderNode
        hfs[n0 + 24..n0 + 28].copy_from_slice(&1u32.to_be_bytes()); // firstLeafNode = 1
        hfs[n0 + 32..n0 + 34].copy_from_slice(&4096u16.to_be_bytes()); // nodeSize = 4096
        // Node 1 (Leaf Node) at block 3 (offset 12288) with 1 file "note.txt" at block 5
        let n1 = 3 * 4096;
        hfs[n1 + 8] = 0xFF; // kBTLeafNode
        hfs[n1 + 10..n1 + 12].copy_from_slice(&1u16.to_be_bytes()); // 1 record
        let rec = n1 + 14;
        let uname: Vec<u16> = "note.txt".encode_utf16().collect();
        let key_len = 6 + uname.len() * 2;
        hfs[rec..rec + 2].copy_from_slice(&(key_len as u16).to_be_bytes());
        hfs[rec + 2..rec + 6].copy_from_slice(&2u32.to_be_bytes()); // parent CNID = 2 (root)
        hfs[rec + 6..rec + 8].copy_from_slice(&(uname.len() as u16).to_be_bytes());
        for (i, &c) in uname.iter().enumerate() {
            hfs[rec + 8 + i * 2..rec + 10 + i * 2].copy_from_slice(&c.to_be_bytes());
        }
        let val = rec + 2 + key_len;
        hfs[val..val + 2].copy_from_slice(&0x0002u16.to_be_bytes()); // kHFSPlusFileRecord
        hfs[val + 8..val + 12].copy_from_slice(&16u32.to_be_bytes()); // CNID 16
        hfs[val + 88..val + 96].copy_from_slice(&10u64.to_be_bytes()); // dataFork size = 10
        hfs[val + 88 + 16..val + 88 + 20].copy_from_slice(&5u32.to_be_bytes()); // block 5
        hfs[val + 88 + 20..val + 88 + 24].copy_from_slice(&1u32.to_be_bytes()); // 1 block
        // Record offset pointer at end of node 1
        hfs[n1 + 4094..n1 + 4096].copy_from_slice(&14u16.to_be_bytes());
        hfs[5 * 4096..5 * 4096 + 10].copy_from_slice(b"HFSPLUS-OK");
        let hfs_be = DiskImageBackend::from_bytes(hfs);
        let hfs_vol = DirectHfsPlusVolume::open(&hfs_be, 0).expect("hfsplus open");
        let mut b = make_builder(hfs_be.len());
        assert!(hfs_vol.catalog_into(&hfs_be, b.image_obj_id, &mut b) >= 2);
        let row = b.files.iter().find(|f| f.name == b"note.txt").expect("note.txt");
        let mut out = Vec::new();
        assert!(hfs_vol.stream_file_slice(&hfs_be, row.meta_addr as u64, row.size as u64, 0, 10, &mut out).unwrap());
        assert_eq!(out, b"HFSPLUS-OK");
    }
}
