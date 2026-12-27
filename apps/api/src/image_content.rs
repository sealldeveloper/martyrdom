use std::{
    collections::{HashMap, HashSet},
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{Read, Result as IoResult, Write},
    path::{Component, Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use base64::Engine as _;
use martyrdom_windows_dpapi::{
    parse_classic_dpapi_blob_metadata, parse_credential_file, parse_vault_policy_file,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use crate::{
    error::{AppError, AppResult},
    image::{TskCatalogTextKind, decode_tsk_catalog_text},
    image_representation::resolve as resolve_image,
    models::DataSourceRecord,
};

pub(crate) mod ad1_catalog;
pub(crate) mod archive_catalog;
pub(crate) mod fatx_catalog;
pub(crate) mod native_fs;
pub(crate) mod zip_catalog;

const DEFAULT_SECTOR_SIZE: u64 = 512;
const MAX_STDERR_BYTES: usize = 256 * 1024;
const MAX_FLS_OUTPUT_BYTES: usize = usize::MAX;
const MAX_ISTAT_OUTPUT_BYTES: usize = usize::MAX;
const EFS_DISCOVERY_CHUNK_SIZE: i64 = 10_000;
const MFT_EFS_PREFILTER_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_FILE_PREFIX_BYTES: usize = 4 * 1024 * 1024;
const EFS_CIPHERTEXT_SECTOR_BYTES: u64 = 512;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, PartialEq, Eq)]
struct TskInvocation {
    segments: Vec<PathBuf>,
    image_type: Option<String>,
    sector_size: u64,
    filesystem_offset_sectors: u64,
    address: String,
    stream_name: Option<String>,
    slack: bool,
    recover_deleted: bool,
    output_prefix_bytes: u64,
}

/// Physical stream identity inside a disk image for hard-link deduplication.
/// Distinct `tsk_files.obj_id` rows that point to the exact same NTFS inode +
/// attribute stream (e.g. WindowsApps/WinSxS files with 2..13+ hard links)
/// produce identical `ImageStreamKey`s and identical byte content.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ImageStreamKey {
    pub fs_offset_sectors: u64,
    pub address: String,
    pub slack: bool,
    pub expected_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TskDirectoryInvocation {
    segments: Vec<PathBuf>,
    sector_size: u64,
    filesystem_offset_sectors: u64,
    metadata_address: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TskMetadataInvocation {
    segments: Vec<PathBuf>,
    sector_size: u64,
    filesystem_offset_sectors: u64,
    metadata_address: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TskBlockInvocation {
    segments: Vec<PathBuf>,
    image_type: Option<String>,
    sector_size: u64,
    filesystem_offset_sectors: u64,
    block_address: u64,
    block_count: u64,
    block_size: u64,
}

trait TskCommandRunner: Send + Sync {
    fn read_range(
        &self,
        program: &OsStr,
        invocation: &TskInvocation,
        offset: u64,
        length: usize,
        timeout: Duration,
    ) -> AppResult<Vec<u8>>;

    fn extract_to(
        &self,
        program: &OsStr,
        invocation: &TskInvocation,
        target: &Path,
        expected_size: u64,
        timeout: Duration,
    ) -> AppResult<()>;

    fn list_directory(
        &self,
        _program: &OsStr,
        _invocation: &TskDirectoryInvocation,
        _timeout: Duration,
    ) -> AppResult<Vec<u8>> {
        Err(AppError::Unavailable(
            "The Sleuth Kit directory enumerator is not configured".into(),
        ))
    }

    fn inspect_file(
        &self,
        _program: &OsStr,
        _invocation: &TskMetadataInvocation,
        _timeout: Duration,
    ) -> AppResult<Vec<u8>> {
        Err(AppError::Unavailable(
            "The Sleuth Kit metadata inspector is not configured".into(),
        ))
    }

    fn extract_blocks_to(
        &self,
        _program: &OsStr,
        _invocation: &TskBlockInvocation,
        _target: &Path,
        _expected_size: u64,
        _timeout: Duration,
    ) -> AppResult<()> {
        Err(AppError::Unavailable(
            "The Sleuth Kit block reader is not configured".into(),
        ))
    }

    /// Stream `$MFT` once via `icat` to identify MFT record addresses that
    /// might hold `$EFS` (`$STANDARD_INFORMATION` encrypted bit `0x4000`,
    /// `$ATTRIBUTE_LIST`, `$LOGGED_UTILITY_STREAM`, or any malformed record).
    /// Returns `Some((suspect_meta_addrs, total_records))` on clean EOF, or
    /// `None` to fall back to per-record `istat`.
    fn scan_mft_efs_candidates(
        &self,
        _program: &OsStr,
        _invocation: &TskInvocation,
        _mft_size: u64,
        _timeout: Duration,
    ) -> Option<(std::collections::HashSet<i64>, i64)> {
        None
    }
}

/// Production command runner with zero Sleuth Kit CLI reliance. All disk-image
/// reads, directory listings, record inspections, and block extractions are
/// served by the built-in pure-Rust engine (`DirectImageCache` / `native_fs`);
/// unsupported constructs fail closed without spawning external binaries.
#[derive(Debug, Default)]
struct NativeOnlyCommandRunner;

impl TskCommandRunner for NativeOnlyCommandRunner {
    fn read_range(
        &self,
        _program: &OsStr,
        _invocation: &TskInvocation,
        _offset: u64,
        _length: usize,
        _timeout: Duration,
    ) -> AppResult<Vec<u8>> {
        Err(AppError::Unavailable(
            "disk-image content construct is not supported by the built-in native filesystem engine"
                .into(),
        ))
    }

    fn extract_to(
        &self,
        _program: &OsStr,
        _invocation: &TskInvocation,
        _target: &Path,
        _expected_size: u64,
        _timeout: Duration,
    ) -> AppResult<()> {
        Err(AppError::Unavailable(
            "disk-image extraction construct is not supported by the built-in native filesystem engine"
                .into(),
        ))
    }

    fn list_directory(
        &self,
        _program: &OsStr,
        _invocation: &TskDirectoryInvocation,
        _timeout: Duration,
    ) -> AppResult<Vec<u8>> {
        Err(AppError::Unavailable(
            "disk-image directory listing construct is not supported by the built-in native filesystem engine"
                .into(),
        ))
    }

    fn inspect_file(
        &self,
        _program: &OsStr,
        _invocation: &TskMetadataInvocation,
        _timeout: Duration,
    ) -> AppResult<Vec<u8>> {
        Err(AppError::Unavailable(
            "disk-image metadata inspection construct is not supported by the built-in native filesystem engine"
                .into(),
        ))
    }

    fn extract_blocks_to(
        &self,
        _program: &OsStr,
        _invocation: &TskBlockInvocation,
        _target: &Path,
        _expected_size: u64,
        _timeout: Duration,
    ) -> AppResult<()> {
        Err(AppError::Unavailable(
            "disk-image block extraction construct is not supported by the built-in native filesystem engine"
                .into(),
        ))
    }
}

#[derive(Debug, Default)]
struct CliTskCommandRunner;

impl TskCommandRunner for CliTskCommandRunner {
    fn read_range(
        &self,
        program: &OsStr,
        invocation: &TskInvocation,
        offset: u64,
        length: usize,
        timeout: Duration,
    ) -> AppResult<Vec<u8>> {
        let mut command = Command::new(program);
        if invocation.slack {
            command.arg("-s");
        }
        if invocation.recover_deleted {
            command.arg("-r");
        }
        command
            .arg("-b")
            .arg(invocation.sector_size.to_string())
            .arg("-o")
            .arg(invocation.filesystem_offset_sectors.to_string());
        if let Some(image_type) = &invocation.image_type {
            command.arg("-i").arg(image_type);
        }
        command
            .args(invocation.segments.iter().map(|s| crate::image::tsk_cli_path(s)))
            .arg(&invocation.address)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let stream_offset = invocation
            .output_prefix_bytes
            .checked_add(offset)
            .ok_or_else(|| AppError::RangeNotSatisfiable("image content offset overflow".into()))?;
        let deadline = Instant::now() + timeout;
        isolate_tsk_process(&mut command);
        let mut child = TskExecution::new(
            command.spawn().map_err(|error| {
                AppError::Unavailable(format!(
                    "could not start The Sleuth Kit content reader '{}': {error}",
                    Path::new(program).display()
                ))
            })?,
            deadline,
        );
        let stdout_receiver = child.start_io("icat", move |stdout| {
            read_bounded_range(stdout, stream_offset, length)
        })?;

        loop {
            let wait = POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now()));
            match stdout_receiver.recv_timeout(wait) {
                Ok(Ok(bytes)) => {
                    child.finish()?;
                    return Ok(bytes);
                }
                Ok(Err(error)) => {
                    let status = wait_until(&mut child, deadline)?;
                    let stderr = child.finish()?;
                    return Err(command_failure(status.success(), &stderr, Some(error)));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let stderr = child.finish()?;
                    return Err(command_failure(
                        false,
                        &stderr,
                        Some(std::io::Error::other(
                            "The Sleuth Kit content reader stopped without returning data",
                        )),
                    ));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }

            if let Some(status) = child.try_wait()? {
                let result = stdout_receiver
                    .recv_timeout(
                        Duration::from_millis(100)
                            .min(deadline.saturating_duration_since(Instant::now())),
                    )
                    .unwrap_or_else(|_| {
                        Err(std::io::Error::other(
                            "The Sleuth Kit content reader produced no bounded result",
                        ))
                    });
                let stderr = child.finish()?;
                return match result {
                    Ok(bytes) if status.success() => Ok(bytes),
                    Ok(_) => Err(command_failure(status.success(), &stderr, None)),
                    Err(error) => Err(command_failure(status.success(), &stderr, Some(error))),
                };
            }

            if Instant::now() >= deadline {
                let stderr = child.finish()?;
                let detail = stderr_detail(&stderr);
                return Err(AppError::Unavailable(format!(
                    "The Sleuth Kit content reader exceeded its {:?} timeout{}{}",
                    timeout,
                    if detail.is_empty() { "" } else { ": " },
                    detail
                )));
            }
        }
    }

    fn inspect_file(
        &self,
        program: &OsStr,
        invocation: &TskMetadataInvocation,
        timeout: Duration,
    ) -> AppResult<Vec<u8>> {
        let mut command = Command::new(program);
        command
            .arg("-r")
            .arg("-b")
            .arg(invocation.sector_size.to_string())
            .arg("-o")
            .arg(invocation.filesystem_offset_sectors.to_string())
            .args(invocation.segments.iter().map(|s| crate::image::tsk_cli_path(s)))
            .arg(invocation.metadata_address.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        run_bounded_tsk_output(command, "istat", MAX_ISTAT_OUTPUT_BYTES, timeout)
    }

    fn scan_mft_efs_candidates(
        &self,
        program: &OsStr,
        invocation: &TskInvocation,
        mft_size: u64,
        timeout: Duration,
    ) -> Option<(std::collections::HashSet<i64>, i64)> {
        let mut command = Command::new(program);
        command
            .arg("-b")
            .arg(invocation.sector_size.to_string())
            .arg("-o")
            .arg(invocation.filesystem_offset_sectors.to_string());
        if let Some(image_type) = &invocation.image_type {
            command.arg("-i").arg(image_type);
        }
        command
            .args(invocation.segments.iter().map(|s| crate::image::tsk_cli_path(s)))
            .arg(&invocation.address)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let deadline = Instant::now() + timeout;
        isolate_tsk_process(&mut command);
        let mut child = TskExecution::new(command.spawn().ok()?, deadline);
        let stdout_receiver = child
            .start_io("icat-mft", move |stdout| {
                scan_mft_stream_for_efs(stdout, mft_size)
            })
            .ok()?;
        loop {
            let wait = POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now()));
            match stdout_receiver.recv_timeout(wait) {
                Ok(Ok(Some(result))) => {
                    let status = wait_until(&mut child, deadline).ok()?;
                    let _ = child.finish();
                    return status.success().then_some(result);
                }
                Ok(_) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let _ = child.finish();
                    return None;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            if Instant::now() >= deadline {
                let _ = child.finish();
                return None;
            }
        }
    }

    fn list_directory(
        &self,
        program: &OsStr,
        invocation: &TskDirectoryInvocation,
        timeout: Duration,
    ) -> AppResult<Vec<u8>> {
        let mut command = Command::new(program);
        command
            .arg("-b")
            .arg(invocation.sector_size.to_string())
            .arg("-o")
            .arg(invocation.filesystem_offset_sectors.to_string())
            .arg("-u")
            .arg("-l")
            .args(invocation.segments.iter().map(|s| crate::image::tsk_cli_path(s)))
            .arg(invocation.metadata_address.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let deadline = Instant::now() + timeout;
        isolate_tsk_process(&mut command);
        let mut child = TskExecution::new(
            command.spawn().map_err(|error| {
                AppError::Unavailable(format!(
                    "could not start The Sleuth Kit directory enumerator '{}': {error}",
                    Path::new(program).display()
                ))
            })?,
            deadline,
        );
        let stdout_receiver = child.start_io("fls", move |stdout| {
            read_limited(stdout, MAX_FLS_OUTPUT_BYTES)
        })?;

        loop {
            let wait = POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now()));
            match stdout_receiver.recv_timeout(wait) {
                Ok(Err(error)) => {
                    let stderr = child.finish()?;
                    return Err(command_failure(false, &stderr, Some(error)));
                }
                Ok(Ok(output)) => {
                    let status = wait_until(&mut child, deadline)?;
                    let stderr = child.finish()?;
                    return if status.success() {
                        Ok(output)
                    } else {
                        Err(command_failure(false, &stderr, None))
                    };
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let stderr = child.finish()?;
                    return Err(command_failure(
                        false,
                        &stderr,
                        Some(std::io::Error::other(
                            "The Sleuth Kit directory enumerator stopped without output",
                        )),
                    ));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            if let Some(status) = child.try_wait()? {
                let output = stdout_receiver
                    .recv_timeout(
                        Duration::from_millis(100)
                            .min(deadline.saturating_duration_since(Instant::now())),
                    )
                    .unwrap_or_else(|_| {
                        Err(std::io::Error::other(
                            "The Sleuth Kit directory enumerator produced no bounded result",
                        ))
                    });
                let stderr = child.finish()?;
                return match output {
                    Ok(output) if status.success() => Ok(output),
                    Ok(_) => Err(command_failure(false, &stderr, None)),
                    Err(error) => Err(command_failure(false, &stderr, Some(error))),
                };
            }
            if Instant::now() >= deadline {
                let stderr = child.finish()?;
                return Err(AppError::Unavailable(format!(
                    "The Sleuth Kit directory enumerator exceeded its {:?} timeout{}{}",
                    timeout,
                    if stderr.is_empty() { "" } else { ": " },
                    stderr_detail(&stderr)
                )));
            }
        }
    }

    fn extract_to(
        &self,
        program: &OsStr,
        invocation: &TskInvocation,
        target: &Path,
        expected_size: u64,
        timeout: Duration,
    ) -> AppResult<()> {
        let result = (|| -> AppResult<()> {
            let mut command = Command::new(program);
            if invocation.slack {
                command.arg("-s");
            }
            if invocation.recover_deleted {
                command.arg("-r");
            }
            command
                .arg("-b")
                .arg(invocation.sector_size.to_string())
                .arg("-o")
                .arg(invocation.filesystem_offset_sectors.to_string());
            if let Some(image_type) = &invocation.image_type {
                command.arg("-i").arg(image_type);
            }
            command
                .args(invocation.segments.iter().map(|s| crate::image::tsk_cli_path(s)))
                .arg(&invocation.address)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let deadline = Instant::now() + timeout;
            isolate_tsk_process(&mut command);
            let mut child = TskExecution::new(
                command.spawn().map_err(|error| {
                    AppError::Unavailable(format!(
                        "could not start The Sleuth Kit content reader '{}': {error}",
                        Path::new(program).display()
                    ))
                })?,
                deadline,
            );
            let output_prefix_bytes = invocation.output_prefix_bytes;
            let target = target.to_owned();
            let stdout_receiver = child.start_io("icat", move |stdout| {
                stream_exact_to_file(stdout, output_prefix_bytes, expected_size, &target)
            })?;

            loop {
                // Wake as soon as the bounded output is staged instead of
                // adding up to a full polling interval to every icat call.
                let wait = POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now()));
                match stdout_receiver.recv_timeout(wait) {
                    Ok(Ok(())) => {
                        // Output can finish while the reader is waiting even
                        // after icat exited unsuccessfully. Never accept a
                        // known failed process merely because its byte count
                        // happened to match before the next status probe.
                        // Give a process that has finished producing bytes a
                        // short, deadline-bounded chance to report its exit
                        // status. Still terminate one that stalls afterward,
                        // as the previous bounded-output contract did.
                        let exit_deadline =
                            deadline.min(Instant::now() + Duration::from_millis(20));
                        let status = (|| -> AppResult<Option<std::process::ExitStatus>> {
                            loop {
                                if let Some(status) = child.try_wait()? {
                                    return Ok(Some(status));
                                }
                                if Instant::now() >= exit_deadline {
                                    return Ok(None);
                                }
                                thread::sleep(Duration::from_micros(100));
                            }
                        })();
                        let stderr = child.finish()?;
                        return if status?.is_some_and(|status| !status.success()) {
                            Err(command_failure(false, &stderr, None))
                        } else {
                            Ok(())
                        };
                    }
                    Ok(Err(error)) => {
                        let status = wait_until(&mut child, deadline)?;
                        let stderr = child.finish()?;
                        return Err(command_failure(status.success(), &stderr, Some(error)));
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        let stderr = child.finish()?;
                        return Err(command_failure(
                            false,
                            &stderr,
                            Some(std::io::Error::other(
                                "The Sleuth Kit content reader stopped without staging data",
                            )),
                        ));
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }

                if let Some(status) = child.try_wait()? {
                    let output = stdout_receiver
                        .recv_timeout(
                            Duration::from_millis(100)
                                .min(deadline.saturating_duration_since(Instant::now())),
                        )
                        .unwrap_or_else(|_| {
                            Err(std::io::Error::other(
                                "The Sleuth Kit content reader produced no staged result",
                            ))
                        });
                    let stderr = child.finish()?;
                    return match output {
                        Ok(()) if status.success() => Ok(()),
                        Ok(()) => Err(command_failure(status.success(), &stderr, None)),
                        Err(error) => Err(command_failure(status.success(), &stderr, Some(error))),
                    };
                }

                if Instant::now() >= deadline {
                    let stderr = child.finish()?;
                    let detail = stderr_detail(&stderr);
                    return Err(AppError::Unavailable(format!(
                        "The Sleuth Kit staging reader exceeded its {:?} timeout{}{}",
                        timeout,
                        if detail.is_empty() { "" } else { ": " },
                        detail
                    )));
                }
            }
        })();
        if result.is_err() {
            let _ = fs::remove_file(target);
        }
        result
    }

    fn extract_blocks_to(
        &self,
        program: &OsStr,
        invocation: &TskBlockInvocation,
        target: &Path,
        expected_size: u64,
        timeout: Duration,
    ) -> AppResult<()> {
        let result = (|| -> AppResult<()> {
            let calculated_size = invocation
                .block_count
                .checked_mul(invocation.block_size)
                .ok_or_else(|| {
                    AppError::Conflict("unallocated block range size overflow".into())
                })?;
            if calculated_size != expected_size {
                return Err(AppError::Conflict(
                    "unallocated block range no longer matches its catalogued byte length".into(),
                ));
            }
            let mut command = Command::new(program);
            command
                .arg("-b")
                .arg(invocation.sector_size.to_string())
                .arg("-o")
                .arg(invocation.filesystem_offset_sectors.to_string());
            if let Some(image_type) = &invocation.image_type {
                command.arg("-i").arg(image_type);
            }
            command
                .args(invocation.segments.iter().map(|s| crate::image::tsk_cli_path(s)))
                .arg(invocation.block_address.to_string())
                .arg(invocation.block_count.to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let deadline = Instant::now() + timeout;
            isolate_tsk_process(&mut command);
            let mut child = TskExecution::new(
                command.spawn().map_err(|error| {
                    AppError::Unavailable(format!(
                        "could not start The Sleuth Kit block reader '{}': {error}",
                        Path::new(program).display()
                    ))
                })?,
                deadline,
            );
            let target = target.to_owned();
            let stdout_receiver = child.start_io("blkcat", move |stdout| {
                stream_exact_to_file(stdout, 0, expected_size, &target)
            })?;

            loop {
                let wait = POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now()));
                match stdout_receiver.recv_timeout(wait) {
                    Ok(Ok(())) => {
                        child.finish()?;
                        return Ok(());
                    }
                    Ok(Err(error)) => {
                        let status = wait_until(&mut child, deadline)?;
                        let stderr = child.finish()?;
                        return Err(command_failure(status.success(), &stderr, Some(error)));
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        let stderr = child.finish()?;
                        return Err(command_failure(
                            false,
                            &stderr,
                            Some(std::io::Error::other(
                                "The Sleuth Kit block reader stopped without staging data",
                            )),
                        ));
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                }
                if let Some(status) = child.try_wait()? {
                    let output = stdout_receiver
                        .recv_timeout(
                            Duration::from_millis(100)
                                .min(deadline.saturating_duration_since(Instant::now())),
                        )
                        .unwrap_or_else(|_| {
                            Err(std::io::Error::other(
                                "The Sleuth Kit block reader produced no staged result",
                            ))
                        });
                    let stderr = child.finish()?;
                    return match output {
                        Ok(()) if status.success() => Ok(()),
                        Ok(()) => Err(command_failure(false, &stderr, None)),
                        Err(error) => Err(command_failure(status.success(), &stderr, Some(error))),
                    };
                }
                if Instant::now() >= deadline {
                    let stderr = child.finish()?;
                    return Err(AppError::Unavailable(format!(
                        "The Sleuth Kit block reader exceeded its {:?} timeout{}{}",
                        timeout,
                        if stderr.is_empty() { "" } else { ": " },
                        stderr_detail(&stderr)
                    )));
                }
            }
        })();
        if result.is_err() {
            let _ = fs::remove_file(target);
        }
        result
    }
}

fn isolate_tsk_process(command: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    crate::configure_background_child(command);
    #[cfg(not(any(unix, windows)))]
    let _ = command;
}

struct TskIoControl {
    stopped: AtomicBool,
    deadline: Instant,
}

impl TskIoControl {
    fn check(&self) -> IoResult<()> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "The Sleuth Kit pipe I/O stopped",
            ));
        }
        if Instant::now() >= self.deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "The Sleuth Kit pipe I/O deadline exceeded",
            ));
        }
        Ok(())
    }
}

struct TskPipe<T> {
    inner: T,
    control: Arc<TskIoControl>,
    #[cfg(unix)]
    fd: libc::c_int,
}

// Nonblocking owned Unix pipes make cancellation independent of peer EOF, even
// when another process retains a writer. Non-Unix retains owned joins and direct
// child cleanup, but native cancellable I/O / inherited-handle containment is not
// established here: a blocking native read can delay cleanup indefinitely.
#[cfg(unix)]
fn tsk_pipe<T: std::os::fd::AsRawFd>(inner: T, control: Arc<TskIoControl>) -> IoResult<TskPipe<T>> {
    let fd = inner.as_raw_fd();
    // SAFETY: inner owns the live descriptor throughout these calls and the
    // reader task's lifetime; preserve existing flags and enable nonblocking I/O.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(TskPipe { inner, control, fd })
}

#[cfg(not(unix))]
fn tsk_pipe<T>(inner: T, control: Arc<TskIoControl>) -> IoResult<TskPipe<T>> {
    Ok(TskPipe { inner, control })
}

impl<T: Read> Read for TskPipe<T> {
    fn read(&mut self, buffer: &mut [u8]) -> IoResult<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            self.control.check()?;
            match self.inner.read(buffer) {
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    #[cfg(unix)]
                    {
                        let mut pollfd = libc::pollfd {
                            fd: self.fd,
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        // SAFETY: this task owns inner and hence fd. The short
                        // poll bounds stop latency without requiring peer EOF.
                        let result = unsafe { libc::poll(&mut pollfd, 1, 10) };
                        if result < 0 {
                            let error = std::io::Error::last_os_error();
                            if error.kind() != std::io::ErrorKind::Interrupted {
                                return Err(error);
                            }
                        }
                    }
                    #[cfg(not(unix))]
                    thread::sleep(POLL_INTERVAL);
                }
                result => return result,
            }
        }
    }
}

// Own the child immediately after spawn, before any fallible capture/thread
// setup. Every exit (including unwinding) cancels and joins all pipe tasks before
// releasing staging ownership. Filesystem open/write/flush/metadata and child
// reap may enter uninterruptible kernel I/O: deadlines cannot hard-bound that
// work. Cleanup deliberately retains the caller's activity/permit ownership
// until it actually completes, rather than detaching a staging writer.
// A private process group is not containment for arbitrary escaped descendants;
// on Unix, cancelling owned pipes bounds retained-descriptor waits, not kernel
// filesystem I/O. This is not cgroup/process-tree containment.
struct TskExecution {
    child: Child,
    unreaped: bool,
    status: Option<std::process::ExitStatus>,
    #[cfg(unix)]
    group_signalled: bool,
    io: Arc<TskIoControl>,
    stdout_reader: Option<thread::JoinHandle<()>>,
    stderr_reader: Option<thread::JoinHandle<Vec<u8>>>,
}

impl TskExecution {
    fn new(child: Child, deadline: Instant) -> Self {
        Self {
            child,
            unreaped: true,
            status: None,
            #[cfg(unix)]
            group_signalled: false,
            io: Arc::new(TskIoControl {
                stopped: AtomicBool::new(false),
                deadline,
            }),
            stdout_reader: None,
            stderr_reader: None,
        }
    }

    fn start_io<T, F>(
        &mut self,
        name: &str,
        read_stdout: F,
    ) -> AppResult<mpsc::Receiver<IoResult<T>>>
    where
        T: Send + 'static,
        F: FnOnce(TskPipe<std::process::ChildStdout>) -> IoResult<T> + Send + 'static,
    {
        let stdout = self
            .child
            .stdout
            .take()
            .ok_or_else(|| AppError::Internal(format!("{name} stdout was not captured")))?;
        let stderr = self
            .child
            .stderr
            .take()
            .ok_or_else(|| AppError::Internal(format!("{name} stderr was not captured")))?;
        let stdout = tsk_pipe(stdout, self.io.clone())?;
        let stderr = tsk_pipe(stderr, self.io.clone())?;
        // Exactly one send into a capacity-one channel cannot pin a cleanup
        // join, even when the receiver remains live but is no longer read.
        let (sender, receiver) = mpsc::sync_channel(1);
        self.stdout_reader = Some(
            thread::Builder::new()
                .name(format!("{name}-stdout"))
                .spawn(move || {
                    let _ = sender.send(read_stdout(stdout));
                })?,
        );
        self.stderr_reader = Some(
            thread::Builder::new()
                .name(format!("{name}-stderr"))
                .spawn(move || read_bounded(stderr, MAX_STDERR_BYTES))?,
        );
        Ok(receiver)
    }

    fn stop_io(&self) {
        self.io.stopped.store(true, Ordering::Release);
    }

    #[cfg(unix)]
    fn observe_exit(&mut self) -> IoResult<bool> {
        loop {
            // SAFETY: waitid writes this initialized siginfo; WNOWAIT observes
            // without releasing the leader PID used to identify our group.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let result = unsafe {
                libc::waitid(
                    libc::P_PID,
                    self.child.id() as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if result == 0 {
                return Ok(info.si_signo != 0);
            }
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if error.raw_os_error() == Some(libc::ECHILD) {
                // Fail closed if ownership was lost to an external reaper:
                // neither the PID nor numeric PGID is safe to signal now.
                self.unreaped = false;
            }
            return Err(error);
        }
    }

    #[cfg(unix)]
    fn signal_group(&mut self) {
        if !self.group_signalled && self.unreaped {
            // SAFETY: all production callers use process_group(0). Call only
            // after waitid(WNOWAIT), and at most once before reaping; the
            // unreaped leader prevents signalling an unrelated reused PGID.
            unsafe {
                libc::kill(-(self.child.id() as libc::pid_t), libc::SIGKILL);
            }
            self.group_signalled = true;
        }
    }

    fn try_wait(&mut self) -> IoResult<Option<std::process::ExitStatus>> {
        if let Some(status) = self.status {
            return Ok(Some(status));
        }
        if !self.unreaped {
            return Err(std::io::Error::other(
                "The Sleuth Kit child was already reaped",
            ));
        }
        #[cfg(unix)]
        {
            if !self.observe_exit()? {
                return Ok(None);
            }
            self.signal_group();
        }
        let status = self.child.try_wait()?;
        if let Some(status) = status {
            self.status = Some(status);
            self.unreaped = false;
        }
        Ok(status)
    }

    fn terminate_and_wait(&mut self) -> IoResult<()> {
        if !self.unreaped {
            return if self.status.is_some() {
                Ok(())
            } else {
                Err(std::io::Error::other(
                    "The Sleuth Kit child reap ownership was lost",
                ))
            };
        }
        #[cfg(unix)]
        let group_result = {
            // Even on cleanup, observe before signalling; never probe/reap with
            // Child::try_wait first and then risk killing a reused group ID.
            let observed = self.observe_exit();
            if observed.is_ok() {
                self.signal_group();
            }
            if !self.unreaped {
                return observed.map(|_| ());
            }
            observed.map(|_| ())
        };
        // Also cover a direct child that changed its own process group/session.
        let _ = self.child.kill();
        loop {
            match self.child.wait() {
                Ok(status) => {
                    self.status = Some(status);
                    self.unreaped = false;
                    // A failed group-ownership probe must not turn bounded
                    // output into false success, even if direct reap worked.
                    #[cfg(unix)]
                    group_result?;
                    return Ok(());
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    #[cfg(unix)]
                    if error.raw_os_error() == Some(libc::ECHILD) {
                        self.unreaped = false;
                    }
                    return Err(error);
                }
            }
        }
    }

    fn finish(&mut self) -> AppResult<Vec<u8>> {
        self.stop_io();
        let reaped = self.terminate_and_wait();
        let stdout_panicked = self
            .stdout_reader
            .take()
            .is_some_and(|task| task.join().is_err());
        let stderr = self
            .stderr_reader
            .take()
            .map(thread::JoinHandle::join)
            .transpose();
        // Join both tasks even when termination/reap or either reader failed.
        reaped?;
        if stdout_panicked || stderr.is_err() {
            return Err(AppError::Unavailable(
                "The Sleuth Kit pipe reader panicked".into(),
            ));
        }
        Ok(stderr.ok().flatten().unwrap_or_default())
    }
}

impl Drop for TskExecution {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

fn run_bounded_tsk_output(
    mut command: Command,
    label: &'static str,
    maximum_bytes: usize,
    timeout: Duration,
) -> AppResult<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    isolate_tsk_process(&mut command);
    let mut child = TskExecution::new(
        command.spawn().map_err(|error| {
            AppError::Unavailable(format!("could not start The Sleuth Kit {label}: {error}"))
        })?,
        deadline,
    );
    let output = child.start_io(label, move |stdout| read_limited(stdout, maximum_bytes))?;
    loop {
        let wait = POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now()));
        match output.recv_timeout(wait) {
            Ok(Ok(bytes)) => {
                let status = wait_until(&mut child, deadline)?;
                let stderr = child.finish()?;
                return if status.success() {
                    Ok(bytes)
                } else {
                    Err(command_failure(false, &stderr, None))
                };
            }
            Ok(Err(error)) => {
                let stderr = child.finish()?;
                return Err(command_failure(false, &stderr, Some(error)));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let stderr = child.finish()?;
                return Err(command_failure(
                    false,
                    &stderr,
                    Some(std::io::Error::other(format!(
                        "The Sleuth Kit {label} stopped without returning data"
                    ))),
                ));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if Instant::now() >= deadline {
            let stderr = child.finish()?;
            return Err(AppError::Unavailable(format!(
                "The Sleuth Kit {label} exceeded its {timeout:?} timeout{}{}",
                if stderr.is_empty() { "" } else { ": " },
                stderr_detail(&stderr)
            )));
        }
    }
}

fn wait_until(child: &mut TskExecution, deadline: Instant) -> AppResult<std::process::ExitStatus> {
    let mut delay = Duration::from_millis(1);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(AppError::Unavailable(
                "The Sleuth Kit content reader timed out after incomplete output".into(),
            ));
        }
        thread::sleep(delay.min(remaining));
        delay = match delay.as_millis() {
            1 => Duration::from_millis(2),
            2 => Duration::from_millis(5),
            _ => POLL_INTERVAL,
        };
    }
}

fn command_failure(success: bool, stderr: &[u8], read_error: Option<std::io::Error>) -> AppError {
    let detail = stderr_detail(stderr);
    let read_detail = read_error
        .map(|error| error.to_string())
        .unwrap_or_default();
    let combined = match (detail.is_empty(), read_detail.is_empty()) {
        (false, false) => format!("{detail}; {read_detail}"),
        (false, true) => detail,
        (true, false) => read_detail,
        (true, true) if success => "the requested range was not produced".into(),
        (true, true) => "icat exited unsuccessfully".into(),
    };
    AppError::Unavailable(format!(
        "The Sleuth Kit could not read this image-backed file: {combined}"
    ))
}

fn stderr_detail(stderr: &[u8]) -> String {
    String::from_utf8_lossy(stderr).trim().to_owned()
}

fn read_bounded_range(mut reader: impl Read, mut offset: u64, length: usize) -> IoResult<Vec<u8>> {
    let mut discard = [0_u8; 64 * 1024];
    while offset > 0 {
        let requested = usize::try_from(offset.min(discard.len() as u64)).unwrap_or(discard.len());
        let read = reader.read(&mut discard[..requested])?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "file ended before the requested offset",
            ));
        }
        offset -= read as u64;
    }

    let mut bytes = vec![0_u8; length];
    let mut filled = 0;
    while filled < length {
        let read = reader.read(&mut bytes[filled..])?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "file ended before the requested range was complete",
            ));
        }
        filled += read;
    }
    Ok(bytes)
}

fn stream_exact_to_file(
    mut reader: impl Read,
    mut offset: u64,
    expected_size: u64,
    target: &Path,
) -> IoResult<()> {
    let mut discard = [0_u8; 64 * 1024];
    while offset > 0 {
        let requested = usize::try_from(offset.min(discard.len() as u64)).unwrap_or(discard.len());
        let read = reader.read(&mut discard[..requested])?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "file ended before the staged content offset",
            ));
        }
        offset -= read as u64;
    }

    let mut target_file = open_staging_target(target)?;
    let mut remaining = expected_size;
    let mut buffer = [0_u8; 64 * 1024];
    while remaining > 0 {
        let requested = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
        let read = reader.read(&mut buffer[..requested])?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "file ended before the staged content was complete",
            ));
        }
        target_file.write_all(&buffer[..read])?;
        remaining -= read as u64;
    }
    target_file.flush()?;
    let actual_size = target_file.metadata()?.len();
    if actual_size != expected_size {
        return Err(std::io::Error::other(format!(
            "staged file size mismatch: expected {expected_size}, wrote {actual_size}"
        )));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_staging_target(path: &Path) -> IoResult<File> {
    use std::os::unix::fs::OpenOptionsExt;

    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(not(target_os = "linux"))]
fn open_staging_target(path: &Path) -> IoResult<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

fn stage_bitlocker_object(
    leases: &crate::bitlocker::BitlockerLeases,
    source_id: &str,
    object_id: &str,
    expected_logical_size: u64,
    materialized_size: u64,
    target: &Path,
) -> AppResult<()> {
    if materialized_size > expected_logical_size {
        return Err(AppError::RangeNotSatisfiable(
            "BitLocker staging length exceeds the catalogued file size".into(),
        ));
    }
    let mut output = open_staging_target(target)?;
    let result = (|| -> AppResult<()> {
        let mut offset = 0_u64;
        while offset < materialized_size {
            let request = usize::try_from((materialized_size - offset).min(1024 * 1024))
                .unwrap_or(1024 * 1024);
            let bytes = leases.read(source_id, object_id, offset, request)?;
            if bytes.is_empty() || bytes.len() > request {
                return Err(AppError::Unavailable(
                    "BitLocker worker returned an incomplete staged file".into(),
                ));
            }
            output.write_all(&bytes)?;
            offset += bytes.len() as u64;
        }
        output.flush()?;
        if output.metadata()?.len() != materialized_size {
            return Err(AppError::Conflict(
                "staged BitLocker file failed its final size check".into(),
            ));
        }
        Ok(())
    })();
    if result.is_err() {
        drop(output);
        let _ = fs::remove_file(target);
    }
    result
}

fn prefix_target_matches_handle(file: &File, path: &Path) -> IoResult<bool> {
    let opened = file.metadata()?;
    let current = fs::symlink_metadata(path)?;
    if current.file_type().is_symlink() || !current.is_file() {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(opened.dev() == current.dev() && opened.ino() == current.ino())
    }
    #[cfg(not(unix))]
    {
        // Exclusive creation establishes ownership on platforms without a
        // portable inode identity. The controlled staging tree is coordinator
        // owned, as for the existing full-file extraction boundary.
        Ok(opened.len() == current.len()
            && opened.created()? == current.created()?
            && opened.modified()? == current.modified()?)
    }
}

fn read_limited(mut reader: impl Read, limit: usize) -> IoResult<Vec<u8>> {
    let mut bytes = Vec::with_capacity(limit.min(8 * 1024));
    let mut buffer = [0_u8; 8 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            return Ok(bytes);
        }
        if bytes.len().saturating_add(read) > limit {
            return Err(std::io::Error::other(format!(
                "command output exceeded the {limit}-byte limit"
            )));
        }
        bytes.extend_from_slice(&buffer[..read]);
    }
}

fn read_bounded(mut reader: impl Read, limit: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(limit.min(8 * 1024));
    let mut buffer = [0_u8; 8 * 1024];
    let mut truncated = false;
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => read,
        };
        let remaining = limit.saturating_sub(bytes.len());
        let retained = read.min(remaining);
        bytes.extend_from_slice(&buffer[..retained]);
        truncated |= retained < read;
    }
    if truncated {
        bytes.extend_from_slice(b"\n[stderr truncated]");
    }
    bytes
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedFileCandidate {
    /// Stable catalog-bound identity. The value contains no host evidence path.
    pub id: String,
    pub source_object_id: i64,
    pub filesystem_id: String,
    pub filesystem_offset_sectors: u64,
    pub sector_size: u64,
    pub metadata_address: u64,
    pub metadata_sequence: Option<u64>,
    pub attribute_type: Option<u32>,
    pub attribute_id: Option<u16>,
    pub logical_path: String,
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnallocatedRange {
    /// Stable identifier scoped to the data source and backed by one exact
    /// `tsk_file_layout` row.
    pub id: String,
    /// Absolute logical byte offset in the source image.
    pub source_offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifiedUnallocatedRange {
    public: UnallocatedRange,
    filesystem_offset: u64,
    sector_size: u64,
    block_size: u64,
    block_address: u64,
    block_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageCompanion {
    pub file_id: String,
    pub name: String,
    pub source_path: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElectronImageGroup {
    pub companions: Vec<ImageCompanion>,
    pub profile_path: String,
    pub app: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpapiImageGroup {
    pub companions: Vec<ImageCompanion>,
    pub context_path: String,
}

/// One allocated NTFS file with exactly one unnamed `$DATA` attribute and one
/// same-record `$LOGGED_UTILITY_STREAM:$EFS` attribute. The opaque file IDs are
/// revalidated against the image catalog immediately before extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EfsImageGroup {
    pub data_file_id: String,
    pub efs_file_id: String,
    pub name: String,
    pub source_path: String,
    pub logical_size: u64,
    pub ciphertext_size: u64,
    pub efs_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageNamedStream {
    pub file_id: String,
    pub parent_file_id: Option<String>,
    pub name: String,
    pub source_path: String,
    pub size: u64,
}

const MAX_CATALOG_POOL_CONNECTIONS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CatalogFileIdentity {
    len: u64,
    modified_ns: Option<u128>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

impl CatalogFileIdentity {
    fn from_path(path: &Path) -> AppResult<Self> {
        let metadata = fs::symlink_metadata(path).map_err(|error| {
            AppError::Conflict(format!("image catalog is not available: {error}"))
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(AppError::Conflict(
                "image catalog is not a real regular file".into(),
            ));
        }
        let modified_ns = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_nanos());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Ok(Self {
                len: metadata.len(),
                modified_ns,
                dev: metadata.dev(),
                ino: metadata.ino(),
                ctime: metadata.ctime(),
                ctime_nsec: metadata.ctime_nsec(),
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {
                len: metadata.len(),
                modified_ns,
            })
        }
    }
}

struct PooledCatalogConnection {
    key: (PathBuf, CatalogFileIdentity),
    connection: Connection,
}

#[derive(Default)]
struct CatalogConnectionPool {
    idle: std::sync::Mutex<Vec<PooledCatalogConnection>>,
}

struct CatalogConnectionGuard {
    pool: Arc<CatalogConnectionPool>,
    entry: Option<PooledCatalogConnection>,
}

impl std::ops::Deref for CatalogConnectionGuard {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        &self
            .entry
            .as_ref()
            .expect("pooled catalog connection present")
            .connection
    }
}

impl Drop for CatalogConnectionGuard {
    fn drop(&mut self) {
        if let Some(entry) = self.entry.take()
            && CatalogFileIdentity::from_path(&entry.key.0)
                .is_ok_and(|current| current == entry.key.1)
            && let Ok(mut idle) = self.pool.idle.lock()
        {
            if idle.len() >= MAX_CATALOG_POOL_CONNECTIONS {
                idle.remove(0);
            }
            idle.push(entry);
        }
    }
}

impl CatalogConnectionPool {
    fn checkout(self: &Arc<Self>, catalog_path: &Path) -> AppResult<CatalogConnectionGuard> {
        let identity = CatalogFileIdentity::from_path(catalog_path)?;
        let key = (catalog_path.to_path_buf(), identity);
        if let Ok(mut idle) = self.idle.lock() {
            idle.retain(|entry| entry.key.0 != key.0 || entry.key.1 == key.1);
            if let Some(position) = idle.iter().rposition(|entry| entry.key == key) {
                let entry = idle.remove(position);
                return Ok(CatalogConnectionGuard {
                    pool: Arc::clone(self),
                    entry: Some(entry),
                });
            }
        }
        let connection = Connection::open_with_flags(
            catalog_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        Ok(CatalogConnectionGuard {
            pool: Arc::clone(self),
            entry: Some(PooledCatalogConnection { key, connection }),
        })
    }

    fn invalidate(&self, catalog_path: &Path) {
        if let Ok(mut idle) = self.idle.lock() {
            idle.retain(|entry| entry.key.0 != catalog_path);
        }
    }
}

#[derive(Clone, Debug)]
enum CachedStreamName {
    DefaultEmpty,
    Named(Box<str>),
    NonUtf8,
}

#[derive(Clone, Debug)]
struct CachedCatalogInvocation {
    filesystem_offset_sectors: u64,
    sector_size: u64,
    metadata_address: u64,
    attribute_type: Option<u32>,
    attribute_id: Option<u32>,
    size: u64,
    slack: bool,
    output_prefix_bytes: u64,
    stream_name: CachedStreamName,
}

impl CachedCatalogInvocation {
    fn to_tsk_invocation(&self) -> TskInvocation {
        let address = match (self.attribute_type, self.attribute_id) {
            (Some(attr_type), Some(attr_id)) if attr_type > 0 => {
                format!("{}-{attr_type}-{attr_id}", self.metadata_address)
            }
            _ => self.metadata_address.to_string(),
        };
        let stream_name = match &self.stream_name {
            CachedStreamName::DefaultEmpty => Some(String::new()),
            CachedStreamName::Named(s) => Some(s.to_string()),
            CachedStreamName::NonUtf8 => None,
        };
        TskInvocation {
            segments: Vec::new(),
            image_type: None,
            sector_size: self.sector_size,
            filesystem_offset_sectors: self.filesystem_offset_sectors,
            address,
            stream_name,
            slack: self.slack,
            recover_deleted: false,
            output_prefix_bytes: self.output_prefix_bytes,
        }
    }
}

enum CachedInvocationLookup {
    Hit(TskInvocation),
    SizeMismatch,
    NotReadable,
    Uncached,
}

type CachedSessionIndex = (
    PathBuf,
    CatalogFileIdentity,
    Arc<HashMap<i64, CachedCatalogInvocation>>,
);

pub struct ImageExtractSession {
    catalog_path: PathBuf,
    spec: crate::image::DiskImageSpec,
    invocations: Option<Arc<HashMap<i64, CachedCatalogInvocation>>>,
    opened_image: Option<Arc<crate::direct_image::OpenedImage>>,
}

impl ImageExtractSession {
    fn lookup_cached_invocation(
        &self,
        locator: &ImageLocator,
        expected_size: u64,
    ) -> CachedInvocationLookup {
        let ImageLocator::Catalog(object_id) = locator else {
            return CachedInvocationLookup::Uncached;
        };
        let Some(map) = self.invocations.as_ref() else {
            return CachedInvocationLookup::Uncached;
        };
        match map.get(object_id) {
            Some(entry) if entry.size == expected_size => {
                CachedInvocationLookup::Hit(entry.to_tsk_invocation())
            }
            Some(_) => CachedInvocationLookup::SizeMismatch,
            // The preloaded map is exhaustive over all readable allocated regular
            // (`type=0`) and slack (`type=7`) catalog objects; anything absent is
            // unallocated, virtual, carved, layout, directory, or missing a base file.
            None => CachedInvocationLookup::NotReadable,
        }
    }

    /// Returns a physical-locality sort key `(fs_offset_sectors, metadata_address)`
    /// for MFT-sequential disk/EWF access during bulk streaming scans.
    pub(crate) fn locality_sort_key(&self, source_id: &str, file_id: &str) -> (u64, u64) {
        if let Some(map) = self.invocations.as_ref()
            && let Ok(ImageLocator::Catalog(object_id)) = parse_image_locator(source_id, file_id)
            && let Some(entry) = map.get(&object_id)
        {
            return (entry.filesystem_offset_sectors, entry.metadata_address);
        }
        let fallback = file_id
            .rsplit(':')
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(u64::MAX);
        (u64::MAX, fallback)
    }
}

fn preload_allocated_catalog_invocations(
    connection: &Connection,
) -> AppResult<HashMap<i64, CachedCatalogInvocation>> {
    let mut fs_offsets: HashMap<i64, u64> = HashMap::new();
    {
        let mut stmt = connection.prepare("SELECT obj_id, img_offset FROM tsk_fs_info")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let obj_id: i64 = row.get(0)?;
            let offset: Option<i64> = row.get(1)?;
            if let Some(off) = offset.and_then(|v| u64::try_from(v).ok()) {
                fs_offsets.insert(obj_id, off);
            }
        }
    }
    let mut img_sectors: HashMap<i64, u64> = HashMap::new();
    {
        let mut stmt =
            connection.prepare("SELECT obj_id, COALESCE(NULLIF(ssize,0),512) FROM tsk_image_info")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let obj_id: i64 = row.get(0)?;
            let ssize: i64 = row.get(1)?;
            let sector = u64::try_from(ssize)
                .ok()
                .filter(|v| *v > 0)
                .unwrap_or(DEFAULT_SECTOR_SIZE);
            img_sectors.insert(obj_id, sector);
        }
    }

    struct PendingSlack {
        obj_id: i64,
        stream_key: (i64, i64, i64, i64),
        filesystem_offset_sectors: u64,
        sector_size: u64,
        metadata_address: u64,
        attribute_type: Option<u32>,
        attribute_id: Option<u32>,
        size: u64,
        stream_name: CachedStreamName,
    }

    let mut map: HashMap<i64, CachedCatalogInvocation> = HashMap::new();
    // Matches `LOAD_INVOCATION_SQL`'s `ORDER BY base.obj_id LIMIT 1` base-file lookup
    // for `type=7` slack pseudo-files without running per-row correlated subqueries.
    let mut base_size_by_stream: HashMap<(i64, i64, i64, i64), (i64, i64)> = HashMap::new();
    let mut pending_slack: Vec<PendingSlack> = Vec::new();

    let mut stmt = connection.prepare(
        "SELECT obj_id, type, fs_obj_id, data_source_obj_id, attr_type, attr_id, meta_addr, \
                COALESCE(size,0), COALESCE(has_layout,0), COALESCE(dir_type,0), \
                COALESCE(meta_type,0), COALESCE(dir_flags,0), COALESCE(meta_flags,0), \
                CASE WHEN instr(CAST(COALESCE(name,'') AS BLOB), X'3A') > 0 \
                     THEN CAST(name AS BLOB) ELSE NULL END \
         FROM tsk_files \
         WHERE type IN (0, 7) AND fs_obj_id IS NOT NULL AND meta_addr>=0",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let obj_id: i64 = row.get(0)?;
        let db_type: i64 = row.get(1)?;
        let fs_obj_id: i64 = row.get(2)?;
        let ds_obj_id: Option<i64> = row.get(3)?;
        let attr_type: Option<i64> = row.get(4)?;
        let attr_id: Option<i64> = row.get(5)?;
        let meta_addr: i64 = row.get(6)?;
        let size_raw: i64 = row.get(7)?;
        let has_layout: i64 = row.get(8)?;
        let dir_type: i64 = row.get(9)?;
        let meta_type: i64 = row.get(10)?;
        let dir_flags: i64 = row.get(11)?;
        let meta_flags: i64 = row.get(12)?;
        let ads_blob: Option<Vec<u8>> = row.get(13)?;

        let stream_key = (
            fs_obj_id,
            meta_addr,
            attr_type.unwrap_or(-1),
            attr_id.unwrap_or(-1),
        );
        if db_type == 0 {
            base_size_by_stream
                .entry(stream_key)
                .and_modify(|existing| {
                    if obj_id < existing.0 {
                        *existing = (obj_id, size_raw);
                    }
                })
                .or_insert((obj_id, size_raw));
        }

        if has_layout != 0
            || meta_type != 1
            || dir_type == 3
            || (dir_flags & 2) != 0
            || (meta_flags & 2) != 0
            || size_raw < 0
        {
            continue;
        }
        let Some(&fs_offset) = fs_offsets.get(&fs_obj_id) else {
            continue;
        };
        let sector_size = ds_obj_id
            .and_then(|id| img_sectors.get(&id).copied())
            .unwrap_or(DEFAULT_SECTOR_SIZE);
        if fs_offset % sector_size != 0 {
            continue;
        }
        let Ok(metadata_address) = u64::try_from(meta_addr) else {
            continue;
        };
        let Ok(size) = u64::try_from(size_raw) else {
            continue;
        };
        let (parsed_attr_type, parsed_attr_id) = match (attr_type, attr_id) {
            (Some(t), Some(id)) if t > 0 && id >= 0 => {
                match (u32::try_from(t).ok(), u32::try_from(id).ok()) {
                    (Some(tu), Some(iu)) => (Some(tu), Some(iu)),
                    _ => (None, None),
                }
            }
            _ => (None, None),
        };
        let is_slack = db_type == 7;
        let stream_name = match ads_blob {
            None => CachedStreamName::DefaultEmpty,
            Some(raw) => match ntfs_stream_name_from_tsk_name(&raw, is_slack) {
                Some(s) if s.is_empty() => CachedStreamName::DefaultEmpty,
                Some(s) => CachedStreamName::Named(s.into_boxed_str()),
                None => CachedStreamName::NonUtf8,
            },
        };
        if is_slack {
            pending_slack.push(PendingSlack {
                obj_id,
                stream_key,
                filesystem_offset_sectors: fs_offset / sector_size,
                sector_size,
                metadata_address,
                attribute_type: parsed_attr_type,
                attribute_id: parsed_attr_id,
                size,
                stream_name,
            });
        } else {
            map.insert(
                obj_id,
                CachedCatalogInvocation {
                    filesystem_offset_sectors: fs_offset / sector_size,
                    sector_size,
                    metadata_address,
                    attribute_type: parsed_attr_type,
                    attribute_id: parsed_attr_id,
                    size,
                    slack: false,
                    output_prefix_bytes: 0,
                    stream_name,
                },
            );
        }
    }

    for slack in pending_slack {
        if let Some(&(_, base_size_raw)) = base_size_by_stream.get(&slack.stream_key)
            && let Ok(base_size) = u64::try_from(base_size_raw)
        {
            map.insert(
                slack.obj_id,
                CachedCatalogInvocation {
                    filesystem_offset_sectors: slack.filesystem_offset_sectors,
                    sector_size: slack.sector_size,
                    metadata_address: slack.metadata_address,
                    attribute_type: slack.attribute_type,
                    attribute_id: slack.attribute_id,
                    size: slack.size,
                    slack: true,
                    output_prefix_bytes: base_size,
                    stream_name: slack.stream_name,
                },
            );
        }
    }

    Ok(map)
}

#[derive(Clone)]
pub struct TskImageContentReader {
    data_dir: PathBuf,
    program: OsString,
    fls_program: OsString,
    istat_program: OsString,
    blkcat_program: OsString,
    timeout: Duration,
    runner: Arc<dyn TskCommandRunner>,
    catalog_pool: Arc<CatalogConnectionPool>,
    session_index_cache: Arc<std::sync::Mutex<Option<CachedSessionIndex>>>,
    bitlocker_leases: crate::bitlocker::BitlockerLeases,
    direct_reader: Option<Arc<crate::direct_image::DirectImageCache>>,
}

impl TskImageContentReader {
    pub fn new(data_dir: PathBuf) -> Self {
        Self::with_optional_programs(data_dir, None, None)
    }

    pub fn with_optional_programs(
        data_dir: PathBuf,
        program: Option<OsString>,
        fls_program: Option<OsString>,
    ) -> Self {
        if program.is_none() && fls_program.is_none() {
            return Self {
                data_dir,
                program: OsString::new(),
                fls_program: OsString::new(),
                istat_program: OsString::new(),
                blkcat_program: OsString::new(),
                timeout: Duration::from_secs(30),
                runner: Arc::new(NativeOnlyCommandRunner),
                catalog_pool: Arc::new(CatalogConnectionPool::default()),
                session_index_cache: Arc::new(std::sync::Mutex::new(None)),
                bitlocker_leases: crate::bitlocker::BitlockerLeases::default(),
                direct_reader: Some(Arc::new(crate::direct_image::DirectImageCache::new())),
            };
        }
        Self::with_programs(
            data_dir,
            program.unwrap_or_default(),
            fls_program.unwrap_or_default(),
        )
    }

    pub fn with_program(data_dir: PathBuf, program: impl Into<OsString>) -> Self {
        Self::with_programs(data_dir, program, OsString::new())
    }

    pub fn with_programs(
        data_dir: PathBuf,
        program: impl Into<OsString>,
        fls_program: impl Into<OsString>,
    ) -> Self {
        Self {
            data_dir,
            program: program.into(),
            fls_program: fls_program.into(),
            istat_program: OsString::new(),
            blkcat_program: OsString::new(),
            timeout: Duration::from_secs(30),
            runner: Arc::new(CliTskCommandRunner),
            catalog_pool: Arc::new(CatalogConnectionPool::default()),
            session_index_cache: Arc::new(std::sync::Mutex::new(None)),
            bitlocker_leases: crate::bitlocker::BitlockerLeases::default(),
            direct_reader: Some(Arc::new(crate::direct_image::DirectImageCache::new())),
        }
    }

    pub(crate) fn with_bitlocker_leases(
        mut self,
        bitlocker_leases: crate::bitlocker::BitlockerLeases,
    ) -> Self {
        self.bitlocker_leases = bitlocker_leases;
        self
    }

    #[cfg(test)]
    fn with_runner(data_dir: PathBuf, runner: Arc<dyn TskCommandRunner>) -> Self {
        Self {
            data_dir,
            program: "mock-icat".into(),
            fls_program: "mock-fls".into(),
            istat_program: "mock-istat".into(),
            blkcat_program: "mock-blkcat".into(),
            timeout: Duration::from_secs(1),
            runner,
            catalog_pool: Arc::new(CatalogConnectionPool::default()),
            session_index_cache: Arc::new(std::sync::Mutex::new(None)),
            bitlocker_leases: crate::bitlocker::BitlockerLeases::default(),
            direct_reader: None,
        }
    }

    fn resolve_image_for_read(
        &self,
        source: &DataSourceRecord,
    ) -> AppResult<crate::image::DiskImageSpec> {
        if let Some(cache) = &self.direct_reader {
            cache.resolve_cached(&self.data_dir, source)
        } else {
            resolve_image(&self.data_dir, source)
        }
    }

    pub fn read_range(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
        expected_size: u64,
        offset: u64,
        length: usize,
    ) -> AppResult<Vec<u8>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        if let Some(object_id) = crate::bitlocker::decoded_object_id(&source.id, file_id) {
            if source.kind != "disk-image" || source.status == "detached" {
                return Err(AppError::NotFound("attached BitLocker image".into()));
            }
            if offset > expected_size || length as u64 > expected_size.saturating_sub(offset) {
                return Err(AppError::RangeNotSatisfiable(
                    "invalid BitLocker file range".into(),
                ));
            }
            return self.bitlocker_leases.read(&source.id, &object_id?, offset, length);
        }
        let locator = parse_image_locator(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let spec = self.resolve_image_for_read(source)?;
        if crate::image::is_ad1(&spec.primary) {
            return ad1_catalog::Member::load(
                &self.data_dir,
                &catalog_path,
                source,
                &locator,
                expected_size,
            )?
            .read(offset, length as u64);
        }
        if crate::image::is_zip(&spec.primary) {
            return zip_catalog::Member::load(
                &self.data_dir,
                &catalog_path,
                source,
                &locator,
                expected_size,
            )?
            .read(offset, length as u64);
        }
        if crate::image::is_archive(&spec.primary) {
            return archive_catalog::Member::load(
                &self.data_dir,
                &catalog_path,
                source,
                &locator,
                expected_size,
            )?
            .read(offset, length as u64);
        }
        if fatx_catalog::is_fatx_catalog(&catalog_path) {
            return fatx_catalog::Member::load(
                self.direct_reader.as_deref(),
                &spec,
                &catalog_path,
                source,
                &locator,
                expected_size,
            )?
            .read(offset, length as u64);
        }
        let connection = self.catalog_pool.checkout(&catalog_path)?;
        let invocation =
            load_locator_invocation_with_connection(&connection, &locator, expected_size)?;
        drop(connection);
        if let Some(cache) = &self.direct_reader
            && let Some(fs_offset) = invocation
                .filesystem_offset_sectors
                .checked_mul(invocation.sector_size)
            && let Ok(Some(bytes)) = cache.try_read_range(
                &spec.segments,
                spec.tsk_image_type,
                fs_offset,
                &invocation.address,
                invocation.stream_name.as_deref(),
                invocation.slack,
                invocation.recover_deleted,
                invocation.output_prefix_bytes,
                expected_size,
                offset,
                length,
            )
        {
            return Ok(bytes);
        }
        self.run_range(source, invocation, offset, length)
    }

    /// Only the preview seam opts into recovery. Ordinary reads and analysis
    /// staging must still reject deleted catalog records.
    pub(crate) fn read_deleted_preview(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
        expected_size: u64,
        offset: u64,
        length: usize,
    ) -> AppResult<Vec<u8>> {
        if source.case_id != case_id || source.kind != "disk-image" || source.status == "detached" {
            return Err(AppError::NotFound("attached disk image".into()));
        }
        if length == 0 || length as u64 > expected_size.saturating_sub(offset) {
            return Err(AppError::RangeNotSatisfiable(
                "invalid deleted preview range".into(),
            ));
        }
        let ImageLocator::Catalog(object_id) = parse_image_locator(&source.id, file_id)? else {
            return Err(AppError::BadRequest(
                "deleted preview requires a catalog file".into(),
            ));
        };
        let catalog = catalog_path(&self.data_dir, case_id, &source.id)?;
        let spec = self.resolve_image_for_read(source)?;
        let connection = self.catalog_pool.checkout(&catalog)?;
        let invocation =
            load_catalog_invocation_with_connection(&connection, object_id, expected_size, true)?;
        drop(connection);
        if let Some(cache) = &self.direct_reader
            && !crate::image::is_logical_container(&spec.primary)
            && let Some(fs_offset) = invocation
                .filesystem_offset_sectors
                .checked_mul(invocation.sector_size)
            && let Ok(Some(bytes)) = cache.try_read_range(
                &spec.segments,
                spec.tsk_image_type,
                fs_offset,
                &invocation.address,
                invocation.stream_name.as_deref(),
                invocation.slack,
                invocation.recover_deleted,
                invocation.output_prefix_bytes,
                expected_size,
                offset,
                length,
            )
        {
            return Ok(bytes);
        }
        self.run_range(source, invocation, offset, length)
    }

    fn run_range(
        &self,
        source: &DataSourceRecord,
        invocation: TskInvocation,
        offset: u64,
        length: usize,
    ) -> AppResult<Vec<u8>> {
        let spec = resolve_image(&self.data_dir, source)?;
        self.runner.read_range(
            &self.program,
            &TskInvocation {
                segments: spec.segments,
                image_type: spec.tsk_image_type.map(str::to_owned),
                ..invocation
            },
            offset,
            length,
            self.timeout,
        )
    }

    pub fn open_extract_session(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
    ) -> AppResult<ImageExtractSession> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let spec = resolve_image(&self.data_dir, source)?;
        let invocations = if !crate::image::is_logical_container(&spec.primary) {
            self.load_or_cache_session_invocations(&catalog_path)
        } else {
            None
        };
        let opened_image = if !crate::image::is_logical_container(&spec.primary) {
            self.direct_reader
                .as_ref()
                .and_then(|cache| cache.open_image(&spec.segments, spec.tsk_image_type))
        } else {
            None
        };
        Ok(ImageExtractSession {
            catalog_path,
            spec,
            invocations,
            opened_image,
        })
    }

    fn load_or_cache_session_invocations(
        &self,
        catalog_path: &Path,
    ) -> Option<Arc<HashMap<i64, CachedCatalogInvocation>>> {
        let identity = CatalogFileIdentity::from_path(catalog_path).ok()?;
        if let Ok(guard) = self.session_index_cache.lock()
            && let Some((cached_path, cached_id, cached_map)) = guard.as_ref()
            && cached_path == catalog_path
            && *cached_id == identity
        {
            return Some(Arc::clone(cached_map));
        }
        let connection = self.catalog_pool.checkout(catalog_path).ok()?;
        let map = preload_allocated_catalog_invocations(&connection).ok()?;
        drop(connection);
        let arc = Arc::new(map);
        if let Ok(mut guard) = self.session_index_cache.lock() {
            *guard = Some((catalog_path.to_path_buf(), identity, Arc::clone(&arc)));
        }
        Some(arc)
    }

    fn load_invocation_for_read(
        &self,
        catalog_path: &Path,
        session: Option<&ImageExtractSession>,
        locator: &ImageLocator,
        expected_size: u64,
    ) -> AppResult<TskInvocation> {
        if let Some(s) = session {
            match s.lookup_cached_invocation(locator, expected_size) {
                CachedInvocationLookup::Hit(cached) => return Ok(cached),
                CachedInvocationLookup::SizeMismatch => {
                    return Err(AppError::Conflict(
                        "indexed file size no longer matches the image catalog".into(),
                    ));
                }
                CachedInvocationLookup::NotReadable => {
                    return Err(AppError::BadRequest(
                        "image catalog file is not a readable allocated regular or slack file"
                            .into(),
                    ));
                }
                CachedInvocationLookup::Uncached => {}
            }
        }
        let connection = self.catalog_pool.checkout(catalog_path)?;
        load_locator_invocation_with_connection(&connection, locator, expected_size)
    }

    pub fn extract_file(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
        expected_size: u64,
        target: &Path,
    ) -> AppResult<()> {
        self.extract_file_inner(case_id, source, file_id, expected_size, target, None)
    }

    pub fn extract_file_with_session(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        session: &ImageExtractSession,
        file_id: &str,
        expected_size: u64,
        target: &Path,
    ) -> AppResult<()> {
        self.extract_file_inner(
            case_id,
            source,
            file_id,
            expected_size,
            target,
            Some(session),
        )
    }

    fn extract_file_inner(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
        expected_size: u64,
        target: &Path,
        session: Option<&ImageExtractSession>,
    ) -> AppResult<()> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        validate_stage_target(&self.data_dir, case_id, &source.id, target)?;
        if let Some(object_id) = crate::bitlocker::decoded_object_id(&source.id, file_id) {
            return stage_bitlocker_object(
                &self.bitlocker_leases,
                &source.id,
                &object_id?,
                expected_size,
                expected_size,
                target,
            );
        }
        let locator = parse_image_locator(&source.id, file_id)?;
        let (catalog_ref, spec_ref);
        let owned_spec;
        let owned_catalog;
        match session {
            Some(session) => {
                catalog_ref = &session.catalog_path;
                spec_ref = &session.spec;
            }
            None => {
                owned_catalog = catalog_path(&self.data_dir, case_id, &source.id)?;
                owned_spec = self.resolve_image_for_read(source)?;
                catalog_ref = &owned_catalog;
                spec_ref = &owned_spec;
            }
        }
        let catalog_path = catalog_ref;
        let spec = spec_ref;
        if crate::image::is_ad1(&spec.primary) {
            return ad1_catalog::Member::load(
                &self.data_dir,
                catalog_path,
                source,
                &locator,
                expected_size,
            )?
            .stage(target, expected_size);
        }
        if crate::image::is_zip(&spec.primary) {
            return zip_catalog::Member::load(
                &self.data_dir,
                catalog_path,
                source,
                &locator,
                expected_size,
            )?
            .stage(target, expected_size);
        }
        if crate::image::is_archive(&spec.primary) {
            return archive_catalog::Member::load(
                &self.data_dir,
                catalog_path,
                source,
                &locator,
                expected_size,
            )?
            .stage(target, expected_size);
        }
        if fatx_catalog::is_fatx_catalog(catalog_path) {
            return fatx_catalog::Member::load(
                self.direct_reader.as_deref(),
                spec,
                catalog_path,
                source,
                &locator,
                expected_size,
            )?
            .stage(target, expected_size);
        }
        let invocation =
            self.load_invocation_for_read(catalog_path, session, &locator, expected_size)?;
        let direct_ok = if expected_size == 0 {
            File::create(target)?;
            true
        } else if let Some(cache) = &self.direct_reader
            && let Some(fs_offset) = invocation
                .filesystem_offset_sectors
                .checked_mul(invocation.sector_size)
        {
            match session.and_then(|s| s.opened_image.as_deref()) {
                Some(opened) => cache.try_extract_to_opened(
                    opened,
                    fs_offset,
                    &invocation.address,
                    invocation.stream_name.as_deref(),
                    invocation.slack,
                    invocation.recover_deleted,
                    invocation.output_prefix_bytes,
                    expected_size,
                    target,
                ),
                None => cache.try_extract_to(
                    &spec.segments,
                    spec.tsk_image_type,
                    fs_offset,
                    &invocation.address,
                    invocation.stream_name.as_deref(),
                    invocation.slack,
                    invocation.recover_deleted,
                    invocation.output_prefix_bytes,
                    expected_size,
                    target,
                ),
            }
            .unwrap_or(false)
        } else {
            false
        };
        if !direct_ok
            && let Err(error) = self.runner.extract_to(
                &self.program,
                &TskInvocation {
                    segments: spec.segments.clone(),
                    image_type: spec.tsk_image_type.map(str::to_owned),
                    ..invocation
                },
                target,
                expected_size,
                self.timeout,
            )
        {
            let _ = fs::remove_file(target);
            return Err(error);
        }
        let metadata = fs::symlink_metadata(target)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() != expected_size
        {
            let _ = fs::remove_file(target);
            return Err(AppError::Conflict(
                "staged image file failed its final size or file-type check".into(),
            ));
        }
        Ok(())
    }

    /// Streams up to `max_bytes` (or the entire `expected_size` file when `None`)
    /// directly from the in-process EWF/Raw/NTFS reader into `writer` with zero
    /// temporary files on disk.
    ///
    /// Returns `Ok(true)` if the bytes were streamed directly, or `Ok(false)` if
    /// the source format or file attributes require falling back to standard
    /// staged extraction (`icat`, AD1, ZIP, BitLocker, compressed/encrypted NTFS).
    /// Returns the physical NTFS/TSK stream identity for hard-link deduplication,
    /// or `None` for BitLocker/AD1/ZIP/non-TSK locators.
    pub(crate) fn stream_dedup_key_with_session(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        session: &ImageExtractSession,
        file_id: &str,
        expected_size: u64,
    ) -> Option<ImageStreamKey> {
        if source.case_id != case_id {
            return None;
        }
        if crate::bitlocker::decoded_object_id(&source.id, file_id).is_some() {
            return None;
        }
        if crate::image::is_logical_container(&session.spec.primary) {
            return None;
        }
        let locator = parse_image_locator(&source.id, file_id).ok()?;
        let invocation = self
            .load_invocation_for_read(&session.catalog_path, Some(session), &locator, expected_size)
            .ok()?;
        Some(ImageStreamKey {
            fs_offset_sectors: invocation.filesystem_offset_sectors,
            address: invocation.address,
            slack: invocation.slack,
            expected_size,
        })
    }

    pub fn try_stream_direct_to<W: Write>(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
        expected_size: u64,
        max_bytes: Option<u64>,
        writer: &mut W,
    ) -> AppResult<bool> {
        self.try_stream_direct_inner(case_id, source, file_id, expected_size, max_bytes, writer, None)
    }

    pub fn try_stream_direct_with_session<W: Write>(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        session: &ImageExtractSession,
        file_id: &str,
        expected_size: u64,
        max_bytes: Option<u64>,
        writer: &mut W,
    ) -> AppResult<bool> {
        self.try_stream_direct_inner(
            case_id,
            source,
            file_id,
            expected_size,
            max_bytes,
            writer,
            Some(session),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn try_stream_direct_inner<W: Write>(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
        expected_size: u64,
        max_bytes: Option<u64>,
        writer: &mut W,
        session: Option<&ImageExtractSession>,
    ) -> AppResult<bool> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        if crate::bitlocker::decoded_object_id(&source.id, file_id).is_some() {
            return Ok(false);
        }
        let Some(cache) = &self.direct_reader else {
            return Ok(false);
        };
        let locator = parse_image_locator(&source.id, file_id)?;
        let (catalog_ref, spec_ref);
        let owned_catalog;
        let owned_spec;
        match session {
            Some(session) => {
                catalog_ref = &session.catalog_path;
                spec_ref = &session.spec;
            }
            None => {
                owned_catalog = catalog_path(&self.data_dir, case_id, &source.id)?;
                owned_spec = self.resolve_image_for_read(source)?;
                catalog_ref = &owned_catalog;
                spec_ref = &owned_spec;
            }
        }
        if crate::image::is_logical_container(&spec_ref.primary) {
            return Ok(false);
        }
        let invocation =
            self.load_invocation_for_read(catalog_ref, session, &locator, expected_size)?;
        let stream_len = max_bytes.map_or(expected_size, |m| expected_size.min(m));
        if stream_len == 0 {
            return Ok(true);
        }
        let Some(fs_offset) = invocation
            .filesystem_offset_sectors
            .checked_mul(invocation.sector_size)
        else {
            return Ok(false);
        };
        match session.and_then(|s| s.opened_image.as_deref()) {
            Some(opened) => cache.try_stream_to_opened(
                opened,
                fs_offset,
                &invocation.address,
                invocation.stream_name.as_deref(),
                invocation.slack,
                invocation.recover_deleted,
                invocation.output_prefix_bytes,
                expected_size,
                0,
                stream_len,
                writer,
            ),
            None => cache.try_stream_to(
                &spec_ref.segments,
                spec_ref.tsk_image_type,
                fs_offset,
                &invocation.address,
                invocation.stream_name.as_deref(),
                invocation.slack,
                invocation.recover_deleted,
                invocation.output_prefix_bytes,
                expected_size,
                0,
                stream_len,
                writer,
            ),
        }
    }

    /// Materialize exactly `min(expected_logical_size, prefix_length)` bytes,
    /// rejecting prefix requests above 4 MiB while validating the complete
    /// logical file identity and size against the catalog. A zero requested
    /// length or zero-sized file creates an empty new target without starting
    /// TSK. The caller remains responsible for making the target read-only.
    pub fn extract_file_prefix(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
        expected_logical_size: u64,
        prefix_length: usize,
        target: &Path,
    ) -> AppResult<()> {
        self.extract_file_prefix_inner(
            case_id,
            source,
            file_id,
            expected_logical_size,
            prefix_length,
            target,
            None,
        )
    }

    pub fn extract_file_prefix_with_session(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        session: &ImageExtractSession,
        file_id: &str,
        expected_logical_size: u64,
        prefix_length: usize,
        target: &Path,
    ) -> AppResult<()> {
        self.extract_file_prefix_inner(
            case_id,
            source,
            file_id,
            expected_logical_size,
            prefix_length,
            target,
            Some(session),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn extract_file_prefix_inner(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
        expected_logical_size: u64,
        prefix_length: usize,
        target: &Path,
        session: Option<&ImageExtractSession>,
    ) -> AppResult<()> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        if prefix_length > MAX_FILE_PREFIX_BYTES {
            return Err(AppError::BadRequest(format!(
                "image file prefix exceeds the {MAX_FILE_PREFIX_BYTES}-byte limit"
            )));
        }
        validate_stage_target(&self.data_dir, case_id, &source.id, target)?;
        if let Some(object_id) = crate::bitlocker::decoded_object_id(&source.id, file_id) {
            return stage_bitlocker_object(
                &self.bitlocker_leases,
                &source.id,
                &object_id?,
                expected_logical_size,
                expected_logical_size.min(prefix_length as u64),
                target,
            );
        }
        let locator = parse_image_locator(&source.id, file_id)?;
        let (catalog_ref, spec_ref);
        let owned_spec;
        let owned_catalog;
        match session {
            Some(session) => {
                catalog_ref = &session.catalog_path;
                spec_ref = &session.spec;
            }
            None => {
                owned_catalog = catalog_path(&self.data_dir, case_id, &source.id)?;
                owned_spec = self.resolve_image_for_read(source)?;
                catalog_ref = &owned_catalog;
                spec_ref = &owned_spec;
            }
        }
        let catalog_path = catalog_ref;
        let spec = spec_ref;
        if crate::image::is_ad1(&spec.primary) {
            return ad1_catalog::Member::load(
                &self.data_dir,
                catalog_path,
                source,
                &locator,
                expected_logical_size,
            )?
            .stage(target, expected_logical_size.min(prefix_length as u64));
        }
        if crate::image::is_zip(&spec.primary) {
            return zip_catalog::Member::load(
                &self.data_dir,
                catalog_path,
                source,
                &locator,
                expected_logical_size,
            )?
            .stage(target, expected_logical_size.min(prefix_length as u64));
        }
        if crate::image::is_archive(&spec.primary) {
            return archive_catalog::Member::load(
                &self.data_dir,
                catalog_path,
                source,
                &locator,
                expected_logical_size,
            )?
            .stage(target, expected_logical_size.min(prefix_length as u64));
        }
        if fatx_catalog::is_fatx_catalog(catalog_path) {
            return fatx_catalog::Member::load(
                self.direct_reader.as_deref(),
                spec,
                catalog_path,
                source,
                &locator,
                expected_logical_size,
            )?
            .stage(target, expected_logical_size.min(prefix_length as u64));
        }
        let invocation = self.load_invocation_for_read(
            catalog_path,
            session,
            &locator,
            expected_logical_size,
        )?;
        let length = expected_logical_size.min(prefix_length as u64) as usize;

        // Exclusive creation owns this handle before any reader is started.
        // In particular, a failed create must never trigger target cleanup.
        let mut output = open_staging_target(target)?;
        let result = (|| -> AppResult<()> {
            let bytes = if length == 0 {
                Vec::new()
            } else if let Some(cache) = &self.direct_reader
                && let Some(fs_offset) = invocation
                    .filesystem_offset_sectors
                    .checked_mul(invocation.sector_size)
                && let Ok(Some(direct_bytes)) =
                    match session.and_then(|s| s.opened_image.as_deref()) {
                        Some(opened) => cache.try_read_range_opened(
                            opened,
                            fs_offset,
                            &invocation.address,
                            invocation.stream_name.as_deref(),
                            invocation.slack,
                            invocation.recover_deleted,
                            invocation.output_prefix_bytes,
                            expected_logical_size,
                            0,
                            length,
                        ),
                        None => cache.try_read_range(
                            &spec.segments,
                            spec.tsk_image_type,
                            fs_offset,
                            &invocation.address,
                            invocation.stream_name.as_deref(),
                            invocation.slack,
                            invocation.recover_deleted,
                            invocation.output_prefix_bytes,
                            expected_logical_size,
                            0,
                            length,
                        ),
                    }
            {
                direct_bytes
            } else {
                self.runner.read_range(
                    &self.program,
                    &TskInvocation {
                        segments: spec.segments.clone(),
                        image_type: spec.tsk_image_type.map(str::to_owned),
                        ..invocation
                    },
                    0,
                    length,
                    self.timeout,
                )?
            };
            if bytes.len() != length {
                return Err(AppError::Conflict(format!(
                    "image file prefix length mismatch: expected {length}, received {}",
                    bytes.len()
                )));
            }
            output.write_all(&bytes)?;
            output.flush()?;
            if output.metadata()?.len() != length as u64
                || !prefix_target_matches_handle(&output, target)?
            {
                return Err(AppError::Conflict(
                    "staged image prefix failed its final size or file-identity check".into(),
                ));
            }
            Ok(())
        })();
        if result.is_err() && prefix_target_matches_handle(&output, target).unwrap_or(false) {
            let _ = fs::remove_file(target);
        }
        result
    }

    /// Enumerate named deleted regular-file records that have exactly one
    /// catalogued data-stream identity. Virtual rows, slack, directories,
    /// allocated rows, ambiguous alternate streams and unsafe names are never
    /// returned. Caller limits bound both the returned count and aggregate
    /// logical bytes.
    pub fn deleted_file_candidates(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        maximum_files: usize,
        maximum_file_bytes: u64,
        maximum_total_bytes: u64,
    ) -> AppResult<Vec<DeletedFileCandidate>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        if maximum_files == 0 || maximum_file_bytes == 0 || maximum_total_bytes == 0 {
            return Err(AppError::BadRequest(
                "deleted-file enumeration limits must be non-zero".into(),
            ));
        }
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let spec = resolve_image(&self.data_dir, source)?;
        if crate::image::is_logical_container(&spec.primary) {
            return Ok(Vec::new());
        }
        load_verified_deleted_file_candidates(
            &catalog_path,
            maximum_files,
            maximum_file_bytes,
            maximum_total_bytes,
        )
    }

    /// Materialize one previously enumerated deleted stream through `icat -r`.
    /// Catalog identity, flags, size, stream selector and container addressing
    /// are re-read immediately before extraction. The target must be a new file
    /// below the coordinator-owned technique staging tree.
    pub fn extract_deleted_file(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        candidate: &DeletedFileCandidate,
        maximum_bytes: u64,
        target: &Path,
    ) -> AppResult<()> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        if candidate.size == 0 || candidate.size > maximum_bytes {
            return Err(AppError::BadRequest(format!(
                "deleted file size {} exceeds the {}-byte staging limit",
                candidate.size, maximum_bytes
            )));
        }
        validate_stage_target(&self.data_dir, case_id, &source.id, target)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog_path)?;
        let verified = verify_single_deleted_file_candidate(&connection, candidate)?;
        drop(connection);
        if verified != *candidate {
            return Err(AppError::Conflict(
                "deleted file no longer matches the TSK catalog".into(),
            ));
        }
        let spec = self.resolve_image_for_read(source)?;
        let invocation = deleted_candidate_invocation(&verified)?;
        let direct_done = if let Some(cache) = &self.direct_reader
            && !crate::image::is_logical_container(&spec.primary)
            && let Some(fs_offset) = invocation
                .filesystem_offset_sectors
                .checked_mul(invocation.sector_size)
        {
            cache.try_extract_to(
                &spec.segments,
                spec.tsk_image_type,
                fs_offset,
                &invocation.address,
                invocation.stream_name.as_deref(),
                invocation.slack,
                invocation.recover_deleted,
                invocation.output_prefix_bytes,
                candidate.size,
                target,
            )?
        } else {
            false
        };
        if !direct_done {
            if let Err(error) = self.runner.extract_to(
                &self.program,
                &TskInvocation {
                    segments: spec.segments,
                    image_type: spec.tsk_image_type.map(str::to_owned),
                    ..invocation
                },
                target,
                candidate.size,
                self.timeout,
            ) {
                let _ = fs::remove_file(target);
                return Err(error);
            }
        }
        let metadata = fs::symlink_metadata(target)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() != candidate.size
        {
            let _ = fs::remove_file(target);
            return Err(AppError::Conflict(
                "staged deleted file failed its final size or file-type check".into(),
            ));
        }
        Ok(())
    }

    /// Enumerate allocated EFS files from the TSK catalog. A result is returned
    /// only when one filesystem record has exactly one allocated `$DATA`
    /// attribute and exactly one allocated `$LOGGED_UTILITY_STREAM:$EFS`
    /// attribute. Deleted rows, alternate data streams, case-colliding names,
    /// virtual rows and ambiguous attributes fail closed.
    pub fn ntfs_efs_groups(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        maximum_files: usize,
        maximum_file_bytes: u64,
        maximum_total_bytes: u64,
    ) -> AppResult<Vec<EfsImageGroup>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        if maximum_files == 0 || maximum_file_bytes == 0 || maximum_total_bytes == 0 {
            return Err(AppError::BadRequest(
                "EFS enumeration limits must be non-zero".into(),
            ));
        }
        let catalog = catalog_path(&self.data_dir, case_id, &source.id)?;
        let spec = resolve_image(&self.data_dir, source)?;
        if crate::image::is_logical_container(&spec.primary) {
            return Ok(Vec::new());
        }
        discover_ntfs_efs_streams(
            &catalog,
            &spec.segments,
            spec.tsk_image_type,
            self.direct_reader.as_deref(),
            &self.program,
            &self.istat_program,
            self.timeout,
            self.runner.as_ref(),
        )?;
        self.catalog_pool.invalidate(&catalog);
        load_verified_efs_groups(
            &catalog,
            &source.id,
            maximum_files,
            maximum_file_bytes,
            maximum_total_bytes,
        )
    }

    /// Stage the sector-rounded encrypted `$DATA` bytes and raw `$EFS`
    /// metadata stream into two new coordinator-owned files. The catalog group
    /// is re-enumerated and compared before either stream is read.
    pub fn extract_ntfs_efs_group(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        group: &EfsImageGroup,
        maximum_file_bytes: u64,
        data_target: &Path,
        efs_target: &Path,
    ) -> AppResult<()> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        if data_target == efs_target {
            return Err(AppError::BadRequest(
                "EFS data and metadata targets must be distinct".into(),
            ));
        }
        validate_stage_target(&self.data_dir, case_id, &source.id, data_target)?;
        validate_stage_target(&self.data_dir, case_id, &source.id, efs_target)?;
        if group.ciphertext_size > maximum_file_bytes || group.efs_size > maximum_file_bytes {
            return Err(AppError::BadRequest(format!(
                "EFS input exceeds the {maximum_file_bytes}-byte staging limit"
            )));
        }
        let catalog = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog)?;
        let verified =
            verify_single_efs_group(&connection, &source.id, group, maximum_file_bytes)?;
        drop(connection);
        if verified != *group {
            return Err(AppError::Conflict(
                "EFS input no longer matches the TSK catalog".into(),
            ));
        }

        let data_id = parse_object_id(&source.id, &group.data_file_id)?;
        let connection = self.catalog_pool.checkout(&catalog)?;
        let mut invocation =
            load_catalog_invocation_with_connection(&connection, data_id, group.logical_size, false)?;
        drop(connection);
        invocation.slack = true;
        let spec = resolve_image(&self.data_dir, source)?;
        let fs_offset_bytes = invocation
            .filesystem_offset_sectors
            .checked_mul(invocation.sector_size);
        invocation.segments = spec.segments;
        invocation.image_type = spec.tsk_image_type.map(str::to_owned);
        let data_result = (|| -> AppResult<()> {
            let mut output = open_staging_target(data_target)?;
            let mut offset = 0u64;
            while offset < group.ciphertext_size {
                let length = usize::try_from(
                    (group.ciphertext_size - offset).min(MAX_FILE_PREFIX_BYTES as u64),
                )
                .map_err(|_| {
                    AppError::BadRequest("EFS ciphertext size exceeds platform limits".into())
                })?;
                let bytes = if let (Some(cache), Some(fs_offset)) =
                    (&self.direct_reader, fs_offset_bytes)
                    && let Ok(Some(direct_bytes)) = cache.try_read_encrypted_raw_slice(
                        &invocation.segments,
                        invocation.image_type.as_deref(),
                        fs_offset,
                        &invocation.address,
                        invocation.stream_name.as_deref(),
                        offset,
                        length,
                    )
                {
                    direct_bytes
                } else {
                    self.runner.read_range(
                        &self.program,
                        &invocation,
                        offset,
                        length,
                        self.timeout,
                    )?
                };
                if bytes.len() != length {
                    return Err(AppError::Conflict(
                        "EFS ciphertext extraction returned a short allocation".into(),
                    ));
                }
                output.write_all(&bytes)?;
                offset = offset.checked_add(length as u64).ok_or_else(|| {
                    AppError::Conflict("EFS ciphertext extraction offset overflow".into())
                })?;
            }
            output.flush()?;
            if output.metadata()?.len() != group.ciphertext_size
                || !prefix_target_matches_handle(&output, data_target)?
            {
                return Err(AppError::Conflict(
                    "staged EFS ciphertext failed its final file check".into(),
                ));
            }
            Ok(())
        })();
        if let Err(error) = data_result {
            let _ = fs::remove_file(data_target);
            return Err(error);
        }
        if let Err(error) = self.extract_file(
            case_id,
            source,
            &group.efs_file_id,
            group.efs_size,
            efs_target,
        ) {
            let _ = fs::remove_file(data_target);
            let _ = fs::remove_file(efs_target);
            return Err(error);
        }
        Ok(())
    }

    /// Enumerate the allocated NTFS `$Extend/$UsnJrnl:$J` stream without
    /// substituting `$LogFile`, deleted rows, or a whole-image byte range.
    ///
    /// `tsk_loaddb` usually catalogs named NTFS streams, but some supported TSK
    /// builds omit this system stream. In that case the coordinator asks `fls`
    /// for the exact allocated `$Extend` directory entry, persists only its
    /// verified metadata/attribute locator in a coordinator-owned catalog table,
    /// and later extracts it through the same bounded `icat` boundary.
    pub fn ntfs_usn_journal_streams(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
    ) -> AppResult<Vec<ImageNamedStream>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let spec = resolve_image(&self.data_dir, source)?;
        if crate::image::is_logical_container(&spec.primary) {
            return Ok(Vec::new());
        }
        let streams = discover_ntfs_usn_journal_streams(
            &catalog_path,
            &source.id,
            &spec.segments,
            &self.fls_program,
            self.timeout,
            self.runner.as_ref(),
        )?;
        self.catalog_pool.invalidate(&catalog_path);
        Ok(streams)
    }

    /// Enumerate exact, filesystem-backed free-space extents from TSK's virtual
    /// `Unalloc_*` rows. Every returned range is one aligned `tsk_file_layout`
    /// row, bounded by both its filesystem and logical image sizes. The ranges
    /// are sorted and globally non-overlapping; deleted named files and generic
    /// virtual rows are never substituted.
    pub fn contiguous_unallocated_ranges(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
    ) -> AppResult<Vec<UnallocatedRange>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let spec = resolve_image(&self.data_dir, source)?;
        if crate::image::is_logical_container(&spec.primary) {
            return Ok(Vec::new());
        }
        Ok(load_verified_unallocated_ranges(&catalog_path)?
            .into_iter()
            .map(|range| range.public)
            .collect())
    }

    /// Materialize one previously enumerated range through `blkcat`. This keeps
    /// EWF/AFF/split-image/container interpretation inside TSK rather than
    /// seeking the host file. The caller supplies its per-run staging budget;
    /// a forged, stale, oversized, overlapping, or unaligned range fails closed.
    pub fn extract_unallocated_range(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        range: &UnallocatedRange,
        maximum_bytes: u64,
        target: &Path,
    ) -> AppResult<()> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        if range.length == 0 || range.length > maximum_bytes {
            return Err(AppError::BadRequest(format!(
                "unallocated range length {} exceeds the {}-byte staging limit",
                range.length, maximum_bytes
            )));
        }
        validate_stage_target(&self.data_dir, case_id, &source.id, target)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog_path)?;
        let verified = verify_single_unallocated_range(&connection, range)?;
        drop(connection);
        if verified.public != *range {
            return Err(AppError::Conflict(
                "unallocated range no longer matches the TSK catalog".into(),
            ));
        }
        let spec = self.resolve_image_for_read(source)?;
        let start_byte = verified
            .block_address
            .checked_mul(verified.block_size)
            .and_then(|off| verified.filesystem_offset.checked_add(off));
        let direct_done = if let Some(cache) = &self.direct_reader
            && !crate::image::is_logical_container(&spec.primary)
            && let Some(start_byte) = start_byte
        {
            cache.try_extract_raw_range_to(
                &spec.segments,
                spec.tsk_image_type,
                start_byte,
                range.length,
                target,
            )?
        } else {
            false
        };
        if !direct_done {
            let invocation = TskBlockInvocation {
                segments: spec.segments,
                image_type: spec.tsk_image_type.map(str::to_owned),
                sector_size: verified.sector_size,
                filesystem_offset_sectors: verified.filesystem_offset / verified.sector_size,
                block_address: verified.block_address,
                block_count: verified.block_count,
                block_size: verified.block_size,
            };
            if let Err(error) = self.runner.extract_blocks_to(
                &self.blkcat_program,
                &invocation,
                target,
                range.length,
                self.timeout,
            ) {
                let _ = fs::remove_file(target);
                return Err(error);
            }
        }
        let metadata = fs::symlink_metadata(target)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() != range.length
        {
            let _ = fs::remove_file(target);
            return Err(AppError::Conflict(
                "staged unallocated range failed its final size or file-type check".into(),
            ));
        }
        Ok(())
    }

    /// Index the coordinator-owned TSK catalog for repeated same-directory
    /// companion and exact slack-base stream lookups. The evidence image itself
    /// is never opened for writing. Call once before an image analysis run;
    /// existing catalogs are upgraded lazily so repeated worker batches do not
    /// rescan every catalog row.
    pub fn ensure_companion_index(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
    ) -> AppResult<()> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = Connection::open(&catalog_path)?;
        connection.execute_batch(
            "CREATE INDEX IF NOT EXISTS martyrdom_companions_by_parent_name \
             ON tsk_files(fs_obj_id, COALESCE(parent_path,''), name, obj_id); \
             CREATE INDEX IF NOT EXISTS martyrdom_companions_by_normalized_parent \
             ON tsk_files(fs_obj_id, lower(replace(COALESCE(parent_path,''),char(92),'/')), obj_id); \
             CREATE INDEX IF NOT EXISTS martyrdom_slack_base_by_stream \
             ON tsk_files(fs_obj_id,meta_addr,COALESCE(attr_type,-1),COALESCE(attr_id,-1),obj_id) \
             WHERE type=0;",
        )?;
        // Optional TSK-specific partial indexes (AD1/ZIP catalogs use a narrower
        // `tsk_files` schema without `has_layout` or `tsk_file_layout`).
        let _ = connection.execute_batch(
            "CREATE INDEX IF NOT EXISTS martyrdom_deleted_candidates \
             ON tsk_files(fs_obj_id, meta_addr, obj_id) \
             WHERE type=0 AND COALESCE(has_layout,0)=0 AND meta_type=1 \
               AND (COALESCE(dir_flags,0)&2)<>0 AND (COALESCE(meta_flags,0)&2)<>0;",
        );
        let _ = connection.execute_batch(
            "CREATE INDEX IF NOT EXISTS martyrdom_unallocated_files \
             ON tsk_files(obj_id) WHERE type=4;",
        );
        let _ = connection.execute_batch(
            "CREATE INDEX IF NOT EXISTS martyrdom_efs_attr_256 \
             ON tsk_files(fs_obj_id, meta_addr, obj_id) WHERE type=0 AND attr_type=256;",
        );
        let has_layout_table = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='tsk_file_layout')",
                [],
                |row| row.get::<_, bool>(0),
            )
            .unwrap_or(false);
        if has_layout_table {
            let _ = connection.execute_batch(
                "CREATE INDEX IF NOT EXISTS martyrdom_file_layout_by_obj \
                 ON tsk_file_layout(obj_id, sequence);",
            );
        }
        self.catalog_pool.invalidate(&catalog_path);
        Ok(())
    }

    pub fn keepass_keyfile_companion(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Option<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog_path)?;
        load_keepass_keyfile_companion_with_connection(&connection, &source.id, object_id)
    }

    pub fn sqlite_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Vec<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog_path)?;
        load_sqlite_companions_with_connection(&connection, &source.id, object_id)
    }

    pub fn electron_profile_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
        leveldb_manifest: Option<&str>,
    ) -> AppResult<ElectronImageGroup> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        load_electron_profile_companions(&catalog_path, &source.id, object_id, leveldb_manifest)
    }

    pub fn chromium_linux_keyring_companion(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Vec<ImageCompanion>> {
        self.linux_keyring_companion(case_id, source, file_id, LinuxKeyringConsumer::Chromium)
    }

    pub fn electron_linux_keyring_companion(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Vec<ImageCompanion>> {
        self.linux_keyring_companion(case_id, source, file_id, LinuxKeyringConsumer::Electron)
    }

    fn linux_keyring_companion(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
        consumer: LinuxKeyringConsumer,
    ) -> AppResult<Vec<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog = catalog_path(&self.data_dir, case_id, &source.id)?;
        load_linux_keyring_companion(&catalog, &source.id, object_id, consumer)
    }

    pub fn chromium_dpapi_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<DpapiImageGroup> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog = catalog_path(&self.data_dir, case_id, &source.id)?;
        let context = load_chromium_dpapi_context(&catalog, &source.id, object_id)?;
        let local_state = context.companions.first().ok_or_else(|| {
            AppError::Conflict("image Chromium Local State is unavailable".into())
        })?;
        if local_state.size > 1024 * 1024 {
            return Err(AppError::PayloadTooLarge(
                "image Chromium Local State exceeds the 1 MiB staging limit".into(),
            ));
        }
        let bytes = self.read_range(
            case_id,
            source,
            &local_state.file_id,
            local_state.size,
            0,
            local_state.size as usize,
        )?;
        let (v10_guid, appb_guid) = chromium_local_state_masterkey_guids(&bytes)?;
        complete_chromium_dpapi_context_with_appb(
            &catalog,
            &source.id,
            context,
            v10_guid.as_deref(),
            appb_guid.as_deref(),
        )
    }

    pub fn windows_wireguard_dpapi_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<DpapiImageGroup> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog = catalog_path(&self.data_dir, case_id, &source.id)?;
        let primary = load_catalog_member(&catalog, &source.id, object_id)?;
        if primary.size > 1024 * 1024 {
            return Err(AppError::PayloadTooLarge(
                "image Windows WireGuard configuration exceeds the 1 MiB staging limit".into(),
            ));
        }
        let bytes = self.read_range(
            case_id,
            source,
            &primary.file_id,
            primary.size,
            0,
            primary.size as usize,
        )?;
        let guid = parse_classic_dpapi_blob_metadata(&bytes)
            .map_err(|_| {
                AppError::Conflict("image Windows WireGuard DPAPI envelope is invalid".into())
            })?
            .masterkey_guid;
        complete_windows_wireguard_dpapi_context(&catalog, &source.id, object_id, &guid)
    }

    pub fn windows_wifi_dpapi_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<DpapiImageGroup> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog = catalog_path(&self.data_dir, case_id, &source.id)?;
        let context = load_windows_wifi_dpapi_context(&catalog, &source.id, object_id)?;
        let primary = load_catalog_member(&catalog, &source.id, object_id)?;
        if primary.size > 1024 * 1024 {
            return Err(AppError::PayloadTooLarge(
                "image Windows Wi-Fi profile exceeds the 1 MiB staging limit".into(),
            ));
        }
        let bytes = self.read_range(
            case_id,
            source,
            &primary.file_id,
            primary.size,
            0,
            primary.size as usize,
        )?;
        let guid = wlan_profile_masterkey_guid(&bytes)?;
        let hives = load_windows_wifi_system_hives(&catalog, &source.id, &context)?;
        let mut group = complete_windows_wifi_dpapi_context(&catalog, &source.id, context, &guid)?;
        group.companions.extend(hives);
        Ok(group)
    }

    pub fn windows_credential_dpapi_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<DpapiImageGroup> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog = catalog_path(&self.data_dir, case_id, &source.id)?;
        let (context, vault_parent) =
            load_windows_credential_dpapi_context(&catalog, &source.id, object_id)?;
        let primary = load_catalog_member(&catalog, &source.id, object_id)?;
        let bytes = self.read_range(
            case_id,
            source,
            &primary.file_id,
            primary.size,
            0,
            primary.size as usize,
        )?;
        let blob = if vault_parent.is_some() {
            parse_vault_policy_file(&bytes)
                .map_err(|_| AppError::Conflict("image Windows Vault policy is malformed".into()))?
        } else {
            parse_credential_file(&bytes).map_err(|_| {
                AppError::Conflict("image Windows credential file is malformed".into())
            })?
        };
        let guid = parse_classic_dpapi_blob_metadata(&blob)
            .map_err(|_| {
                AppError::Conflict("image Windows credential DPAPI envelope is invalid".into())
            })?
            .masterkey_guid;
        let fs_object_id = context.fs_object_id;
        let mut group = complete_dpapi_context(&catalog, &source.id, context, &guid)?;
        if let Some(parent) = vault_parent {
            group.companions.extend(load_vault_record_companions(
                &catalog,
                &source.id,
                fs_object_id,
                &parent,
            )?);
        }
        Ok(group)
    }

    pub fn windows_powershell_dpapi_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<DpapiImageGroup> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog = catalog_path(&self.data_dir, case_id, &source.id)?;
        let context = load_windows_powershell_dpapi_context(&catalog, &source.id, object_id)?;
        let primary = load_catalog_member(&catalog, &source.id, object_id)?;
        if primary.size > 2 * 1024 * 1024 {
            return Err(AppError::PayloadTooLarge(
                "image Windows PowerShell CLIXML exceeds the 2 MiB staging limit".into(),
            ));
        }
        let bytes = self.read_range(
            case_id,
            source,
            &primary.file_id,
            primary.size,
            0,
            primary.size as usize,
        )?;
        let guid = powershell_clixml_masterkey_guid(&bytes)?;
        complete_dpapi_context(&catalog, &source.id, context, &guid)
    }

    pub fn onedrive_odl_keystore_companion(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Option<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog_path)?;
        load_same_dir_named_companion_with_connection(
            &connection,
            &source.id,
            object_id,
            "general.keystore",
            1024 * 1024,
            "OneDrive ODL general.keystore",
        )
    }

    pub fn filezilla_queue_wal_companion(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Option<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog_path)?;
        let primary_name: String = connection
            .query_row(
                "SELECT name FROM tsk_files WHERE obj_id=?",
                params![object_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
        if !primary_name.eq_ignore_ascii_case("queue.sqlite3") {
            return Ok(None);
        }
        load_same_dir_named_companion_with_connection(
            &connection,
            &source.id,
            object_id,
            "queue.sqlite3-wal",
            128 * 1024 * 1024,
            "FileZilla queue.sqlite3-wal",
        )
    }

    pub fn db_client_dbeaver_companion(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Option<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog_path)?;
        let primary_name: String = connection
            .query_row(
                "SELECT name FROM tsk_files WHERE obj_id=?",
                params![object_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
        if !primary_name.eq_ignore_ascii_case("credentials-config.json") {
            return Ok(None);
        }
        load_same_dir_named_companion_with_connection(
            &connection,
            &source.id,
            object_id,
            "data-sources.json",
            16 * 1024 * 1024,
            "DBeaver data-sources.json",
        )
    }

    pub fn jetbrains_companion(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Option<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog_path)?;
        let primary_name: String = connection
            .query_row(
                "SELECT name FROM tsk_files WHERE obj_id=?",
                params![object_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
        if primary_name.eq_ignore_ascii_case("dataSources.xml") {
            load_same_dir_named_companion_with_connection(
                &connection,
                &source.id,
                object_id,
                "dataSources.local.xml",
                16 * 1024 * 1024,
                "JetBrains dataSources.local.xml",
            )
        } else if primary_name.eq_ignore_ascii_case("changes.storageData") {
            load_same_dir_named_companion_with_connection(
                &connection,
                &source.id,
                object_id,
                "changes.storageRecordIndex",
                64 * 1024 * 1024,
                "JetBrains changes.storageRecordIndex",
            )
        } else {
            Ok(None)
        }
    }

    pub fn windows_wmi_repository_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Vec<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog_path)?;
        let primary_name: String = connection
            .query_row(
                "SELECT name FROM tsk_files WHERE obj_id=?",
                params![object_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
        if !primary_name.eq_ignore_ascii_case("OBJECTS.DATA") {
            return Ok(Vec::new());
        }
        let mut companions = Vec::new();
        for (wanted, max_bytes, label) in [
            ("MAPPING1.MAP", 16 * 1024 * 1024, "WMI MAPPING1.MAP"),
            ("MAPPING2.MAP", 16 * 1024 * 1024, "WMI MAPPING2.MAP"),
            ("MAPPING3.MAP", 16 * 1024 * 1024, "WMI MAPPING3.MAP"),
            ("INDEX.BTR", 128 * 1024 * 1024, "WMI INDEX.BTR"),
        ] {
            if let Some(member) = load_same_dir_named_companion_with_connection(
                &connection,
                &source.id,
                object_id,
                wanted,
                max_bytes,
                label,
            )? {
                companions.push(member);
            }
        }
        Ok(companions)
    }

    pub fn zoom_decrypted_wal_companion(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Option<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog_path)?;
        let primary_name: String = connection
            .query_row(
                "SELECT name FROM tsk_files WHERE obj_id=?",
                params![object_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
        if primary_name.is_empty()
            || primary_name.contains(['/', '\\'])
            || primary_name.chars().any(char::is_control)
        {
            return Ok(None);
        }
        let wanted_wal = format!("{primary_name}-wal");
        load_same_dir_named_companion_with_connection(
            &connection,
            &source.id,
            object_id,
            &wanted_wal,
            512 * 1024 * 1024,
            "Zoom SQLite -wal",
        )
    }

    pub fn windows_cryptnet_content_companion(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Option<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog_path)?;
        load_cryptnet_content_companion_with_connection(&connection, &source.id, object_id)
    }

    pub fn web_container_logs_companion(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Option<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog_path)?;
        let primary_name: String = connection
            .query_row(
                "SELECT name FROM tsk_files WHERE obj_id=?",
                params![object_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
        if !primary_name.eq_ignore_ascii_case("config.v2.json") {
            return Ok(None);
        }
        load_same_dir_named_companion_with_connection(
            &connection,
            &source.id,
            object_id,
            "hostconfig.json",
            16 * 1024 * 1024,
            "Docker hostconfig.json",
        )
    }

    pub fn macos_unified_logs_timesync_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Vec<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog_path)?;
        load_macos_timesync_companions_with_connection(&connection, &source.id, object_id)
    }

    pub fn cloud_vault_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Vec<(String, ImageCompanion)>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog_path)?;
        load_cloud_vault_companions_with_connection(&connection, &source.id, object_id)
    }

    pub fn rdcman_dpapi_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Vec<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog = catalog_path(&self.data_dir, case_id, &source.id)?;
        let Some((fs_object_id, masterkey_parent, primary_size)) =
            load_optional_user_dpapi_context(&catalog, object_id)?
        else {
            return Ok(Vec::new());
        };
        if primary_size == 0 || primary_size > 16 * 1024 * 1024 {
            return Ok(Vec::new());
        }
        let bytes = self.read_range(
            case_id,
            source,
            file_id,
            primary_size,
            0,
            primary_size as usize,
        )?;
        let guids = rdcman_dpapi_masterkey_guids(&bytes);
        if guids.is_empty() {
            return Ok(Vec::new());
        }
        let mut companions = Vec::new();
        for guid in guids {
            if let Some(companion) = find_optional_user_dpapi_masterkey(
                &catalog,
                &source.id,
                fs_object_id,
                &masterkey_parent,
                &guid,
            )? {
                companions.push(companion);
            }
        }
        Ok(companions)
    }

    pub fn msal_dpapi_companion(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Option<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog)?;
        let primary_name: String = connection
            .query_row(
                "SELECT name FROM tsk_files WHERE obj_id=?",
                params![object_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
        drop(connection);
        if !primary_name.eq_ignore_ascii_case("msal_token_cache.bin") {
            return Ok(None);
        }
        let Some((fs_object_id, masterkey_parent, primary_size)) =
            load_optional_user_dpapi_context(&catalog, object_id)?
        else {
            return Ok(None);
        };
        if primary_size == 0 || primary_size > 16 * 1024 * 1024 {
            return Ok(None);
        }
        let bytes = self.read_range(
            case_id,
            source,
            file_id,
            primary_size,
            0,
            primary_size as usize,
        )?;
        let Some(guid) = msal_dpapi_masterkey_guid(&bytes) else {
            return Ok(None);
        };
        find_optional_user_dpapi_masterkey(
            &catalog,
            &source.id,
            fs_object_id,
            &masterkey_parent,
            &guid,
        )
    }

    pub fn registry_transaction_log_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Vec<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog_path)?;
        load_registry_transaction_log_companions_with_connection(&connection, &source.id, object_id)
    }

    pub fn windows_account_secret_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Vec<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        load_windows_account_secret_companions(&catalog_path, &source.id, object_id)
    }

    pub fn firefox_login_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Vec<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        load_firefox_login_companions(&catalog_path, &source.id, object_id)
    }

    pub fn mail_credentials_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Vec<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog)?;
        let primary_name: String = connection
            .query_row(
                "SELECT name FROM tsk_files WHERE obj_id=?",
                params![object_id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
        let lower = primary_name.to_ascii_lowercase();
        if lower == "logins.json" {
            let prefs = load_same_dir_named_companion_with_connection(
                &connection,
                &source.id,
                object_id,
                "prefs.js",
                64 * 1024 * 1024,
                "mail client prefs.js",
            )?;
            drop(connection);
            let mut companions = load_firefox_login_companions(&catalog, &source.id, object_id)?;
            if let Some(prefs) = prefs {
                companions.push(prefs);
            }
            return Ok(companions);
        }
        drop(connection);
        if lower == "ntuser.dat" || lower == "accounts.dat" {
            return load_all_optional_user_dpapi_masterkeys(&catalog, &source.id, object_id);
        }
        Ok(Vec::new())
    }

    pub fn encrypted_notes_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Vec<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog)?;
        load_session_desktop_companions_with_connection(&connection, &source.id, object_id)
    }

    pub fn terminal_sftp_dpapi_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Vec<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog = catalog_path(&self.data_dir, case_id, &source.id)?;
        let connection = self.catalog_pool.checkout(&catalog)?;
        let (raw_parent, name): (String, String) = connection
            .query_row(
                "SELECT COALESCE(parent_path,''),name FROM tsk_files WHERE obj_id=?",
                params![object_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
        drop(connection);
        let full_lower = format!(
            "{}{}",
            normalized_catalog_parent(&raw_parent),
            name
        )
        .to_ascii_lowercase();
        let needs_dpapi = full_lower.contains("/svn.simple/")
            || (name.to_ascii_lowercase().ends_with(".xml") && full_lower.contains("smartftp"));
        if !needs_dpapi {
            return Ok(Vec::new());
        }
        load_all_optional_user_dpapi_masterkeys(&catalog, &source.id, object_id)
    }

    pub fn devops_secrets_companions(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
    ) -> AppResult<Vec<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog = catalog_path(&self.data_dir, case_id, &source.id)?;
        load_devops_secrets_companions(&catalog, &source.id, object_id)
    }

    pub fn firefox_cache2_members(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
        maximum_members: usize,
    ) -> AppResult<Vec<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        load_firefox_cache2_members(&catalog_path, &source.id, object_id, maximum_members)
    }

    pub fn firefox_cache_v1_members(
        &self,
        case_id: &str,
        source: &DataSourceRecord,
        file_id: &str,
        maximum_members: usize,
    ) -> AppResult<Vec<ImageCompanion>> {
        if source.case_id != case_id {
            return Err(AppError::NotFound("data source".into()));
        }
        let object_id = parse_object_id(&source.id, file_id)?;
        let catalog_path = catalog_path(&self.data_dir, case_id, &source.id)?;
        load_firefox_cache_v1_members(&catalog_path, &source.id, object_id, maximum_members)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NtfsExtendDirectory {
    object_id: i64,
    filesystem_object_id: i64,
    metadata_address: i64,
    filesystem_offset_bytes: u64,
    sector_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUsnStream {
    metadata_address: i64,
    attribute_type: i64,
    attribute_id: i64,
    name: String,
    size: u64,
}

fn discover_ntfs_usn_journal_streams(
    catalog_path: &Path,
    source_id: &str,
    segments: &[PathBuf],
    fls_program: &OsStr,
    timeout: Duration,
    runner: &dyn TskCommandRunner,
) -> AppResult<Vec<ImageNamedStream>> {
    let mut connection = Connection::open(catalog_path)?;
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS martyrdom_ntfs_usn_streams(
            fs_obj_id INTEGER NOT NULL,
            meta_addr INTEGER NOT NULL,
            attr_type INTEGER NOT NULL,
            attr_id INTEGER NOT NULL,
            parent_obj_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            size INTEGER NOT NULL CHECK(size >= 0),
            PRIMARY KEY(fs_obj_id,meta_addr,attr_type,attr_id)
         );
         CREATE TABLE IF NOT EXISTS martyrdom_ntfs_usn_scans(
            fs_obj_id INTEGER PRIMARY KEY,
            extend_meta_addr INTEGER NOT NULL
         );",
    )?;

    let existing_filesystems = {
        let mut statement = connection.prepare(
            "SELECT DISTINCT fs_obj_id FROM (
                SELECT stream.fs_obj_id AS fs_obj_id FROM tsk_files stream
                 WHERE stream.type=0 AND COALESCE(stream.meta_type,0)=1
                   AND (COALESCE(stream.dir_flags,0) & 2)=0
                   AND (COALESCE(stream.meta_flags,0) & 2)=0
                   AND ((lower(stream.name)=lower('$UsnJrnl:$J')
                         AND lower(replace(COALESCE(stream.parent_path,''),'\\','/'))=lower('/$Extend/'))
                     OR (lower(stream.name)=lower('$J')
                         AND lower(replace(COALESCE(stream.parent_path,''),'\\','/'))=lower('/$Extend/$UsnJrnl/')))
                UNION ALL
                SELECT fs_obj_id FROM martyrdom_ntfs_usn_streams
             )",
        )?;
        let rows = statement.query_map([], |row| row.get::<_, i64>(0))?;
        rows.collect::<Result<std::collections::HashSet<_>, _>>()?
    };
    let scanned = {
        let mut statement = connection.prepare("SELECT fs_obj_id FROM martyrdom_ntfs_usn_scans")?;
        let rows = statement.query_map([], |row| row.get::<_, i64>(0))?;
        rows.collect::<Result<std::collections::HashSet<_>, _>>()?
    };
    let directories = load_ntfs_extend_directories(&connection)?;
    for directory in directories {
        if scanned.contains(&directory.filesystem_object_id)
            || existing_filesystems.contains(&directory.filesystem_object_id)
        {
            continue;
        }
        if directory.filesystem_offset_bytes % directory.sector_size != 0 {
            return Err(AppError::Conflict(format!(
                "NTFS filesystem offset {} is not aligned to sector size {}",
                directory.filesystem_offset_bytes, directory.sector_size
            )));
        }
        let output = runner.list_directory(
            fls_program,
            &TskDirectoryInvocation {
                segments: segments.to_vec(),
                sector_size: directory.sector_size,
                filesystem_offset_sectors: directory.filesystem_offset_bytes
                    / directory.sector_size,
                metadata_address: directory.metadata_address,
            },
            timeout,
        )?;
        let parsed = parse_fls_usn_stream(&output)?;
        let transaction = connection.transaction()?;
        if let Some(stream) = parsed {
            let size = i64::try_from(stream.size).map_err(|_| {
                AppError::Conflict("NTFS USN journal size exceeds the catalog range".into())
            })?;
            transaction.execute(
                "INSERT INTO martyrdom_ntfs_usn_streams(
                    fs_obj_id,meta_addr,attr_type,attr_id,parent_obj_id,name,size
                 ) VALUES(?,?,?,?,?,?,?)
                 ON CONFLICT(fs_obj_id,meta_addr,attr_type,attr_id) DO UPDATE SET
                    parent_obj_id=excluded.parent_obj_id,
                    name=excluded.name,
                    size=excluded.size",
                params![
                    directory.filesystem_object_id,
                    stream.metadata_address,
                    stream.attribute_type,
                    stream.attribute_id,
                    directory.object_id,
                    stream.name,
                    size,
                ],
            )?;
        }
        transaction.execute(
            "INSERT INTO martyrdom_ntfs_usn_scans(fs_obj_id,extend_meta_addr)
             VALUES(?,?) ON CONFLICT(fs_obj_id) DO UPDATE SET
             extend_meta_addr=excluded.extend_meta_addr",
            params![directory.filesystem_object_id, directory.metadata_address],
        )?;
        transaction.commit()?;
    }
    load_cataloged_usn_streams(&connection, source_id)
}

fn load_cataloged_usn_streams(
    connection: &Connection,
    source_id: &str,
) -> AppResult<Vec<ImageNamedStream>> {
    let mut streams = Vec::new();
    {
        let mut statement = connection.prepare(
            "SELECT stream.obj_id, extend.obj_id, stream.name,
                    COALESCE(stream.parent_path,''), COALESCE(stream.size,0)
             FROM tsk_files stream
             JOIN tsk_files extend ON extend.fs_obj_id=stream.fs_obj_id
                AND lower(extend.name)=lower('$Extend')
                AND replace(COALESCE(extend.parent_path,''),'\\','/')='/'
                AND COALESCE(extend.meta_type,0)=2
                AND (COALESCE(extend.dir_flags,0) & 2)=0
                AND (COALESCE(extend.meta_flags,0) & 2)=0
             WHERE stream.type=0 AND COALESCE(stream.meta_type,0)=1
               AND COALESCE(stream.dir_type,0)<>3
               AND (COALESCE(stream.dir_flags,0) & 2)=0
               AND (COALESCE(stream.meta_flags,0) & 2)=0
               AND ((lower(stream.name)=lower('$UsnJrnl:$J')
                     AND lower(replace(COALESCE(stream.parent_path,''),'\\','/'))=lower('/$Extend/'))
                 OR (lower(stream.name)=lower('$J')
                     AND lower(replace(COALESCE(stream.parent_path,''),'\\','/'))=lower('/$Extend/$UsnJrnl/')))
             ORDER BY stream.obj_id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })?;
        for row in rows {
            let (object_id, parent_object_id, name, parent_path, size) = row?;
            let size = u64::try_from(size).map_err(|_| {
                AppError::Conflict("cataloged NTFS USN stream has a negative size".into())
            })?;
            streams.push(ImageNamedStream {
                file_id: format!("{source_id}:tsk:{object_id}"),
                parent_file_id: Some(format!("{source_id}:tsk:{parent_object_id}")),
                source_path: catalog_relative_path(&parent_path, &name),
                name,
                size,
            });
        }
    }
    {
        let mut statement = connection.prepare(
            "SELECT fs_obj_id,meta_addr,attr_type,attr_id,parent_obj_id,name,size
             FROM martyrdom_ntfs_usn_streams ORDER BY fs_obj_id,meta_addr,attr_type,attr_id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, i64>(6)?,
            ))
        })?;
        for row in rows {
            let (fs_object_id, metadata_address, attribute_type, attribute_id, parent, name, size) =
                row?;
            let size = u64::try_from(size).map_err(|_| {
                AppError::Conflict("discovered NTFS USN stream has a negative size".into())
            })?;
            streams.push(ImageNamedStream {
                file_id: ntfs_stream_file_id(
                    source_id,
                    fs_object_id,
                    metadata_address,
                    attribute_type,
                    attribute_id,
                ),
                parent_file_id: Some(format!("{source_id}:tsk:{parent}")),
                source_path: format!("$Extend/{name}"),
                name,
                size,
            });
        }
    }
    streams.sort_by(|left, right| left.file_id.cmp(&right.file_id));
    streams.dedup_by(|left, right| left.file_id == right.file_id);
    Ok(streams)
}

fn load_ntfs_extend_directories(connection: &Connection) -> AppResult<Vec<NtfsExtendDirectory>> {
    let mut statement = connection.prepare(
        "SELECT f.obj_id,f.fs_obj_id,f.meta_addr,fs.img_offset,
                COALESCE(NULLIF(img.ssize,0),512)
         FROM tsk_files f
         JOIN tsk_fs_info fs ON fs.obj_id=f.fs_obj_id
         JOIN tsk_image_info img ON img.obj_id=f.data_source_obj_id
         WHERE fs.fs_type=1 AND lower(f.name)=lower('$Extend')
           AND replace(COALESCE(f.parent_path,''),'\\','/')='/'
           AND COALESCE(f.meta_type,0)=2
           AND (COALESCE(f.dir_flags,0) & 2)=0
           AND (COALESCE(f.meta_flags,0) & 2)=0
         ORDER BY f.fs_obj_id,f.obj_id",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, i64>(4)?,
        ))
    })?;
    let mut directories = Vec::new();
    for row in rows {
        let (object_id, filesystem_object_id, metadata_address, filesystem_offset, sector_size) =
            row?;
        directories.push(NtfsExtendDirectory {
            object_id,
            filesystem_object_id,
            metadata_address,
            filesystem_offset_bytes: u64::try_from(filesystem_offset).map_err(|_| {
                AppError::Conflict("NTFS filesystem has a negative image offset".into())
            })?,
            sector_size: u64::try_from(sector_size)
                .ok()
                .filter(|value| *value > 0)
                .unwrap_or(DEFAULT_SECTOR_SIZE),
        });
    }
    Ok(directories)
}

fn parse_fls_usn_stream(output: &[u8]) -> AppResult<Option<ParsedUsnStream>> {
    let output = std::str::from_utf8(output).map_err(|_| {
        AppError::Conflict("The Sleuth Kit returned non-UTF-8 directory output".into())
    })?;
    let mut matched = None;
    for line in output.lines() {
        let fields = line.split('\t').collect::<Vec<_>>();
        if fields.len() < 7 || !fields[1].eq_ignore_ascii_case("$UsnJrnl:$J") {
            continue;
        }
        let descriptor = fields[0].trim();
        let address = descriptor
            .strip_prefix("r/r ")
            .and_then(|value| value.strip_suffix(':'))
            .ok_or_else(|| {
                AppError::Conflict(
                    "The Sleuth Kit reported the USN journal as a non-regular or malformed entry"
                        .into(),
                )
            })?;
        let parts = address.split('-').collect::<Vec<_>>();
        if parts.len() != 3 {
            return Err(AppError::Conflict(
                "The Sleuth Kit USN journal locator was not metadata-attribute-id".into(),
            ));
        }
        let metadata_address = parse_nonnegative_i64(parts[0], "metadata address")?;
        let attribute_type = parse_positive_i64(parts[1], "attribute type")?;
        let attribute_id = parse_nonnegative_i64(parts[2], "attribute id")?;
        let size = fields[6].parse::<u64>().map_err(|_| {
            AppError::Conflict("The Sleuth Kit USN journal size was not an integer".into())
        })?;
        let candidate = ParsedUsnStream {
            metadata_address,
            attribute_type,
            attribute_id,
            name: fields[1].to_owned(),
            size,
        };
        if matched
            .as_ref()
            .is_some_and(|current| current != &candidate)
        {
            return Err(AppError::Conflict(
                "The Sleuth Kit reported multiple allocated USN journal streams".into(),
            ));
        }
        matched = Some(candidate);
    }
    Ok(matched)
}

fn parse_positive_i64(value: &str, label: &str) -> AppResult<i64> {
    let parsed = parse_nonnegative_i64(value, label)?;
    if parsed == 0 {
        return Err(AppError::Conflict(format!(
            "The Sleuth Kit USN journal {label} was zero"
        )));
    }
    Ok(parsed)
}

fn parse_nonnegative_i64(value: &str, label: &str) -> AppResult<i64> {
    let parsed = value.parse::<i64>().map_err(|_| {
        AppError::Conflict(format!(
            "The Sleuth Kit USN journal {label} was not an integer"
        ))
    })?;
    if parsed < 0 || parsed.to_string() != value {
        return Err(AppError::Conflict(format!(
            "The Sleuth Kit USN journal {label} was not canonical"
        )));
    }
    Ok(parsed)
}

fn load_verified_deleted_file_candidates(
    catalog_path: &Path,
    maximum_files: usize,
    maximum_file_bytes: u64,
    maximum_total_bytes: u64,
) -> AppResult<Vec<DeletedFileCandidate>> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    for table in ["tsk_files", "tsk_fs_info", "tsk_image_info"] {
        let exists = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
            [table],
            |row| row.get::<_, bool>(0),
        )?;
        if !exists {
            return Err(AppError::Unavailable(format!(
                "The Sleuth Kit catalog cannot enumerate deleted files because '{table}' is missing"
            )));
        }
    }

    let mut statement = connection.prepare(
        "SELECT f.obj_id,f.fs_obj_id,f.attr_type,f.attr_id,f.meta_addr,f.meta_seq,
                f.size,CAST(f.name AS BLOB),
                CAST(COALESCE(f.parent_path,'') AS BLOB),fs.img_offset,
                COALESCE(NULLIF(img.ssize,0),512)
           FROM tsk_files f
           JOIN tsk_fs_info fs ON fs.obj_id=f.fs_obj_id
           JOIN tsk_image_info img ON img.obj_id=f.data_source_obj_id
          WHERE f.type=0 AND COALESCE(f.has_layout,0)=0
            AND f.meta_type=1 AND COALESCE(f.dir_type,0)<>3
            AND (COALESCE(f.dir_flags,0)&2)<>0
            AND (COALESCE(f.meta_flags,0)&2)<>0
          ORDER BY f.fs_obj_id,f.meta_addr,COALESCE(f.meta_seq,-1),f.obj_id",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, Option<i64>>(2)?,
            row.get::<_, Option<i64>>(3)?,
            row.get::<_, i64>(4)?,
            row.get::<_, Option<i64>>(5)?,
            row.get::<_, i64>(6)?,
            decode_tsk_catalog_text(&row.get::<_, Vec<u8>>(7)?, TskCatalogTextKind::Component),
            decode_tsk_catalog_text(&row.get::<_, Vec<u8>>(8)?, TskCatalogTextKind::Path),
            row.get::<_, i64>(9)?,
            row.get::<_, i64>(10)?,
        ))
    })?;
    let raw = rows.collect::<Result<Vec<_>, _>>()?;

    let mut stream_identities = HashMap::<(i64, i64, Option<i64>), HashSet<Option<(i64, i64)>>>::new();
    for row in &raw {
        match (row.2, row.3) {
            (Some(attribute_type), Some(attribute_id)) if attribute_type > 0 && attribute_id >= 0 => {
                stream_identities
                    .entry((row.1, row.4, row.5))
                    .or_default()
                    .insert(Some((attribute_type, attribute_id)));
            }
            (None, None) => {
                stream_identities
                    .entry((row.1, row.4, row.5))
                    .or_default()
                    .insert(None);
            }
            _ => {}
        }
    }

    let mut candidates = Vec::new();
    let mut total_bytes = 0_u64;
    for (
        object_id,
        filesystem_object_id,
        attribute_type,
        attribute_id,
        metadata_address,
        metadata_sequence,
        size,
        name,
        parent_path,
        filesystem_offset,
        sector_size,
    ) in raw
    {
        if candidates.len() == maximum_files {
            break;
        }
        let parsed_attr = match (attribute_type, attribute_id) {
            (Some(t), Some(id)) if t > 0 && id >= 0 => Some((t, id)),
            (None, None) => None,
            _ => continue,
        };
        if stream_identities
            .get(&(filesystem_object_id, metadata_address, metadata_sequence))
            .is_none_or(|streams| streams.len() != 1)
        {
            continue;
        }
        let Ok(size) = u64::try_from(size) else {
            return Err(AppError::Conflict(
                "TSK deleted-file catalog contains a negative size".into(),
            ));
        };
        if size == 0 || size > maximum_file_bytes {
            continue;
        }
        if object_id <= 0 || filesystem_object_id <= 0 || metadata_address < 0 {
            return Err(AppError::Conflict(
                "TSK deleted-file catalog contains a negative or zero identity".into(),
            ));
        }
        if name.is_empty()
            || name.len() > 255
            || matches!(name.as_str(), "." | "..")
            || name.contains(['/', '\\'])
            || name.chars().any(char::is_control)
        {
            continue;
        }
        if parent_path.len() > 4_096
            || parent_path
                .chars()
                .any(|value| value == '\0' || value.is_control())
            || parent_path
                .split(['/', '\\'])
                .any(|component| matches!(component, "." | ".."))
        {
            continue;
        }
        let filesystem_offset =
            nonnegative_catalog_u64(filesystem_offset, "deleted-file filesystem image offset")?;
        let sector_size = nonnegative_catalog_u64(sector_size, "deleted-file sector size")?;
        if sector_size == 0 || filesystem_offset % sector_size != 0 {
            return Err(AppError::Conflict(format!(
                "deleted-file filesystem offset {filesystem_offset} is not aligned to sector size {sector_size}"
            )));
        }
        let projected = total_bytes
            .checked_add(size)
            .ok_or_else(|| AppError::BadRequest("deleted-file byte total overflowed".into()))?;
        if projected > maximum_total_bytes {
            continue;
        }
        let logical_path = if parent_path.is_empty() || parent_path == "/" {
            format!("/{name}")
        } else {
            format!("{}/{name}", parent_path.trim_end_matches(['/', '\\']))
        };
        if logical_path.len() > 4_096 {
            continue;
        }
        let (attribute_type, attribute_id) = match parsed_attr {
            Some((t, id)) => (
                Some(
                    u32::try_from(t).map_err(|_| {
                        AppError::Conflict("deleted-file attribute type exceeds u32".into())
                    })?,
                ),
                Some(
                    u16::try_from(id).map_err(|_| {
                        AppError::Conflict("deleted-file attribute id exceeds u16".into())
                    })?,
                ),
            ),
            None => (None, None),
        };
        let metadata_address_u64 = u64::try_from(metadata_address)
            .map_err(|_| AppError::Conflict("deleted-file metadata address is negative".into()))?;
        let metadata_sequence_u64 = metadata_sequence
            .map(|value| {
                u64::try_from(value).map_err(|_| {
                    AppError::Conflict("deleted-file metadata sequence is negative".into())
                })
            })
            .transpose()?;
        let id = match (attribute_type, attribute_id) {
            (Some(t), Some(id)) => format!(
                "tsk-deleted:{object_id}:{filesystem_object_id}:{metadata_address}:{t}:{id}"
            ),
            _ => format!("tsk-deleted:{object_id}:{filesystem_object_id}:{metadata_address}"),
        };
        candidates.push(DeletedFileCandidate {
            id,
            source_object_id: object_id,
            filesystem_id: format!("tsk-fs:{filesystem_object_id}"),
            filesystem_offset_sectors: filesystem_offset / sector_size,
            sector_size,
            metadata_address: metadata_address_u64,
            metadata_sequence: metadata_sequence_u64,
            attribute_type,
            attribute_id,
            logical_path,
            name,
            size,
        });
        total_bytes = projected;
    }
    Ok(candidates)
}

/// O(1)/O(log N) single-candidate re-verification for `extract_deleted_file`.
/// Replaces re-scanning the entire `tsk_files` table on every extracted file while
/// enforcing the exact same row flags, stream-identity uniqueness, path hygiene,
/// and sector-alignment invariants as `load_verified_deleted_file_candidates`.
fn verify_single_deleted_file_candidate(
    connection: &Connection,
    candidate: &DeletedFileCandidate,
) -> AppResult<DeletedFileCandidate> {
    if candidate.source_object_id <= 0 {
        return Err(AppError::NotFound("deleted image file".into()));
    }
    let mut statement = connection.prepare_cached(
        "SELECT f.obj_id,f.fs_obj_id,f.attr_type,f.attr_id,f.meta_addr,f.meta_seq,
                f.size,CAST(f.name AS BLOB),
                CAST(COALESCE(f.parent_path,'') AS BLOB),fs.img_offset,
                COALESCE(NULLIF(img.ssize,0),512)
           FROM tsk_files f
           JOIN tsk_fs_info fs ON fs.obj_id=f.fs_obj_id
           JOIN tsk_image_info img ON img.obj_id=f.data_source_obj_id
          WHERE f.obj_id=?1
            AND f.type=0 AND COALESCE(f.has_layout,0)=0
            AND f.meta_type=1 AND COALESCE(f.dir_type,0)<>3
            AND (COALESCE(f.dir_flags,0)&2)<>0
            AND (COALESCE(f.meta_flags,0)&2)<>0",
    )?;
    let row = statement
        .query_row([candidate.source_object_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, Option<i64>>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, Option<i64>>(5)?,
                row.get::<_, i64>(6)?,
                decode_tsk_catalog_text(&row.get::<_, Vec<u8>>(7)?, TskCatalogTextKind::Component),
                decode_tsk_catalog_text(&row.get::<_, Vec<u8>>(8)?, TskCatalogTextKind::Path),
                row.get::<_, i64>(9)?,
                row.get::<_, i64>(10)?,
            ))
        })
        .optional()?
        .ok_or_else(|| AppError::NotFound("deleted image file".into()))?;
    let (
        object_id,
        filesystem_object_id,
        attribute_type,
        attribute_id,
        metadata_address,
        metadata_sequence,
        size,
        name,
        parent_path,
        filesystem_offset,
        sector_size,
    ) = row;
    let parsed_attr = match (attribute_type, attribute_id) {
        (Some(t), Some(id)) if t > 0 && id >= 0 => Some((t, id)),
        (None, None) => None,
        _ => return Err(AppError::NotFound("deleted image file".into())),
    };
    let mut sibling_stmt = connection.prepare_cached(
        "SELECT attr_type, attr_id FROM tsk_files
          WHERE type=0 AND fs_obj_id=?1 AND meta_addr=?2
            AND COALESCE(has_layout,0)=0
            AND meta_type=1 AND COALESCE(dir_type,0)<>3
            AND (COALESCE(dir_flags,0)&2)<>0
            AND (COALESCE(meta_flags,0)&2)<>0
            AND meta_seq IS ?3
            AND ((attr_type IS NULL AND attr_id IS NULL)
                 OR (attr_type > 0 AND attr_id >= 0))",
    )?;
    let mut distinct_streams: HashSet<Option<(i64, i64)>> = HashSet::new();
    let siblings = sibling_stmt.query_map(
        params![filesystem_object_id, metadata_address, metadata_sequence],
        |r| Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?)),
    )?;
    for s in siblings {
        let pair = match s? {
            (Some(t), Some(id)) => Some((t, id)),
            (None, None) => None,
            _ => continue,
        };
        distinct_streams.insert(pair);
        if distinct_streams.len() > 1 {
            return Err(AppError::NotFound("deleted image file".into()));
        }
    }
    if distinct_streams.len() != 1 {
        return Err(AppError::NotFound("deleted image file".into()));
    }
    let Ok(size) = u64::try_from(size) else {
        return Err(AppError::Conflict(
            "TSK deleted-file catalog contains a negative size".into(),
        ));
    };
    if size == 0 {
        return Err(AppError::NotFound("deleted image file".into()));
    }
    if object_id <= 0 || filesystem_object_id <= 0 || metadata_address < 0 {
        return Err(AppError::Conflict(
            "TSK deleted-file catalog contains a negative or zero identity".into(),
        ));
    }
    if name.is_empty()
        || name.len() > 255
        || matches!(name.as_str(), "." | "..")
        || name.contains(['/', '\\'])
        || name.chars().any(char::is_control)
    {
        return Err(AppError::NotFound("deleted image file".into()));
    }
    if parent_path.len() > 4_096
        || parent_path
            .chars()
            .any(|value| value == '\0' || value.is_control())
        || parent_path
            .split(['/', '\\'])
            .any(|component| matches!(component, "." | ".."))
    {
        return Err(AppError::NotFound("deleted image file".into()));
    }
    let filesystem_offset =
        nonnegative_catalog_u64(filesystem_offset, "deleted-file filesystem image offset")?;
    let sector_size = nonnegative_catalog_u64(sector_size, "deleted-file sector size")?;
    if sector_size == 0 || filesystem_offset % sector_size != 0 {
        return Err(AppError::Conflict(format!(
            "deleted-file filesystem offset {filesystem_offset} is not aligned to sector size {sector_size}"
        )));
    }
    let logical_path = if parent_path.is_empty() || parent_path == "/" {
        format!("/{name}")
    } else {
        format!("{}/{name}", parent_path.trim_end_matches(['/', '\\']))
    };
    if logical_path.len() > 4_096 {
        return Err(AppError::NotFound("deleted image file".into()));
    }
    let (attribute_type, attribute_id) = match parsed_attr {
        Some((t, id)) => (
            Some(
                u32::try_from(t).map_err(|_| {
                    AppError::Conflict("deleted-file attribute type exceeds u32".into())
                })?,
            ),
            Some(
                u16::try_from(id).map_err(|_| {
                    AppError::Conflict("deleted-file attribute id exceeds u16".into())
                })?,
            ),
        ),
        None => (None, None),
    };
    let metadata_address_u64 = u64::try_from(metadata_address)
        .map_err(|_| AppError::Conflict("deleted-file metadata address is negative".into()))?;
    let metadata_sequence_u64 = metadata_sequence
        .map(|value| {
            u64::try_from(value).map_err(|_| {
                AppError::Conflict("deleted-file metadata sequence is negative".into())
            })
        })
        .transpose()?;
    let id = match (attribute_type, attribute_id) {
        (Some(t), Some(id)) => format!(
            "tsk-deleted:{object_id}:{filesystem_object_id}:{metadata_address}:{t}:{id}"
        ),
        _ => format!("tsk-deleted:{object_id}:{filesystem_object_id}:{metadata_address}"),
    };
    Ok(DeletedFileCandidate {
        id,
        source_object_id: object_id,
        filesystem_id: format!("tsk-fs:{filesystem_object_id}"),
        filesystem_offset_sectors: filesystem_offset / sector_size,
        sector_size,
        metadata_address: metadata_address_u64,
        metadata_sequence: metadata_sequence_u64,
        attribute_type,
        attribute_id,
        logical_path,
        name,
        size,
    })
}

fn deleted_candidate_invocation(candidate: &DeletedFileCandidate) -> AppResult<TskInvocation> {
    let address = match (candidate.attribute_type, candidate.attribute_id) {
        (Some(attribute_type), Some(attribute_id)) if attribute_type > 0 => {
            format!(
                "{}-{attribute_type}-{attribute_id}",
                candidate.metadata_address
            )
        }
        _ => candidate.metadata_address.to_string(),
    };
    Ok(TskInvocation {
        segments: Vec::new(),
        image_type: None,
        sector_size: candidate.sector_size,
        filesystem_offset_sectors: candidate.filesystem_offset_sectors,
        address,
        stream_name: None,
        slack: false,
        recover_deleted: true,
        output_prefix_bytes: 0,
    })
}

fn load_verified_unallocated_ranges(
    catalog_path: &Path,
) -> AppResult<Vec<VerifiedUnallocatedRange>> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    for table in [
        "tsk_files",
        "tsk_file_layout",
        "tsk_fs_info",
        "tsk_image_info",
    ] {
        let exists = connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
            [table],
            |row| row.get::<_, bool>(0),
        )?;
        if !exists {
            return Err(AppError::Unavailable(format!(
                "The Sleuth Kit catalog cannot enumerate unallocated ranges because '{table}' is missing"
            )));
        }
    }

    let mut statement = connection.prepare(
        "SELECT f.obj_id,l.sequence,l.byte_start,l.byte_len,f.size,
                COALESCE(f.has_layout,0),COALESCE(f.dir_type,0),
                COALESCE(f.meta_type,0),COALESCE(f.dir_flags,0),
                COALESCE(f.meta_flags,0),fs.img_offset,fs.block_size,
                fs.block_count,COALESCE(NULLIF(img.ssize,0),512),img.size
           FROM tsk_files f
           JOIN tsk_file_layout l ON l.obj_id=f.obj_id
           JOIN tsk_fs_info fs ON fs.obj_id=f.fs_obj_id
           JOIN tsk_image_info img ON img.obj_id=f.data_source_obj_id
           WHERE f.type=4 AND f.name LIKE 'Unalloc!_%' ESCAPE '!'
           ORDER BY l.byte_start,f.obj_id,l.sequence",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, i64>(4)?,
            row.get::<_, i64>(5)?,
            row.get::<_, i64>(6)?,
            row.get::<_, i64>(7)?,
            row.get::<_, i64>(8)?,
            row.get::<_, i64>(9)?,
            row.get::<_, i64>(10)?,
            row.get::<_, i64>(11)?,
            row.get::<_, i64>(12)?,
            row.get::<_, i64>(13)?,
            row.get::<_, i64>(14)?,
        ))
    })?;

    let mut verified = Vec::new();
    let mut object_sizes = HashMap::<i64, (u64, u64)>::new();
    let mut range_ids = HashMap::<String, ()>::new();
    for row in rows {
        let (
            object_id,
            sequence,
            byte_start,
            byte_len,
            file_size,
            has_layout,
            directory_type,
            metadata_type,
            directory_flags,
            metadata_flags,
            filesystem_offset,
            block_size,
            filesystem_block_count,
            sector_size,
            image_size,
        ) = row?;
        if object_id < 0 || sequence < 0 {
            return Err(AppError::Conflict(
                "unallocated layout contains a negative object or sequence identifier".into(),
            ));
        }
        if has_layout != 1
            || directory_type != 5
            || metadata_type != 1
            || directory_flags & 2 == 0
            || metadata_flags & 2 == 0
        {
            return Err(AppError::Conflict(format!(
                "TSK virtual unallocated object {object_id} has inconsistent type or allocation flags"
            )));
        }
        let source_offset = nonnegative_catalog_u64(byte_start, "unallocated byte offset")?;
        let length = nonnegative_catalog_u64(byte_len, "unallocated byte length")?;
        let object_size = nonnegative_catalog_u64(file_size, "unallocated object size")?;
        let filesystem_offset =
            nonnegative_catalog_u64(filesystem_offset, "filesystem image offset")?;
        let block_size = nonnegative_catalog_u64(block_size, "filesystem block size")?;
        let filesystem_block_count =
            nonnegative_catalog_u64(filesystem_block_count, "filesystem block count")?;
        let sector_size = nonnegative_catalog_u64(sector_size, "image sector size")?;
        let image_size = nonnegative_catalog_u64(image_size, "logical image size")?;
        if length == 0 || object_size == 0 || block_size == 0 || sector_size == 0 {
            return Err(AppError::Conflict(format!(
                "TSK virtual unallocated object {object_id} contains a zero size or alignment"
            )));
        }
        if filesystem_offset % sector_size != 0 {
            return Err(AppError::Conflict(format!(
                "filesystem offset {filesystem_offset} is not aligned to sector size {sector_size}"
            )));
        }
        let relative_offset = source_offset.checked_sub(filesystem_offset).ok_or_else(|| {
            AppError::Conflict(format!(
                "unallocated range {source_offset} begins before its filesystem at {filesystem_offset}"
            ))
        })?;
        if relative_offset % block_size != 0 || length % block_size != 0 {
            return Err(AppError::Conflict(format!(
                "unallocated range at {source_offset} is not aligned to filesystem block size {block_size}"
            )));
        }
        let range_end = source_offset
            .checked_add(length)
            .ok_or_else(|| AppError::Conflict("unallocated range end overflow".into()))?;
        let filesystem_bytes = block_size
            .checked_mul(filesystem_block_count)
            .ok_or_else(|| AppError::Conflict("filesystem byte size overflow".into()))?;
        let filesystem_end = filesystem_offset
            .checked_add(filesystem_bytes)
            .ok_or_else(|| AppError::Conflict("filesystem end overflow".into()))?;
        if range_end > filesystem_end || range_end > image_size {
            return Err(AppError::Conflict(format!(
                "unallocated range at {source_offset} extends beyond its filesystem or logical image"
            )));
        }
        let block_count = length / block_size;
        let block_address = relative_offset / block_size;
        let block_end = block_address
            .checked_add(block_count)
            .ok_or_else(|| AppError::Conflict("unallocated block range overflow".into()))?;
        if block_end > filesystem_block_count {
            return Err(AppError::Conflict(
                "unallocated block range exceeds the filesystem block count".into(),
            ));
        }
        let entry = object_sizes.entry(object_id).or_insert((object_size, 0));
        if entry.0 != object_size {
            return Err(AppError::Conflict(format!(
                "TSK virtual unallocated object {object_id} has inconsistent sizes"
            )));
        }
        entry.1 = entry
            .1
            .checked_add(length)
            .ok_or_else(|| AppError::Conflict("unallocated object layout size overflow".into()))?;
        let id = format!("tsk-unallocated:{object_id}:{sequence}");
        if range_ids.insert(id.clone(), ()).is_some() {
            return Err(AppError::Conflict(format!(
                "TSK virtual unallocated layout identifier '{id}' is duplicated"
            )));
        }
        verified.push(VerifiedUnallocatedRange {
            public: UnallocatedRange {
                id,
                source_offset,
                length,
            },
            filesystem_offset,
            sector_size,
            block_size,
            block_address,
            block_count,
        });
    }

    for (object_id, (object_size, layout_size)) in object_sizes {
        if object_size != layout_size {
            return Err(AppError::Conflict(format!(
                "TSK virtual unallocated object {object_id} size {object_size} does not match its {layout_size}-byte layout"
            )));
        }
    }
    let mut previous_end = None;
    let mut previous_id = None::<String>;
    for range in &verified {
        if let Some(end) = previous_end {
            if range.public.source_offset < end {
                return Err(AppError::Conflict(format!(
                    "unallocated ranges '{}' and '{}' overlap",
                    previous_id.as_deref().unwrap_or("unknown"),
                    range.public.id
                )));
            }
        }
        previous_end = Some(range.public.source_offset + range.public.length);
        previous_id = Some(range.public.id.clone());
    }
    Ok(verified)
}

/// O(1)/O(log N) single-range re-verification for `extract_unallocated_range`.
/// Looks up only the single virtual unallocated object by primary key `f.obj_id`
/// and verifies all of its layout extents instead of scanning the full catalog.
fn verify_single_unallocated_range(
    connection: &Connection,
    range: &UnallocatedRange,
) -> AppResult<VerifiedUnallocatedRange> {
    let rest = range
        .id
        .strip_prefix("tsk-unallocated:")
        .ok_or_else(|| AppError::NotFound("unallocated image range".into()))?;
    let (obj_str, seq_str) = rest
        .split_once(':')
        .ok_or_else(|| AppError::NotFound("unallocated image range".into()))?;
    let target_object_id = obj_str
        .parse::<i64>()
        .map_err(|_| AppError::NotFound("unallocated image range".into()))?;
    let target_sequence = seq_str
        .parse::<i64>()
        .map_err(|_| AppError::NotFound("unallocated image range".into()))?;
    if target_object_id < 0 || target_sequence < 0 {
        return Err(AppError::NotFound("unallocated image range".into()));
    }

    let mut statement = connection.prepare_cached(
        "SELECT f.obj_id,l.sequence,l.byte_start,l.byte_len,f.size,
                COALESCE(f.has_layout,0),COALESCE(f.dir_type,0),
                COALESCE(f.meta_type,0),COALESCE(f.dir_flags,0),
                COALESCE(f.meta_flags,0),fs.img_offset,fs.block_size,
                fs.block_count,COALESCE(NULLIF(img.ssize,0),512),img.size
           FROM tsk_files f
           JOIN tsk_file_layout l ON l.obj_id=f.obj_id
           JOIN tsk_fs_info fs ON fs.obj_id=f.fs_obj_id
           JOIN tsk_image_info img ON img.obj_id=f.data_source_obj_id
          WHERE f.obj_id=?1 AND f.type=4 AND f.name LIKE 'Unalloc!_%' ESCAPE '!'
          ORDER BY l.byte_start,l.sequence",
    )?;
    let rows = statement.query_map([target_object_id], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, i64>(4)?,
            row.get::<_, i64>(5)?,
            row.get::<_, i64>(6)?,
            row.get::<_, i64>(7)?,
            row.get::<_, i64>(8)?,
            row.get::<_, i64>(9)?,
            row.get::<_, i64>(10)?,
            row.get::<_, i64>(11)?,
            row.get::<_, i64>(12)?,
            row.get::<_, i64>(13)?,
            row.get::<_, i64>(14)?,
        ))
    })?;

    let mut expected_object_size: Option<u64> = None;
    let mut layout_size_sum = 0_u64;
    let mut seen_sequences = HashSet::new();
    let mut previous_end: Option<u64> = None;
    let mut previous_id: Option<String> = None;
    let mut matched: Option<VerifiedUnallocatedRange> = None;

    for row in rows {
        let (
            object_id,
            sequence,
            byte_start,
            byte_len,
            file_size,
            has_layout,
            directory_type,
            metadata_type,
            directory_flags,
            metadata_flags,
            filesystem_offset,
            block_size,
            filesystem_block_count,
            sector_size,
            image_size,
        ) = row?;
        if object_id < 0 || sequence < 0 {
            return Err(AppError::Conflict(
                "unallocated layout contains a negative object or sequence identifier".into(),
            ));
        }
        if has_layout != 1
            || directory_type != 5
            || metadata_type != 1
            || directory_flags & 2 == 0
            || metadata_flags & 2 == 0
        {
            return Err(AppError::Conflict(format!(
                "TSK virtual unallocated object {object_id} has inconsistent type or allocation flags"
            )));
        }
        let source_offset = nonnegative_catalog_u64(byte_start, "unallocated byte offset")?;
        let length = nonnegative_catalog_u64(byte_len, "unallocated byte length")?;
        let object_size = nonnegative_catalog_u64(file_size, "unallocated object size")?;
        let filesystem_offset =
            nonnegative_catalog_u64(filesystem_offset, "filesystem image offset")?;
        let block_size = nonnegative_catalog_u64(block_size, "filesystem block size")?;
        let filesystem_block_count =
            nonnegative_catalog_u64(filesystem_block_count, "filesystem block count")?;
        let sector_size = nonnegative_catalog_u64(sector_size, "image sector size")?;
        let image_size = nonnegative_catalog_u64(image_size, "logical image size")?;
        if length == 0 || object_size == 0 || block_size == 0 || sector_size == 0 {
            return Err(AppError::Conflict(format!(
                "TSK virtual unallocated object {object_id} contains a zero size or alignment"
            )));
        }
        if filesystem_offset % sector_size != 0 {
            return Err(AppError::Conflict(format!(
                "filesystem offset {filesystem_offset} is not aligned to sector size {sector_size}"
            )));
        }
        let relative_offset = source_offset.checked_sub(filesystem_offset).ok_or_else(|| {
            AppError::Conflict(format!(
                "unallocated range {source_offset} begins before its filesystem at {filesystem_offset}"
            ))
        })?;
        if relative_offset % block_size != 0 || length % block_size != 0 {
            return Err(AppError::Conflict(format!(
                "unallocated range at {source_offset} is not aligned to filesystem block size {block_size}"
            )));
        }
        let range_end = source_offset
            .checked_add(length)
            .ok_or_else(|| AppError::Conflict("unallocated range end overflow".into()))?;
        let filesystem_bytes = block_size
            .checked_mul(filesystem_block_count)
            .ok_or_else(|| AppError::Conflict("filesystem byte size overflow".into()))?;
        let filesystem_end = filesystem_offset
            .checked_add(filesystem_bytes)
            .ok_or_else(|| AppError::Conflict("filesystem end overflow".into()))?;
        if range_end > filesystem_end || range_end > image_size {
            return Err(AppError::Conflict(format!(
                "unallocated range at {source_offset} extends beyond its filesystem or logical image"
            )));
        }
        let block_count = length / block_size;
        let block_address = relative_offset / block_size;
        let block_end = block_address
            .checked_add(block_count)
            .ok_or_else(|| AppError::Conflict("unallocated block range overflow".into()))?;
        if block_end > filesystem_block_count {
            return Err(AppError::Conflict(
                "unallocated block range exceeds the filesystem block count".into(),
            ));
        }
        if let Some(prev) = expected_object_size
            && prev != object_size
        {
            return Err(AppError::Conflict(format!(
                "TSK virtual unallocated object {object_id} has inconsistent sizes"
            )));
        }
        expected_object_size = Some(object_size);
        layout_size_sum = layout_size_sum
            .checked_add(length)
            .ok_or_else(|| AppError::Conflict("unallocated object layout size overflow".into()))?;
        let id = format!("tsk-unallocated:{object_id}:{sequence}");
        if !seen_sequences.insert(sequence) {
            return Err(AppError::Conflict(format!(
                "TSK virtual unallocated layout identifier '{id}' is duplicated"
            )));
        }
        if let Some(end) = previous_end
            && source_offset < end
        {
            return Err(AppError::Conflict(format!(
                "unallocated ranges '{}' and '{id}' overlap",
                previous_id.as_deref().unwrap_or("unknown"),
            )));
        }
        previous_end = Some(range_end);
        previous_id = Some(id.clone());
        if sequence == target_sequence {
            matched = Some(VerifiedUnallocatedRange {
                public: UnallocatedRange {
                    id,
                    source_offset,
                    length,
                },
                filesystem_offset,
                sector_size,
                block_size,
                block_address,
                block_count,
            });
        }
    }

    if let Some(object_size) = expected_object_size
        && object_size != layout_size_sum
    {
        return Err(AppError::Conflict(format!(
            "TSK virtual unallocated object {target_object_id} size {object_size} does not match its {layout_size_sum}-byte layout"
        )));
    }
    matched.ok_or_else(|| AppError::NotFound("unallocated image range".into()))
}

fn nonnegative_catalog_u64(value: i64, label: &str) -> AppResult<u64> {
    u64::try_from(value)
        .map_err(|_| AppError::Conflict(format!("TSK catalog contains a negative {label}")))
}

fn validate_stage_target(
    data_dir: &Path,
    case_id: &str,
    source_id: &str,
    target: &Path,
) -> AppResult<()> {
    if target.exists() {
        return Err(AppError::Conflict("staging target already exists".into()));
    }
    let basename = target
        .file_name()
        .ok_or_else(|| AppError::BadRequest("staging target has no basename".into()))?;
    let mut components = Path::new(basename).components();
    if !matches!(components.next(), Some(Component::Normal(_))) || components.next().is_some() {
        return Err(AppError::BadRequest(
            "staging target basename is not a normal path component".into(),
        ));
    }
    let allowed = data_dir
        .join("cases")
        .join(case_id)
        .join("sources")
        .join(source_id)
        .join("techniques");
    let allowed = allowed.canonicalize().map_err(|error| {
        AppError::Conflict(format!("technique staging root is unavailable: {error}"))
    })?;
    let parent = target
        .parent()
        .ok_or_else(|| AppError::BadRequest("staging target has no parent".into()))?
        .canonicalize()
        .map_err(|error| {
            AppError::Conflict(format!("staging directory is unavailable: {error}"))
        })?;
    if !parent.starts_with(&allowed) {
        return Err(AppError::BadRequest(
            "image extraction target escaped the controlled staging root".into(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinuxKeyringConsumer {
    Chromium,
    Electron,
}

fn load_linux_keyring_companion(
    catalog_path: &Path,
    source_id: &str,
    object_id: i64,
    consumer: LinuxKeyringConsumer,
) -> AppResult<Vec<ImageCompanion>> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let (fs_object_id, raw_parent, primary_name): (Option<i64>, String, String) = connection
        .query_row(
            "SELECT fs_obj_id,COALESCE(parent_path,''),name FROM tsk_files WHERE obj_id=?",
            [object_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    let fs_object_id = fs_object_id.ok_or_else(|| {
        AppError::BadRequest("image Linux keyring primary does not belong to a filesystem".into())
    })?;
    let parent = normalized_catalog_parent(&raw_parent);
    let components = parent
        .trim_matches('/')
        .split('/')
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    if components.first().copied() != Some("home") || components.len() < 4 {
        return Err(AppError::Conflict(
            "image Linux keyring recovery requires a canonical /home/<user> profile path".into(),
        ));
    }
    let user = components[1];
    if matches!(user, "." | "..")
        || user.chars().any(char::is_control)
        || user.contains(['/', '\\'])
    {
        return Err(AppError::Conflict(
            "image Linux keyring recovery source user is unsafe".into(),
        ));
    }
    let lower_components = components
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect::<Vec<_>>();
    let valid_primary = match consumer {
        LinuxKeyringConsumer::Chromium => {
            let supported_primary = matches!(
                primary_name.to_ascii_lowercase().as_str(),
                "login data" | "cookies" | "network cookies" | "web data"
            );
            let standard_browser = matches!(
                lower_components.get(3).map(String::as_str),
                Some(
                    "google-chrome"
                        | "google-chrome-beta"
                        | "chromium"
                        | "vivaldi"
                        | "opera"
                        | "opera-beta"
                        | "opera-developer"
                )
            );
            let brave = lower_components
                .get(3)
                .is_some_and(|value| value == "bravesoftware")
                && lower_components
                    .get(4)
                    .is_some_and(|value| value == "brave-browser");
            supported_primary
                && lower_components
                    .get(2)
                    .is_some_and(|value| value == ".config")
                && (standard_browser || brave)
        }
        LinuxKeyringConsumer::Electron => {
            matches!(
                primary_name.to_ascii_lowercase().as_str(),
                "current" | "config.json" | "login data" | "cookies" | "network cookies"
            ) && lower_components
                .get(2)
                .is_some_and(|value| value == ".config")
                && lower_components.iter().skip(3).any(|value| {
                    matches!(
                        value.as_str(),
                        "discord"
                            | "discordcanary"
                            | "discordptb"
                            | "signal"
                            | "signal-desktop"
                            | "slack"
                            | "microsoft teams"
                            | "teams"
                            | "zoom"
                            | "zoom.us"
                    )
                })
        }
    };
    if !valid_primary {
        return Err(AppError::Conflict(
            "image Linux keyring primary is outside a supported same-user profile context".into(),
        ));
    }

    let root = if parent.starts_with('/') { "/" } else { "" };
    let keyring_parents = [
        format!("{root}home/{user}/.local/share/keyrings/"),
        format!("{root}home/{user}/.local/share/kwalletd/"),
        format!("{root}home/{user}/.kde/share/apps/kwallet/"),
        format!("{root}home/{user}/.kde4/share/apps/kwalletd/"),
    ];
    let mut statement = connection.prepare(
        "SELECT obj_id,name,COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND replace(COALESCE(parent_path,''),char(92),'/')=? \
           AND type=0 AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
           AND (COALESCE(dir_flags,0)&2)=0 AND (COALESCE(meta_flags,0)&2)=0 \
         ORDER BY obj_id",
    )?;
    let mut wallets = Vec::new();
    let mut salts = Vec::new();
    for keyring_parent in &keyring_parents {
        let rows = statement.query_map(params![fs_object_id, keyring_parent], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut all_names = HashSet::new();
        for row in rows {
            let (id, name, raw_size) = row?;
            let size = u64::try_from(raw_size).map_err(|_| {
                AppError::Conflict("image Linux keyring has a negative catalog size".into())
            })?;
            if !all_names.insert(name.to_ascii_lowercase()) {
                return Err(AppError::Conflict(
                    "image Linux keyring directory contains case-colliding members".into(),
                ));
            }
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".keyring") && keyring_parent.ends_with("/keyrings/") {
                wallets.push((id, name, size, keyring_parent.clone()));
            } else if lower.ends_with(".kwl") && !keyring_parent.ends_with("/keyrings/") {
                wallets.push((id, name, size, keyring_parent.clone()));
            } else if lower.ends_with(".salt") && !keyring_parent.ends_with("/keyrings/") {
                salts.push((id, name, size, keyring_parent.clone()));
            }
        }
    }
    if wallets.len() != 1 {
        return Err(AppError::Conflict(
            "image Linux keyring recovery requires exactly one same-user *.keyring or *.kwl file"
                .into(),
        ));
    }
    let (id, name, size, wallet_parent) = wallets.pop().expect("one Linux keyring wallet");
    if size > 32 * 1024 * 1024 {
        return Err(AppError::PayloadTooLarge(
            "image Linux keyring wallet exceeds 32 MiB".into(),
        ));
    }
    let is_kwallet = name.to_ascii_lowercase().ends_with(".kwl");
    let mut selected = vec![ImageCompanion {
        file_id: format!("{source_id}:tsk:{id}"),
        source_path: format!(
            "/{}",
            catalog_relative_path(&wallet_parent, &name).trim_start_matches('/')
        ),
        name: name.clone(),
        size,
    }];
    if is_kwallet {
        let stem = Path::new(&name)
            .file_stem()
            .and_then(|value| value.to_str())
            .ok_or_else(|| {
                AppError::Conflict("image KWallet basename is not bounded UTF-8".into())
            })?;
        let mut matching = salts
            .into_iter()
            .filter(|(_, salt_name, _, salt_parent)| {
                salt_parent == &wallet_parent
                    && Path::new(salt_name)
                        .file_stem()
                        .and_then(|value| value.to_str())
                        == Some(stem)
            })
            .collect::<Vec<_>>();
        if matching.len() > 1 {
            return Err(AppError::Conflict(
                "image KWallet has ambiguous matching salt companions".into(),
            ));
        }
        if let Some((salt_id, salt_name, salt_size, salt_parent)) = matching.pop() {
            if salt_size != 56 {
                return Err(AppError::Conflict(
                    "image KWallet PBKDF2 salt must be exactly 56 bytes".into(),
                ));
            }
            selected.push(ImageCompanion {
                file_id: format!("{source_id}:tsk:{salt_id}"),
                source_path: format!(
                    "/{}",
                    catalog_relative_path(&salt_parent, &salt_name).trim_start_matches('/')
                ),
                name: salt_name,
                size: salt_size,
            });
        }
    }
    Ok(selected)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ElectronCatalogKind {
    Cookies,
    Logins,
    LevelDb,
    SignalConfig,
}

fn load_electron_profile_companions(
    catalog_path: &Path,
    source_id: &str,
    object_id: i64,
    leveldb_manifest: Option<&str>,
) -> AppResult<ElectronImageGroup> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let (fs_object_id, raw_parent, primary_name): (Option<i64>, String, String) = connection
        .query_row(
            "SELECT fs_obj_id,COALESCE(parent_path,''),name FROM tsk_files WHERE obj_id=?",
            [object_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    let fs_object_id = fs_object_id.ok_or_else(|| {
        AppError::BadRequest("image Electron primary does not belong to a filesystem".into())
    })?;
    let parent = normalized_catalog_parent(&raw_parent);
    let (profile_parent, kind) = if primary_name.eq_ignore_ascii_case("CURRENT")
        && strip_catalog_parent_suffix(&parent, "Local Storage/leveldb").is_some()
    {
        (
            strip_catalog_parent_suffix(&parent, "Local Storage/leveldb")
                .expect("checked LevelDB suffix"),
            ElectronCatalogKind::LevelDb,
        )
    } else if primary_name.eq_ignore_ascii_case("config.json") {
        (parent.clone(), ElectronCatalogKind::SignalConfig)
    } else if primary_name.eq_ignore_ascii_case("Login Data") {
        (parent.clone(), ElectronCatalogKind::Logins)
    } else if primary_name.eq_ignore_ascii_case("Cookies")
        || primary_name.eq_ignore_ascii_case("Network Cookies")
    {
        if let Some(profile) = strip_catalog_parent_suffix(&parent, "Network") {
            (profile, ElectronCatalogKind::Cookies)
        } else {
            (parent.clone(), ElectronCatalogKind::Cookies)
        }
    } else {
        return Err(AppError::BadRequest(
            "image Electron input is not a supported profile-store primary".into(),
        ));
    };
    let normalized_profile = format!("/{}/", profile_parent.trim_matches('/')).to_ascii_lowercase();
    let app = if normalized_profile.contains("/discord/")
        || normalized_profile.contains("/discordcanary/")
        || normalized_profile.contains("/discordptb/")
    {
        "discord"
    } else if normalized_profile.contains("/signal/") {
        "signal"
    } else if normalized_profile.contains("/slack/") {
        "slack"
    } else if normalized_profile.contains("/microsoft/teams/")
        || normalized_profile.contains("/microsoft teams/")
    {
        "teams"
    } else if normalized_profile.contains("/zoom/") || normalized_profile.contains("/zoom.us/") {
        "zoom"
    } else {
        return Err(AppError::Conflict(
            "image Electron primary has no supported app-profile root".into(),
        ));
    };
    if kind == ElectronCatalogKind::SignalConfig && app != "signal" {
        return Err(AppError::Conflict(
            "Electron config.json primary is outside a Signal profile".into(),
        ));
    }

    let profile_rows =
        load_allocated_catalog_directory(&connection, fs_object_id, &profile_parent)?;
    let local_state = unique_catalog_member(&profile_rows, "Local State", true)?
        .expect("required Electron Local State");
    if local_state.2 > 1024 * 1024 {
        return Err(AppError::PayloadTooLarge(
            "image Electron Local State exceeds the 1 MiB staging limit".into(),
        ));
    }
    let mut selected = vec![(
        local_state.0,
        "Local State".to_owned(),
        catalog_relative_path(&profile_parent, &local_state.1),
        local_state.2,
    )];
    match kind {
        ElectronCatalogKind::Cookies | ElectronCatalogKind::Logins => {
            let rows = load_allocated_catalog_directory(&connection, fs_object_id, &parent)?;
            let wal_name = format!("{primary_name}-wal");
            let shm_name = format!("{primary_name}-shm");
            let wal = unique_catalog_member(&rows, &wal_name, false)?;
            let shm = unique_catalog_member(&rows, &shm_name, false)?;
            if shm.is_some() && wal.is_none() {
                return Err(AppError::Conflict(
                    "image Electron SQLite profile contains SHM without its WAL".into(),
                ));
            }
            for (member, staged_name) in [(wal, wal_name), (shm, shm_name)] {
                if let Some((id, actual, size)) = member {
                    selected.push((
                        id,
                        staged_name,
                        catalog_relative_path(&parent, &actual),
                        size,
                    ));
                }
            }
        }
        ElectronCatalogKind::LevelDb => {
            let manifest = leveldb_manifest.ok_or_else(|| {
                AppError::Conflict(
                    "image Electron LevelDB staging did not supply the CURRENT manifest".into(),
                )
            })?;
            if !manifest.starts_with("MANIFEST-")
                || manifest.len() > 64
                || !manifest[9..].bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(AppError::Conflict(
                    "image Electron CURRENT did not name a bounded MANIFEST-N".into(),
                ));
            }
            let rows = load_allocated_catalog_directory(&connection, fs_object_id, &parent)?;
            if rows.len() > 4_101 {
                return Err(AppError::PayloadTooLarge(
                    "image Electron LevelDB group exceeds its bounded member count".into(),
                ));
            }
            let current =
                unique_catalog_member(&rows, "CURRENT", true)?.expect("required image CURRENT");
            if current.0 != object_id {
                return Err(AppError::Conflict(
                    "image Electron CURRENT is ambiguous or not the selected primary".into(),
                ));
            }
            let manifest_row = unique_catalog_member(&rows, manifest, true)?
                .expect("required image LevelDB manifest");
            selected.push((
                manifest_row.0,
                manifest.to_owned(),
                catalog_relative_path(&parent, &manifest_row.1),
                manifest_row.2,
            ));
            let mut data_members = 0_usize;
            let mut ordered = rows;
            ordered.sort_by(|left, right| {
                left.1
                    .to_ascii_lowercase()
                    .cmp(&right.1.to_ascii_lowercase())
            });
            let mut seen = HashSet::new();
            for (id, name, size) in ordered {
                let normalized = name.to_ascii_lowercase();
                if !seen.insert(normalized.clone()) {
                    return Err(AppError::Conflict(
                        "image Electron LevelDB directory contains case-colliding members".into(),
                    ));
                }
                if id == object_id || normalized == manifest.to_ascii_lowercase() {
                    continue;
                }
                let allowed_control = matches!(normalized.as_str(), "log" | "log.old" | "lock");
                let allowed_data = normalized.ends_with(".log")
                    || normalized.ends_with(".ldb")
                    || normalized.ends_with(".sst");
                if !allowed_control && !allowed_data {
                    return Err(AppError::Conflict(format!(
                        "image Electron LevelDB group contains unknown member '{name}'"
                    )));
                }
                if allowed_data {
                    data_members += 1;
                }
                selected.push((
                    id,
                    name.clone(),
                    catalog_relative_path(&parent, &name),
                    size,
                ));
            }
            if data_members == 0 {
                return Err(AppError::Conflict(
                    "image Electron LevelDB group contains no .log/.ldb/.sst data members".into(),
                ));
            }
        }
        ElectronCatalogKind::SignalConfig => {
            let sql_parent = format!("{}sql/", profile_parent);
            let rows = load_allocated_catalog_directory(&connection, fs_object_id, &sql_parent)?;
            let db =
                unique_catalog_member(&rows, "db.sqlite", true)?.expect("required Signal database");
            let wal = unique_catalog_member(&rows, "db.sqlite-wal", false)?;
            let shm = unique_catalog_member(&rows, "db.sqlite-shm", false)?;
            if shm.is_some() && wal.is_none() {
                return Err(AppError::Conflict(
                    "image Signal SQLCipher profile contains SHM without its WAL".into(),
                ));
            }
            for (member, staged_name) in [
                (Some(db), "db.sqlite"),
                (wal, "db.sqlite-wal"),
                (shm, "db.sqlite-shm"),
            ] {
                if let Some((id, actual, size)) = member {
                    selected.push((
                        id,
                        staged_name.into(),
                        catalog_relative_path(&sql_parent, &actual),
                        size,
                    ));
                }
            }
        }
    }
    let mut flattened = HashSet::new();
    let companions = selected
        .into_iter()
        .map(|(id, name, source_path, size)| {
            if !flattened.insert(name.to_ascii_lowercase()) {
                return Err(AppError::Conflict(
                    "image Electron companions have case-colliding flattened basenames".into(),
                ));
            }
            Ok(ImageCompanion {
                file_id: format!("{source_id}:tsk:{id}"),
                name,
                source_path,
                size,
            })
        })
        .collect::<AppResult<Vec<_>>>()?;
    Ok(ElectronImageGroup {
        companions,
        profile_path: profile_parent.trim_matches('/').to_owned(),
        app,
    })
}

#[derive(Debug)]
struct PendingDpapiContext {
    companions: Vec<ImageCompanion>,
    context_path: String,
    fs_object_id: i64,
    masterkey_parent: String,
    system_context: bool,
}

fn load_catalog_member(
    catalog_path: &Path,
    source_id: &str,
    object_id: i64,
) -> AppResult<ImageCompanion> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let (parent, name, size): (String, String, i64) = connection
        .query_row(
            "SELECT COALESCE(parent_path,''),name,COALESCE(size,0) FROM tsk_files WHERE obj_id=?",
            [object_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    Ok(ImageCompanion {
        file_id: format!("{source_id}:tsk:{object_id}"),
        name: name.clone(),
        source_path: catalog_relative_path(&normalized_catalog_parent(&parent), &name),
        size: u64::try_from(size)
            .map_err(|_| AppError::Conflict("image DPAPI member has negative size".into()))?,
    })
}

fn canonical_guid_name(value: &str) -> bool {
    let value = value.trim_matches(|character| character == '{' || character == '}');
    let groups = value.split('-').collect::<Vec<_>>();
    groups.iter().map(|group| group.len()).eq([8, 4, 4, 4, 12])
        && groups
            .iter()
            .all(|group| group.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn load_windows_credential_dpapi_context(
    catalog_path: &Path,
    _source_id: &str,
    object_id: i64,
) -> AppResult<(PendingDpapiContext, Option<String>)> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let (fs_object_id, raw_parent, name): (Option<i64>, String, String) = connection
        .query_row(
            "SELECT fs_obj_id,COALESCE(parent_path,''),name FROM tsk_files WHERE obj_id=?",
            [object_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    let fs_object_id = fs_object_id.ok_or_else(|| {
        AppError::BadRequest(
            "image Windows credential primary does not belong to a filesystem".into(),
        )
    })?;
    let parent = normalized_catalog_parent(&raw_parent);
    let lower = parent.to_ascii_lowercase();
    let credentials = lower.ends_with("/appdata/local/microsoft/credentials/")
        || lower.ends_with("/appdata/roaming/microsoft/credentials/");
    let parts = parent.trim_matches('/').split('/').collect::<Vec<_>>();
    let vault = name.eq_ignore_ascii_case("Policy.vpol")
        && parts.len() >= 2
        && parts[parts.len() - 2].eq_ignore_ascii_case("Vault")
        && canonical_guid_name(parts[parts.len() - 1]);
    if credentials {
        if name.is_empty() || name.contains(['/', '\\']) {
            return Err(AppError::Conflict(
                "image Windows credential primary name is invalid".into(),
            ));
        }
    } else if !vault {
        return Err(AppError::Conflict(
            "image Windows credential primary is outside a supported Credentials or Vault directory".into(),
        ));
    }
    let (masterkey_parent, system_context) = if let Ok((volume_root, user_name)) =
        windows_user_context(&parent)
    {
        (
            format!("{volume_root}Users/{user_name}/AppData/Roaming/Microsoft/Protect/"),
            false,
        )
    } else if let Some(idx) = lower
        .find("/windows/system32/config/systemprofile/")
        .map(|index| index + 1)
        .or_else(|| {
            lower
                .starts_with("windows/system32/config/systemprofile/")
                .then_some(0)
        })
    {
        let volume_root = &parent[..idx];
        (
            format!("{volume_root}Windows/System32/Microsoft/Protect/S-1-5-18/"),
            true,
        )
    } else {
        return Err(AppError::Conflict(
            "image DPAPI input has no canonical Windows Users or SystemProfile context".into(),
        ));
    };
    Ok((
        PendingDpapiContext {
            companions: Vec::new(),
            context_path: parent.trim_matches('/').to_owned(),
            fs_object_id,
            masterkey_parent,
            system_context,
        },
        vault.then_some(parent),
    ))
}

fn load_windows_powershell_dpapi_context(
    catalog_path: &Path,
    _source_id: &str,
    object_id: i64,
) -> AppResult<PendingDpapiContext> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let (fs_object_id, raw_parent, name): (Option<i64>, String, String) = connection
        .query_row(
            "SELECT fs_obj_id,COALESCE(parent_path,''),name FROM tsk_files WHERE obj_id=?",
            [object_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    let fs_object_id = fs_object_id.ok_or_else(|| {
        AppError::BadRequest(
            "image Windows PowerShell CLIXML primary does not belong to a filesystem".into(),
        )
    })?;
    if name.is_empty() || name.contains(['/', '\\']) {
        return Err(AppError::Conflict(
            "image Windows PowerShell CLIXML primary name is invalid".into(),
        ));
    }
    let parent = normalized_catalog_parent(&raw_parent);
    let (volume_root, user_name) = windows_user_context(&parent)?;
    Ok(PendingDpapiContext {
        companions: Vec::new(),
        context_path: parent.trim_matches('/').to_owned(),
        fs_object_id,
        masterkey_parent: format!(
            "{volume_root}Users/{user_name}/AppData/Roaming/Microsoft/Protect/"
        ),
        system_context: false,
    })
}

fn load_vault_record_companions(
    catalog_path: &Path,
    source_id: &str,
    fs_object_id: i64,
    parent: &str,
) -> AppResult<Vec<ImageCompanion>> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let rows = load_allocated_catalog_directory(&connection, fs_object_id, parent)?;
    let mut selected = Vec::new();
    let mut names = HashSet::new();
    for (id, name, size) in rows {
        let Some((stem, extension)) = name.rsplit_once('.') else {
            continue;
        };
        if !extension.eq_ignore_ascii_case("vcrd") || !canonical_guid_name(stem) {
            continue;
        }
        if !names.insert(name.to_ascii_lowercase()) {
            return Err(AppError::Conflict(
                "image Windows Vault has case-colliding GUID record names".into(),
            ));
        }
        selected.push(ImageCompanion {
            file_id: format!("{source_id}:tsk:{id}"),
            name: name.clone(),
            source_path: catalog_relative_path(parent, &name),
            size,
        });
    }
    if selected.is_empty() {
        return Err(AppError::Conflict(
            "image Windows Vault has no GUID-named .vcrd records".into(),
        ));
    }
    selected.sort_by(|left, right| {
        left.name
            .to_ascii_lowercase()
            .cmp(&right.name.to_ascii_lowercase())
    });
    Ok(selected)
}

fn load_chromium_dpapi_context(
    catalog_path: &Path,
    source_id: &str,
    object_id: i64,
) -> AppResult<PendingDpapiContext> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let (fs_object_id, raw_parent, primary_name): (Option<i64>, String, String) = connection
        .query_row(
            "SELECT fs_obj_id,COALESCE(parent_path,''),name FROM tsk_files WHERE obj_id=?",
            [object_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    let fs_object_id = fs_object_id.ok_or_else(|| {
        AppError::BadRequest("image Chromium primary does not belong to a filesystem".into())
    })?;
    if !matches!(
        primary_name.to_ascii_lowercase().as_str(),
        "login data"
            | "login data for account"
            | "cookies"
            | "network cookies"
            | "extension cookies"
            | "safe browsing cookies"
            | "web data"
            | "account web data"
    ) {
        return Err(AppError::BadRequest(
            "image Chromium input is not a supported profile-store primary".into(),
        ));
    }
    let parent = normalized_catalog_parent(&raw_parent);
    let lower = parent.to_ascii_lowercase();
    let marker = "/user data/";
    let (marker_index, marker_len) = lower
        .rfind(marker)
        .map(|index| (index, marker.len()))
        .or_else(|| {
            lower
                .starts_with("user data/")
                .then_some((0, "user data/".len()))
        })
        .ok_or_else(|| {
            AppError::Conflict("image Chromium primary is outside a User Data tree".into())
        })?;
    let user_data = normalized_catalog_parent(&parent[..marker_index + marker_len - 1]);
    let (volume_root, user_name) = windows_user_context(&parent)?;
    let rows = load_allocated_catalog_directory(&connection, fs_object_id, &user_data)?;
    let local_state = unique_dpapi_catalog_member(&rows, "Local State", true)?
        .expect("required image Chromium Local State");
    if local_state.2 > 1024 * 1024 {
        return Err(AppError::PayloadTooLarge(
            "image Chromium Local State exceeds the 1 MiB staging limit".into(),
        ));
    }
    let local = ImageCompanion {
        file_id: format!("{source_id}:tsk:{}", local_state.0),
        name: "Local State".into(),
        source_path: catalog_relative_path(&user_data, &local_state.1),
        size: local_state.2,
    };
    Ok(PendingDpapiContext {
        companions: vec![local],
        context_path: user_data.trim_matches('/').to_owned(),
        fs_object_id,
        masterkey_parent: format!(
            "{volume_root}Users/{user_name}/AppData/Roaming/Microsoft/Protect/"
        ),
        system_context: false,
    })
}

fn windows_user_context(path: &str) -> AppResult<(String, String)> {
    let normalized = normalized_catalog_parent(path);
    let lower = normalized.to_ascii_lowercase();
    let marker = "/users/";
    let (index, marker_len, root_end) = lower
        .find(marker)
        .map(|index| (index, marker.len(), index + 1))
        .or_else(|| {
            lower
                .starts_with("users/")
                .then_some((0, "users/".len(), 0))
        })
        .ok_or_else(|| {
            AppError::Conflict("image DPAPI input has no canonical Windows Users context".into())
        })?;
    let tail = &normalized[index + marker_len..];
    let user = tail
        .split('/')
        .next()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            AppError::Conflict("image DPAPI input has no Windows user profile name".into())
        })?;
    Ok((normalized[..root_end].to_owned(), user.to_owned()))
}

#[cfg(test)]
fn complete_chromium_dpapi_context(
    catalog_path: &Path,
    source_id: &str,
    context: PendingDpapiContext,
    guid: &str,
) -> AppResult<DpapiImageGroup> {
    complete_dpapi_context(catalog_path, source_id, context, guid)
}

fn complete_chromium_dpapi_context_with_appb(
    catalog_path: &Path,
    source_id: &str,
    context: PendingDpapiContext,
    v10_guid: Option<&str>,
    appb_guid: Option<&str>,
) -> AppResult<DpapiImageGroup> {
    let fs_object_id = context.fs_object_id;
    let user_protect_parent = context.masterkey_parent.clone();
    let volume_root = user_protect_parent
        .to_ascii_lowercase()
        .find("users/")
        .map(|index| user_protect_parent[..index].to_owned())
        .unwrap_or_default();

    let mut group = if let Some(guid) = v10_guid {
        complete_dpapi_context(catalog_path, source_id, context, guid)?
    } else {
        DpapiImageGroup {
            companions: context.companions,
            context_path: context.context_path,
        }
    };

    let Some(system_guid) = appb_guid else {
        return Ok(group);
    };

    let system_mk = load_system_protect_masterkey(
        catalog_path,
        source_id,
        fs_object_id,
        &volume_root,
        system_guid,
        v10_guid.is_none(),
        "image Chromium APPB",
    )?;
    if let Some(mk) = system_mk {
        let mut seen_names: std::collections::HashSet<String> = group
            .companions
            .iter()
            .map(|c| c.name.to_ascii_lowercase())
            .collect();
        if seen_names.insert(mk.name.to_ascii_lowercase()) {
            group.companions.push(mk);
        }
        let hives = load_windows_system_hives(
            catalog_path,
            source_id,
            fs_object_id,
            &volume_root,
            "image Chromium APPB",
        )?;
        for hive in hives {
            if seen_names.insert(hive.name.to_ascii_lowercase()) {
                group.companions.push(hive);
            }
        }
        // Stage any additional distinct same-user GUID master keys (e.g., for
        // rotated Layer 2 APPB keys or APPB-only Local State).
        let extra_user_mks = load_user_protect_masterkeys(
            catalog_path,
            source_id,
            fs_object_id,
            &user_protect_parent,
            &seen_names,
            32,
        )?;
        for mk in extra_user_mks {
            if seen_names.insert(mk.name.to_ascii_lowercase()) {
                group.companions.push(mk);
            }
        }
    }
    Ok(group)
}

fn load_system_protect_masterkey(
    catalog_path: &Path,
    source_id: &str,
    fs_object_id: i64,
    volume_root: &str,
    guid: &str,
    required: bool,
    label: &str,
) -> AppResult<Option<ImageCompanion>> {
    let base = format!("{volume_root}Windows/System32/Microsoft/Protect/S-1-5-18/");
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let mut statement = connection.prepare(
        "SELECT obj_id,COALESCE(parent_path,''),name,COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND lower(name)=lower(?) AND type=0 \
           AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
           AND (COALESCE(dir_flags,0)&2)=0 AND (COALESCE(meta_flags,0)&2)=0 \
           AND lower(replace(COALESCE(parent_path,''),char(92),'/')) LIKE lower(?) \
         ORDER BY obj_id",
    )?;
    let pattern = format!("{base}%");
    let rows = statement.query_map(params![fs_object_id, guid, pattern], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
        ))
    })?;
    let mut matches = Vec::new();
    for row in rows {
        let (id, raw_parent, name, size) = row?;
        let parent = normalized_catalog_parent(&raw_parent);
        let Some(relative) = strip_case_insensitive_prefix(&parent, &base) else {
            continue;
        };
        let trimmed = relative.trim_matches('/');
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("user") {
            continue;
        }
        let size = u64::try_from(size)
            .map_err(|_| AppError::Conflict(format!("{label} master key has negative size")))?;
        if size > 1024 * 1024 {
            return Err(AppError::PayloadTooLarge(format!(
                "{label} master key exceeds the 1 MiB staging limit"
            )));
        }
        matches.push(ImageCompanion {
            file_id: format!("{source_id}:tsk:{id}"),
            name: name.clone(),
            source_path: catalog_relative_path(&parent, &name),
            size,
        });
    }
    if matches.len() > 1 {
        return Err(AppError::Conflict(format!(
            "{label} requires a unique referenced S-1-5-18 DPAPI master key"
        )));
    }
    if matches.is_empty() && required {
        return Err(AppError::Conflict(format!(
            "{label} is missing its referenced S-1-5-18 DPAPI master key"
        )));
    }
    Ok(matches.pop())
}

fn load_user_protect_masterkeys(
    catalog_path: &Path,
    source_id: &str,
    fs_object_id: i64,
    user_protect_parent: &str,
    skip_lower_names: &std::collections::HashSet<String>,
    limit: usize,
) -> AppResult<Vec<ImageCompanion>> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let mut statement = connection.prepare(
        "SELECT obj_id,COALESCE(parent_path,''),name,COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND type=0 \
           AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
           AND (COALESCE(dir_flags,0)&2)=0 AND (COALESCE(meta_flags,0)&2)=0 \
           AND lower(replace(COALESCE(parent_path,''),char(92),'/')) LIKE lower(?) \
         ORDER BY obj_id",
    )?;
    let pattern = format!("{user_protect_parent}%");
    let rows = statement.query_map(params![fs_object_id, pattern], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
        ))
    })?;
    let mut selected = Vec::new();
    let mut seen_guids = std::collections::HashSet::new();
    for row in rows {
        let (id, raw_parent, name, size) = row?;
        if !canonical_guid_name(&name) {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if skip_lower_names.contains(&lower) {
            continue;
        }
        let parent = normalized_catalog_parent(&raw_parent);
        let Some(relative) = strip_case_insensitive_prefix(&parent, user_protect_parent) else {
            continue;
        };
        let components = relative
            .trim_matches('/')
            .split('/')
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>();
        if components.len() != 1 || !components[0].starts_with("S-") {
            continue;
        }
        let size = u64::try_from(size)
            .map_err(|_| AppError::Conflict("image user DPAPI master key has negative size".into()))?;
        if size > 1024 * 1024 {
            continue;
        }
        if !seen_guids.insert(lower) {
            return Err(AppError::Conflict(
                "image Chromium APPB user Protect directory has ambiguous duplicate master key GUIDs".into(),
            ));
        }
        selected.push(ImageCompanion {
            file_id: format!("{source_id}:tsk:{id}"),
            name: name.clone(),
            source_path: catalog_relative_path(&parent, &name),
            size,
        });
        if selected.len() >= limit {
            break;
        }
    }
    Ok(selected)
}

fn wireguard_image_context(parent: &str) -> AppResult<(Option<String>, Option<String>)> {
    let normalized = parent.trim_end_matches('/');
    let lower = normalized.to_ascii_lowercase();
    for marker in [
        "program files/wireguard/data/configurations",
        "program files (x86)/wireguard/data/configurations",
        "programdata/wireguard/data/configurations",
    ] {
        let slashed = format!("/{marker}");
        if let Some(prefix) = lower.strip_suffix(&slashed) {
            return Ok((Some(format!("{}/", &normalized[..prefix.len()])), None));
        }
        if lower == marker {
            return Ok((Some(String::new()), None));
        }
    }
    let user_suffix = "/appdata/local/wireguard/data/configurations";
    if let Some(suffix_idx) = lower.strip_suffix(user_suffix).map(|head| head.len()) {
        let before = &normalized[..suffix_idx];
        let before_lower = &lower[..suffix_idx];
        if let Some(users_slash) = before_lower.rfind("/users/") {
            let username = &before[users_slash + "/users/".len()..];
            if !username.is_empty() && !username.contains('/') {
                return Ok((
                    Some(format!("{}/", &before[..users_slash])),
                    Some(username.to_owned()),
                ));
            }
        } else if before_lower.starts_with("users/") {
            let username = &before["users/".len()..];
            if !username.is_empty() && !username.contains('/') {
                return Ok((Some(String::new()), Some(username.to_owned())));
            }
        }
    }
    let depth = normalized
        .trim_matches('/')
        .split('/')
        .filter(|part| !part.is_empty())
        .count();
    if depth <= 1 {
        return Ok((None, None));
    }
    Err(AppError::Conflict(
        "image Windows WireGuard configuration is outside a supported WireGuard directory".into(),
    ))
}

fn complete_windows_wireguard_dpapi_context(
    catalog_path: &Path,
    source_id: &str,
    object_id: i64,
    guid: &str,
) -> AppResult<DpapiImageGroup> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let (fs_object_id, raw_parent, name): (Option<i64>, String, String) = connection
        .query_row(
            "SELECT fs_obj_id,COALESCE(parent_path,''),name FROM tsk_files WHERE obj_id=?",
            [object_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    let fs_object_id = fs_object_id.ok_or_else(|| {
        AppError::BadRequest(
            "image Windows WireGuard primary does not belong to a filesystem".into(),
        )
    })?;
    if !name.to_ascii_lowercase().ends_with(".conf.dpapi") {
        return Err(AppError::BadRequest(
            "image Windows WireGuard primary is not a .conf.dpapi file".into(),
        ));
    }
    let parent = normalized_catalog_parent(&raw_parent);
    let (volume_root, user_name) = wireguard_image_context(&parent)?;

    let mut matches: Vec<(ImageCompanion, bool)> = Vec::new();
    if let Some(root) = volume_root.as_deref() {
        if let Some(mk) = load_system_protect_masterkey(
            catalog_path,
            source_id,
            fs_object_id,
            root,
            guid,
            false,
            "image Windows WireGuard",
        )? {
            matches.push((mk, true));
        }
        if let Some(user) = user_name.as_deref() {
            let user_ctx = PendingDpapiContext {
                companions: Vec::new(),
                context_path: parent.trim_matches('/').to_owned(),
                fs_object_id,
                masterkey_parent: format!("{root}Users/{user}/AppData/Roaming/Microsoft/Protect/"),
                system_context: false,
            };
            if let Ok(mut group) = complete_dpapi_context(catalog_path, source_id, user_ctx, guid) {
                if let Some(mk) = group.companions.pop() {
                    matches.push((mk, false));
                }
            }
        }
    } else {
        // Shallow triage image: accept a unique Microsoft/Protect/<SID>[/User]/<GUID> on the same filesystem.
        let mut statement = connection.prepare(
            "SELECT obj_id,COALESCE(parent_path,''),name,COALESCE(size,0) FROM tsk_files \
             WHERE fs_obj_id=? AND lower(name)=lower(?) AND type=0 \
               AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
               AND (COALESCE(dir_flags,0)&2)=0 AND (COALESCE(meta_flags,0)&2)=0 \
             ORDER BY obj_id",
        )?;
        let rows = statement.query_map(params![fs_object_id, guid], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        for row in rows {
            let (id, raw_mk_parent, mk_name, size) = row?;
            let mk_parent = normalized_catalog_parent(&raw_mk_parent);
            let parts: Vec<&str> = mk_parent
                .trim_matches('/')
                .split('/')
                .filter(|p| !p.is_empty())
                .collect();
            let valid_sid = parts
                .windows(2)
                .enumerate()
                .find(|(_, w)| {
                    w[0].eq_ignore_ascii_case("Microsoft") && w[1].eq_ignore_ascii_case("Protect")
                })
                .and_then(|(idx, _)| {
                    let rest = parts.get(idx + 2..)?;
                    match rest {
                        [sid] if sid.starts_with("S-") => Some(*sid),
                        [sid, sub]
                            if sid.eq_ignore_ascii_case("S-1-5-18")
                                && sub.eq_ignore_ascii_case("User") =>
                        {
                            Some(*sid)
                        }
                        _ => None,
                    }
                });
            let Some(sid) = valid_sid else {
                continue;
            };
            let size = u64::try_from(size).map_err(|_| {
                AppError::Conflict("image WireGuard DPAPI master key has negative size".into())
            })?;
            if size > 1024 * 1024 {
                return Err(AppError::PayloadTooLarge(
                    "image WireGuard DPAPI master key exceeds the 1 MiB staging limit".into(),
                ));
            }
            matches.push((
                ImageCompanion {
                    file_id: format!("{source_id}:tsk:{id}"),
                    name: mk_name.clone(),
                    source_path: catalog_relative_path(&mk_parent, &mk_name),
                    size,
                },
                sid.eq_ignore_ascii_case("S-1-5-18"),
            ));
        }
    }

    if matches.len() != 1 {
        return Err(AppError::Conflict(
            "image Windows WireGuard requires exactly one referenced DPAPI master key".into(),
        ));
    }
    let (masterkey, is_system_sid) = matches.pop().unwrap();
    let mut companions = vec![masterkey];
    if is_system_sid
        && let Some(root) = volume_root.as_deref()
    {
        let hives = load_windows_system_hives(
            catalog_path,
            source_id,
            fs_object_id,
            root,
            "image WireGuard",
        )?;
        companions.extend(hives);
    }
    Ok(DpapiImageGroup {
        companions,
        context_path: parent.trim_matches('/').to_owned(),
    })
}

fn load_windows_wifi_dpapi_context(
    catalog_path: &Path,
    _source_id: &str,
    object_id: i64,
) -> AppResult<PendingDpapiContext> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let (fs_object_id, raw_parent, name): (Option<i64>, String, String) = connection
        .query_row(
            "SELECT fs_obj_id,COALESCE(parent_path,''),name FROM tsk_files WHERE obj_id=?",
            [object_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    let fs_object_id = fs_object_id.ok_or_else(|| {
        AppError::BadRequest("image Windows Wi-Fi primary does not belong to a filesystem".into())
    })?;
    if !name.to_ascii_lowercase().ends_with(".xml") {
        return Err(AppError::BadRequest(
            "image Windows Wi-Fi primary is not an XML profile".into(),
        ));
    }
    let parent = normalized_catalog_parent(&raw_parent);
    let lower = parent.to_ascii_lowercase();
    let marker = "/programdata/microsoft/wlansvc/profiles/interfaces/";
    let (index, marker_len, root_end) = lower
        .find(marker)
        .map(|index| (index, marker.len(), index + 1))
        .or_else(|| {
            lower
                .starts_with("programdata/microsoft/wlansvc/profiles/interfaces/")
                .then_some((
                    0,
                    "programdata/microsoft/wlansvc/profiles/interfaces/".len(),
                    0,
                ))
        })
        .ok_or_else(|| {
            AppError::Conflict("image Windows Wi-Fi profile is outside Wlansvc Interfaces".into())
        })?;
    let after = &parent[index + marker_len..];
    if after.trim_matches('/').is_empty() || after.trim_matches('/').contains('/') {
        return Err(AppError::Conflict(
            "image Windows Wi-Fi profile has an invalid interface context".into(),
        ));
    }
    let volume_root = &parent[..root_end];
    Ok(PendingDpapiContext {
        companions: Vec::new(),
        context_path: parent.trim_matches('/').to_owned(),
        fs_object_id,
        masterkey_parent: format!("{volume_root}Windows/System32/Microsoft/Protect/S-1-5-18/User/"),
        system_context: true,
    })
}

fn load_windows_wifi_system_hives(
    catalog_path: &Path,
    source_id: &str,
    context: &PendingDpapiContext,
) -> AppResult<Vec<ImageCompanion>> {
    let suffix = "Windows/System32/Microsoft/Protect/S-1-5-18/User/";
    let root = context
        .masterkey_parent
        .strip_suffix(suffix)
        .ok_or_else(|| AppError::Conflict("image Wi-Fi Protect context is invalid".into()))?;
    load_windows_system_hives(
        catalog_path,
        source_id,
        context.fs_object_id,
        root,
        "image Wi-Fi",
    )
}

fn load_windows_system_hives(
    catalog_path: &Path,
    source_id: &str,
    fs_object_id: i64,
    root: &str,
    label: &str,
) -> AppResult<Vec<ImageCompanion>> {
    let hive_parent = format!("{root}Windows/System32/config/");
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let mut statement = connection.prepare(
        "SELECT obj_id,COALESCE(parent_path,''),name,COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND type=0 AND COALESCE(meta_type,0)=1 \
           AND COALESCE(dir_type,0)<>3 AND (COALESCE(dir_flags,0)&2)=0 \
           AND (COALESCE(meta_flags,0)&2)=0 \
           AND lower(name) IN ('system','security','system.log1','system.log2','security.log1','security.log2') \
         ORDER BY obj_id",
    )?;
    let rows = statement.query_map([fs_object_id], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
        ))
    })?;
    let mut found: std::collections::HashMap<String, Vec<ImageCompanion>> = Default::default();
    for row in rows {
        let (id, parent, name, size) = row?;
        let parent = normalized_catalog_parent(&parent);
        if !parent.eq_ignore_ascii_case(&hive_parent) {
            continue;
        }
        let key = name.to_ascii_lowercase();
        if ![
            "system",
            "security",
            "system.log1",
            "system.log2",
            "security.log1",
            "security.log2",
        ]
        .contains(&key.as_str())
        {
            continue;
        }
        let size = u64::try_from(size)
            .map_err(|_| AppError::Conflict(format!("{label} hive has negative size")))?;
        if size > 128 * 1024 * 1024 {
            return Err(AppError::PayloadTooLarge(format!(
                "{label} hive exceeds 128 MiB"
            )));
        }
        found.entry(key).or_default().push(ImageCompanion {
            file_id: format!("{source_id}:tsk:{id}"),
            source_path: catalog_relative_path(&parent, &name),
            name,
            size,
        });
    }
    let systems = found.get("system").map_or(0, Vec::len);
    let securities = found.get("security").map_or(0, Vec::len);
    if systems == 0 && securities == 0 {
        return Ok(Vec::new());
    }
    if systems != 1 || securities != 1 || found.values().any(|members| members.len() != 1) {
        return Err(AppError::Conflict(format!(
            "{label} requires one unambiguous same-installation SYSTEM/SECURITY pair"
        )));
    }
    let mut selected = Vec::new();
    for key in [
        "system",
        "security",
        "system.log1",
        "system.log2",
        "security.log1",
        "security.log2",
    ] {
        if let Some(mut member) = found.remove(key) {
            selected.append(&mut member);
        }
    }
    Ok(selected)
}

fn complete_windows_wifi_dpapi_context(
    catalog_path: &Path,
    source_id: &str,
    context: PendingDpapiContext,
    guid: &str,
) -> AppResult<DpapiImageGroup> {
    complete_dpapi_context(catalog_path, source_id, context, guid)
}

fn complete_dpapi_context(
    catalog_path: &Path,
    source_id: &str,
    mut context: PendingDpapiContext,
    guid: &str,
) -> AppResult<DpapiImageGroup> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let mut statement = connection.prepare(
        "SELECT obj_id,COALESCE(parent_path,''),name,COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND lower(name)=lower(?) AND type=0 \
           AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
           AND (COALESCE(dir_flags,0)&2)=0 AND (COALESCE(meta_flags,0)&2)=0 \
           AND lower(replace(COALESCE(parent_path,''),char(92),'/')) LIKE lower(?) \
         ORDER BY obj_id",
    )?;
    let pattern = format!("{}%", context.masterkey_parent);
    let rows = statement.query_map(params![context.fs_object_id, guid, pattern], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
        ))
    })?;
    let mut matches = Vec::new();
    for row in rows {
        let (id, raw_parent, name, size) = row?;
        let parent = normalized_catalog_parent(&raw_parent);
        let relative = strip_case_insensitive_prefix(&parent, &context.masterkey_parent)
            .ok_or_else(|| {
                AppError::Conflict("image DPAPI master-key context escaped its root".into())
            })?;
        let components = relative
            .trim_matches('/')
            .split('/')
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>();
        let valid = if context.system_context {
            components.is_empty()
                || (components.len() == 1 && components[0].eq_ignore_ascii_case("User"))
        } else {
            components.len() == 1 && components[0].starts_with("S-")
        };
        if !valid {
            continue;
        }
        let size = u64::try_from(size)
            .map_err(|_| AppError::Conflict("image DPAPI master key has negative size".into()))?;
        if size > 1024 * 1024 {
            return Err(AppError::PayloadTooLarge(
                "image DPAPI master key exceeds the 1 MiB staging limit".into(),
            ));
        }
        matches.push(ImageCompanion {
            file_id: format!("{source_id}:tsk:{id}"),
            name: name.clone(),
            source_path: catalog_relative_path(&parent, &name),
            size,
        });
    }
    if matches.len() != 1 {
        return Err(AppError::Conflict(
            "image DPAPI context requires exactly one referenced master key".into(),
        ));
    }
    context.companions.push(matches.pop().unwrap());
    Ok(DpapiImageGroup {
        companions: context.companions,
        context_path: context.context_path,
    })
}

fn strip_case_insensitive_prefix<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    value
        .get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &value[prefix.len()..])
}

fn chromium_local_state_masterkey_guids(bytes: &[u8]) -> AppResult<(Option<String>, Option<String>)> {
    let document: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|_| AppError::Conflict("image Chromium Local State is not valid JSON".into()))?;
    let v10_guid = if let Some(encoded) = document
        .pointer("/os_crypt/encrypted_key")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 256 * 1024)
    {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| AppError::Conflict("image Chromium encrypted_key is not base64".into()))?;
        let blob = decoded.strip_prefix(b"DPAPI").ok_or_else(|| {
            AppError::Conflict("image Chromium encrypted_key is not a classic DPAPI envelope".into())
        })?;
        Some(
            parse_classic_dpapi_blob_metadata(blob)
                .map(|metadata| metadata.masterkey_guid)
                .map_err(|_| AppError::Conflict("image Chromium DPAPI envelope is invalid".into()))?,
        )
    } else {
        None
    };
    let appb_guid = if let Some(encoded) = document
        .pointer("/os_crypt/app_bound_encrypted_key")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 256 * 1024)
    {
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| {
                AppError::Conflict("image Chromium app_bound_encrypted_key is not base64".into())
            })?;
        let blob = decoded.strip_prefix(b"APPB").ok_or_else(|| {
            AppError::Conflict("image Chromium app_bound_encrypted_key is not an APPB envelope".into())
        })?;
        Some(
            parse_classic_dpapi_blob_metadata(blob)
                .map(|metadata| metadata.masterkey_guid)
                .map_err(|_| {
                    AppError::Conflict("image Chromium APPB DPAPI envelope is invalid".into())
                })?,
        )
    } else {
        None
    };
    if v10_guid.is_none() && appb_guid.is_none() {
        return Err(AppError::Conflict(
            "image Chromium Local State has no bounded encrypted_key or app_bound_encrypted_key"
                .into(),
        ));
    }
    Ok((v10_guid, appb_guid))
}

fn wlan_profile_masterkey_guid(bytes: &[u8]) -> AppResult<String> {
    let text = decode_bounded_windows_text(bytes)?;
    let mut values = Vec::new();
    let mut remainder = text.as_str();
    while let Some(index) = remainder.find("<keyMaterial>") {
        let after = &remainder[index + "<keyMaterial>".len()..];
        let end = after.find('<').ok_or_else(|| {
            AppError::Conflict("image Windows Wi-Fi keyMaterial is malformed".into())
        })?;
        values.push(after[..end].trim());
        remainder = &after[end..];
    }
    if values.len() != 1 {
        return Err(AppError::Conflict(
            "image Windows Wi-Fi profile requires exactly one keyMaterial element".into(),
        ));
    }
    let encoded = values[0];
    if encoded.is_empty() || encoded.len() > 2 * 1024 * 1024 || encoded.len() % 2 != 0 {
        return Err(AppError::Conflict(
            "image Windows Wi-Fi keyMaterial is not bounded hexadecimal".into(),
        ));
    }
    let mut blob = Vec::with_capacity(encoded.len() / 2);
    for pair in encoded.as_bytes().chunks_exact(2) {
        let high = hex_nibble(pair[0]).ok_or_else(|| {
            AppError::Conflict("image Windows Wi-Fi keyMaterial is not hexadecimal".into())
        })?;
        let low = hex_nibble(pair[1]).ok_or_else(|| {
            AppError::Conflict("image Windows Wi-Fi keyMaterial is not hexadecimal".into())
        })?;
        blob.push((high << 4) | low);
    }
    parse_classic_dpapi_blob_metadata(&blob)
        .map(|metadata| metadata.masterkey_guid)
        .map_err(|_| AppError::Conflict("image Windows Wi-Fi DPAPI envelope is invalid".into()))
}

pub(crate) fn powershell_clixml_masterkey_guid(bytes: &[u8]) -> AppResult<String> {
    if bytes.starts_with(&[0xfe, 0xff]) {
        return Err(AppError::Conflict(
            "Windows PowerShell CLIXML UTF-16BE encoding is unsupported".into(),
        ));
    }
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    let text = decode_bounded_windows_text(bytes)?;
    let mut values = Vec::new();
    let mut remainder = text.as_str();
    while let Some(index) = remainder.find("<SS") {
        let after_tag = &remainder[index + 3..];
        let Some(first_char) = after_tag.chars().next() else {
            break;
        };
        if first_char != '>' && !first_char.is_ascii_whitespace() {
            remainder = after_tag;
            continue;
        }
        let open_end = after_tag.find('>').ok_or_else(|| {
            AppError::Conflict("Windows PowerShell CLIXML <SS> element is malformed".into())
        })?;
        let body = &after_tag[open_end + 1..];
        let close = body.find("</SS>").ok_or_else(|| {
            AppError::Conflict("Windows PowerShell CLIXML <SS> closing tag is missing".into())
        })?;
        values.push(&body[..close]);
        remainder = &body[close + "</SS>".len()..];
    }
    if values.len() != 1 {
        return Err(AppError::Conflict(
            "Windows PowerShell CLIXML requires exactly one <SS> element".into(),
        ));
    }
    let encoded = values[0];
    if encoded.len() < 96 || encoded.len() > 4 * 1024 * 1024 || encoded.len() % 2 != 0 {
        return Err(AppError::Conflict(
            "Windows PowerShell CLIXML <SS> payload is not bounded hexadecimal".into(),
        ));
    }
    let mut blob = Vec::with_capacity(encoded.len() / 2);
    for pair in encoded.as_bytes().chunks_exact(2) {
        let high = hex_nibble(pair[0]).ok_or_else(|| {
            AppError::Conflict("Windows PowerShell CLIXML <SS> payload is not hexadecimal".into())
        })?;
        let low = hex_nibble(pair[1]).ok_or_else(|| {
            AppError::Conflict("Windows PowerShell CLIXML <SS> payload is not hexadecimal".into())
        })?;
        blob.push((high << 4) | low);
    }
    parse_classic_dpapi_blob_metadata(&blob)
        .map(|metadata| metadata.masterkey_guid)
        .map_err(|_| {
            AppError::Conflict("Windows PowerShell CLIXML DPAPI envelope is invalid".into())
        })
}

pub(crate) fn rdcman_dpapi_masterkey_guids(bytes: &[u8]) -> Vec<String> {
    const MAX_GUIDS: usize = 64;
    const MAX_PASSWORD_B64_BYTES: usize = 256 * 1024;
    let text = if bytes.starts_with(&[0xfe, 0xff]) {
        let rest = &bytes[2..];
        if rest.len() % 2 != 0 {
            return Vec::new();
        }
        let units = rest
            .chunks_exact(2)
            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>();
        match String::from_utf16(&units) {
            Ok(decoded) => decoded,
            Err(_) => return Vec::new(),
        }
    } else if bytes.starts_with(&[0xff, 0xfe]) {
        match decode_bounded_windows_text(bytes) {
            Ok(decoded) => decoded,
            Err(_) => return Vec::new(),
        }
    } else {
        let trimmed = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
        match std::str::from_utf8(trimmed) {
            Ok(decoded) => decoded.to_owned(),
            Err(_) => return Vec::new(),
        }
    };

    let lower = text.to_ascii_lowercase();
    let mut guids = Vec::new();
    let mut seen = HashSet::new();
    let mut offset = 0usize;
    while let Some(rel_start) = lower[offset..].find("<password") {
        let tag_start = offset + rel_start;
        let after_name = tag_start + "<password".len();
        let Some(next_byte) = lower.as_bytes().get(after_name).copied() else {
            break;
        };
        if next_byte != b'>' && next_byte != b'/' && !next_byte.is_ascii_whitespace() {
            offset = after_name;
            continue;
        }
        let Some(rel_tag_end) = lower[after_name..].find('>') else {
            break;
        };
        let tag_end = after_name + rel_tag_end;
        let attrs = &lower[after_name..tag_end];
        let self_closing = attrs.trim_end().ends_with('/');
        if self_closing {
            offset = tag_end + 1;
            continue;
        }
        let body_start = tag_end + 1;
        let Some(rel_close) = lower[body_start..].find("</password>") else {
            break;
        };
        let body_end = body_start + rel_close;
        offset = body_end + "</password>".len();

        let is_cleartext = attrs.contains("storeascleartext=\"true\"")
            || attrs.contains("storeascleartext='true'");
        if is_cleartext {
            continue;
        }
        let raw_body = &text[body_start..body_end];
        if raw_body.len() > MAX_PASSWORD_B64_BYTES {
            continue;
        }
        let cleaned = raw_body
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .collect::<Vec<_>>();
        if cleaned.is_empty() {
            continue;
        }
        let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(&cleaned) else {
            continue;
        };
        if let Ok(meta) = parse_classic_dpapi_blob_metadata(&decoded) {
            let guid = meta.masterkey_guid.to_ascii_lowercase();
            if seen.insert(guid.clone()) {
                guids.push(guid);
                if guids.len() >= MAX_GUIDS {
                    break;
                }
            }
        }
    }
    guids
}

pub(crate) fn msal_dpapi_masterkey_guid(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let trimmed = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    if trimmed
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace())
        == Some(b'{')
    {
        return None;
    }
    parse_classic_dpapi_blob_metadata(bytes)
        .ok()
        .map(|metadata| metadata.masterkey_guid.to_ascii_lowercase())
}

fn load_optional_user_dpapi_context(
    catalog_path: &Path,
    object_id: i64,
) -> AppResult<Option<(i64, String, u64)>> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let (fs_object_id, raw_parent, name, size): (Option<i64>, String, String, i64) = connection
        .query_row(
            "SELECT fs_obj_id,COALESCE(parent_path,''),name,COALESCE(size,0) FROM tsk_files WHERE obj_id=?",
            [object_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    let Some(fs_object_id) = fs_object_id else {
        return Ok(None);
    };
    if name.is_empty() || name.contains(['/', '\\']) {
        return Ok(None);
    }
    let Ok(size) = u64::try_from(size) else {
        return Ok(None);
    };
    let parent = normalized_catalog_parent(&raw_parent);
    let Ok((volume_root, user_name)) = windows_user_context(&parent) else {
        return Ok(None);
    };
    Ok(Some((
        fs_object_id,
        format!("{volume_root}Users/{user_name}/AppData/Roaming/Microsoft/Protect/"),
        size,
    )))
}

fn find_optional_user_dpapi_masterkey(
    catalog_path: &Path,
    source_id: &str,
    fs_object_id: i64,
    masterkey_parent: &str,
    guid: &str,
) -> AppResult<Option<ImageCompanion>> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let mut statement = connection.prepare(
        "SELECT obj_id,COALESCE(parent_path,''),name,COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND lower(name)=lower(?) AND type=0 \
           AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
           AND (COALESCE(dir_flags,0)&2)=0 AND (COALESCE(meta_flags,0)&2)=0 \
           AND lower(replace(COALESCE(parent_path,''),char(92),'/')) LIKE lower(?) \
         ORDER BY obj_id",
    )?;
    let pattern = format!("{masterkey_parent}%");
    let rows = statement.query_map(params![fs_object_id, guid, pattern], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
        ))
    })?;
    let mut matches = Vec::new();
    for row in rows {
        let (id, raw_parent, name, size) = row?;
        let parent = normalized_catalog_parent(&raw_parent);
        let Some(relative) = strip_case_insensitive_prefix(&parent, masterkey_parent) else {
            continue;
        };
        let components = relative
            .trim_matches('/')
            .split('/')
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>();
        if components.len() != 1 || !components[0].starts_with("S-") {
            continue;
        }
        let size = u64::try_from(size)
            .map_err(|_| AppError::Conflict("image DPAPI master key has negative size".into()))?;
        if size > 1024 * 1024 {
            return Err(AppError::PayloadTooLarge(
                "image DPAPI master key exceeds the 1 MiB limit".into(),
            ));
        }
        matches.push(ImageCompanion {
            file_id: format!("{source_id}:tsk:{id}"),
            source_path: catalog_relative_path(&parent, &name),
            name,
            size,
        });
    }
    if matches.len() > 1 {
        return Err(AppError::Conflict(format!(
            "image DPAPI master key '{guid}' is ambiguous under user Protect directory"
        )));
    }
    Ok(matches.pop())
}

pub(crate) fn is_canonical_guid_filename(name: &str) -> bool {
    if name.len() != 36 {
        return false;
    }
    name.bytes().enumerate().all(|(idx, b)| {
        if matches!(idx, 8 | 13 | 18 | 23) {
            b == b'-'
        } else {
            b.is_ascii_hexdigit()
        }
    })
}

fn load_all_optional_user_dpapi_masterkeys(
    catalog_path: &Path,
    source_id: &str,
    object_id: i64,
) -> AppResult<Vec<ImageCompanion>> {
    const MAX_MASTERKEYS: usize = 64;
    const MAX_MASTERKEY_BYTES: u64 = 1024 * 1024;
    let Some((fs_object_id, masterkey_parent, _)) =
        load_optional_user_dpapi_context(catalog_path, object_id)?
    else {
        return Ok(Vec::new());
    };
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let mut statement = connection.prepare(
        "SELECT obj_id,COALESCE(parent_path,''),name,COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND type=0 \
           AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
           AND (COALESCE(dir_flags,0)&2)=0 AND (COALESCE(meta_flags,0)&2)=0 \
           AND lower(replace(COALESCE(parent_path,''),char(92),'/')) LIKE lower(?) \
         ORDER BY obj_id",
    )?;
    let pattern = format!("{masterkey_parent}%");
    let rows = statement.query_map(params![fs_object_id, pattern], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
        ))
    })?;
    let mut seen_guids = HashSet::new();
    let mut companions = Vec::new();
    for row in rows {
        let (id, raw_parent, name, size) = row?;
        if !is_canonical_guid_filename(&name) {
            continue;
        }
        let parent = normalized_catalog_parent(&raw_parent);
        let Some(relative) = strip_case_insensitive_prefix(&parent, &masterkey_parent) else {
            continue;
        };
        let components = relative
            .trim_matches('/')
            .split('/')
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>();
        if components.len() != 1 || !components[0].starts_with("S-") {
            continue;
        }
        let size = u64::try_from(size)
            .map_err(|_| AppError::Conflict("image DPAPI master key has negative size".into()))?;
        if size > MAX_MASTERKEY_BYTES {
            return Err(AppError::PayloadTooLarge(
                "image DPAPI master key exceeds the 1 MiB limit".into(),
            ));
        }
        let guid_key = name.to_ascii_lowercase();
        if !seen_guids.insert(guid_key) {
            return Err(AppError::Conflict(format!(
                "image DPAPI master key '{name}' is ambiguous under user Protect directory"
            )));
        }
        companions.push(ImageCompanion {
            file_id: format!("{source_id}:tsk:{id}"),
            source_path: catalog_relative_path(&parent, &name),
            name,
            size,
        });
        if companions.len() >= MAX_MASTERKEYS {
            break;
        }
    }
    Ok(companions)
}

fn load_named_companion_in_dir(
    connection: &Connection,
    source_id: &str,
    fs_object_id: i64,
    target_parent: &str,
    wanted_name: &str,
    max_bytes: u64,
    label: &str,
) -> AppResult<Option<ImageCompanion>> {
    let mut statement = connection.prepare_cached(
        "SELECT obj_id,COALESCE(parent_path,''),name,COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND lower(replace(COALESCE(parent_path,''),char(92),'/'))=lower(?) \
           AND lower(name)=lower(?) AND type=0 \
           AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
           AND (COALESCE(dir_flags,0)&2)=0 AND (COALESCE(meta_flags,0)&2)=0 \
         ORDER BY obj_id",
    )?;
    let rows = statement.query_map(params![fs_object_id, target_parent, wanted_name], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
        ))
    })?;
    let mut matches = Vec::new();
    for row in rows {
        let (id, raw_parent, name, size) = row?;
        let size = u64::try_from(size)
            .map_err(|_| AppError::Conflict(format!("{label} companion has negative size")))?;
        if size > max_bytes {
            return Err(AppError::PayloadTooLarge(format!(
                "{label} companion exceeds the {max_bytes}-byte limit"
            )));
        }
        let parent = normalized_catalog_parent(&raw_parent);
        matches.push(ImageCompanion {
            file_id: format!("{source_id}:tsk:{id}"),
            source_path: catalog_relative_path(&parent, &name),
            name,
            size,
        });
    }
    if matches.len() > 1 {
        return Err(AppError::Conflict(format!(
            "{label} companion '{wanted_name}' is ambiguous"
        )));
    }
    Ok(matches.pop())
}

fn load_session_desktop_companions_with_connection(
    connection: &Connection,
    source_id: &str,
    object_id: i64,
) -> AppResult<Vec<ImageCompanion>> {
    const MAX_SESSION_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
    const MAX_SESSION_DB_BYTES: u64 = 256 * 1024 * 1024;
    let (fs_object_id, raw_parent, name): (Option<i64>, String, String) = connection
        .query_row(
            "SELECT fs_obj_id,COALESCE(parent_path,''),name FROM tsk_files WHERE obj_id=?",
            params![object_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    let Some(fs_object_id) = fs_object_id else {
        return Ok(Vec::new());
    };
    let parent = normalized_catalog_parent(&raw_parent);
    let lower = name.to_ascii_lowercase();
    if lower == "db.sqlite" {
        let trimmed = parent.trim_end_matches('/');
        if let Some((session_parent, last_dir)) = trimmed.rsplit_once('/')
            && last_dir.eq_ignore_ascii_case("sql")
        {
            let config_parent = if session_parent.is_empty() {
                "/".to_owned()
            } else {
                format!("{session_parent}/")
            };
            if let Some(cfg) = load_named_companion_in_dir(
                connection,
                source_id,
                fs_object_id,
                &config_parent,
                "config.json",
                MAX_SESSION_CONFIG_BYTES,
                "Session Desktop config.json",
            )? {
                return Ok(vec![cfg]);
            }
        }
    } else if lower == "config.json" {
        let sql_parent = format!("{parent}sql/");
        if let Some(db) = load_named_companion_in_dir(
            connection,
            source_id,
            fs_object_id,
            &sql_parent,
            "db.sqlite",
            MAX_SESSION_DB_BYTES,
            "Session Desktop db.sqlite",
        )? {
            return Ok(vec![db]);
        }
    }
    Ok(Vec::new())
}

fn load_devops_secrets_companions(
    catalog_path: &Path,
    source_id: &str,
    object_id: i64,
) -> AppResult<Vec<ImageCompanion>> {
    const MAX_JENKINS_KEY_BYTES: u64 = 1024 * 1024;
    const MAX_JENKINS_CREDS_BYTES: u64 = 16 * 1024 * 1024;
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let (fs_object_id, raw_parent, name): (Option<i64>, String, String) = connection
        .query_row(
            "SELECT fs_obj_id,COALESCE(parent_path,''),name FROM tsk_files WHERE obj_id=?",
            params![object_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    let Some(fs_object_id) = fs_object_id else {
        return Ok(Vec::new());
    };
    let parent = normalized_catalog_parent(&raw_parent);
    let lower = name.to_ascii_lowercase();
    if lower == "credentials.xml" {
        let secrets_parent = format!("{parent}secrets/");
        let mut companions = Vec::new();
        for wanted in ["master.key", "hudson.util.Secret"] {
            if let Some(member) = load_named_companion_in_dir(
                &connection,
                source_id,
                fs_object_id,
                &secrets_parent,
                wanted,
                MAX_JENKINS_KEY_BYTES,
                "Jenkins secret",
            )? {
                companions.push(member);
            }
        }
        return Ok(companions);
    }
    if lower == "hudson.util.secret" {
        let mut companions = Vec::new();
        if let Some(mk) = load_named_companion_in_dir(
            &connection,
            source_id,
            fs_object_id,
            &parent,
            "master.key",
            MAX_JENKINS_KEY_BYTES,
            "Jenkins master.key",
        )? {
            companions.push(mk);
        }
        let trimmed = parent.trim_end_matches('/');
        if let Some((jenkins_home, last_dir)) = trimmed.rsplit_once('/')
            && last_dir.eq_ignore_ascii_case("secrets")
        {
            let creds_parent = if jenkins_home.is_empty() {
                "/".to_owned()
            } else {
                format!("{jenkins_home}/")
            };
            if let Some(creds) = load_named_companion_in_dir(
                &connection,
                source_id,
                fs_object_id,
                &creds_parent,
                "credentials.xml",
                MAX_JENKINS_CREDS_BYTES,
                "Jenkins credentials.xml",
            )? {
                companions.push(creds);
            }
        }
        return Ok(companions);
    }
    drop(connection);
    if lower == "sqlstudio.bin" {
        return load_all_optional_user_dpapi_masterkeys(catalog_path, source_id, object_id);
    }
    Ok(Vec::new())
}

fn load_same_dir_named_companion_with_connection(
    connection: &Connection,
    source_id: &str,
    object_id: i64,
    wanted_name: &str,
    max_bytes: u64,
    label: &str,
) -> AppResult<Option<ImageCompanion>> {
    let mut lookup = connection.prepare_cached(
        "SELECT fs_obj_id, COALESCE(parent_path,'') FROM tsk_files WHERE obj_id=?",
    )?;
    let (fs_object_id, parent_path): (Option<i64>, String) = lookup
        .query_row(params![object_id], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    let fs_object_id = fs_object_id.ok_or_else(|| {
        AppError::BadRequest("image catalog file does not belong to a filesystem".into())
    })?;
    let mut statement = connection.prepare_cached(
        "SELECT obj_id,name,COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND COALESCE(parent_path,'')=? AND lower(name)=lower(?) \
           AND type=0 \
           AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
           AND (COALESCE(dir_flags,0) & 2)=0 AND (COALESCE(meta_flags,0) & 2)=0 \
         ORDER BY obj_id",
    )?;
    let rows = statement.query_map(params![fs_object_id, parent_path, wanted_name], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?,
        ))
    })?;
    let mut matches = Vec::new();
    for row in rows {
        matches.push(row?);
    }
    if matches.len() > 1 {
        return Err(AppError::Conflict(format!(
            "image {label} companion is ambiguous in directory"
        )));
    }
    let Some((id, name, size)) = matches.pop() else {
        return Ok(None);
    };
    let size = u64::try_from(size).map_err(|_| {
        AppError::Conflict(format!("image {label} companion has a negative catalog size"))
    })?;
    if size > max_bytes {
        return Err(AppError::PayloadTooLarge(format!(
            "image {label} companion exceeds the {max_bytes}-byte limit"
        )));
    }
    Ok(Some(ImageCompanion {
        file_id: format!("{source_id}:tsk:{id}"),
        source_path: catalog_relative_path(&parent_path, &name),
        name,
        size,
    }))
}

fn load_cryptnet_content_companion_with_connection(
    connection: &Connection,
    source_id: &str,
    object_id: i64,
) -> AppResult<Option<ImageCompanion>> {
    const MAX_CRYPTNET_CONTENT_BYTES: u64 = 64 * 1024 * 1024;
    let mut lookup = connection.prepare_cached(
        "SELECT fs_obj_id, name, COALESCE(parent_path,'') FROM tsk_files WHERE obj_id=?",
    )?;
    let (fs_object_id, primary_name, parent_path): (Option<i64>, String, String) = lookup
        .query_row(params![object_id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    let fs_object_id = fs_object_id.ok_or_else(|| {
        AppError::BadRequest("image catalog file does not belong to a filesystem".into())
    })?;
    if primary_name.is_empty()
        || primary_name.contains(['/', '\\'])
        || primary_name.chars().any(char::is_control)
    {
        return Ok(None);
    }
    let normalized_parent = parent_path.replace('\\', "/");
    let trimmed = normalized_parent.trim_end_matches('/');
    let (prefix, last_segment) = match trimmed.rsplit_once('/') {
        Some((prefix, segment)) => (prefix, segment),
        None => ("", trimmed),
    };
    if !last_segment.eq_ignore_ascii_case("MetaData") {
        return Ok(None);
    }
    let content_parent = if prefix.is_empty() {
        "/Content/".to_owned()
    } else {
        format!("{prefix}/Content/")
    };
    let mut statement = connection.prepare_cached(
        "SELECT obj_id, name, COALESCE(parent_path,''), COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND lower(replace(COALESCE(parent_path,''), '\\', '/'))=lower(?) \
           AND lower(name)=lower(?) \
           AND type=0 \
           AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
           AND (COALESCE(dir_flags,0) & 2)=0 AND (COALESCE(meta_flags,0) & 2)=0 \
         ORDER BY obj_id",
    )?;
    let rows = statement.query_map(params![fs_object_id, content_parent, primary_name], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
        ))
    })?;
    let mut matches = Vec::new();
    for row in rows {
        matches.push(row?);
    }
    if matches.len() > 1 {
        return Err(AppError::Conflict(
            "image CryptnetUrlCache Content companion is ambiguous in directory".into(),
        ));
    }
    let Some((id, name, actual_parent, size)) = matches.pop() else {
        return Ok(None);
    };
    let size = u64::try_from(size).map_err(|_| {
        AppError::Conflict(
            "image CryptnetUrlCache Content companion has a negative catalog size".into(),
        )
    })?;
    if size > MAX_CRYPTNET_CONTENT_BYTES {
        return Err(AppError::PayloadTooLarge(format!(
            "image CryptnetUrlCache Content companion exceeds the {MAX_CRYPTNET_CONTENT_BYTES}-byte limit"
        )));
    }
    Ok(Some(ImageCompanion {
        file_id: format!("{source_id}:tsk:{id}"),
        source_path: catalog_relative_path(&actual_parent, &name),
        name,
        size,
    }))
}

fn load_macos_timesync_companions_with_connection(
    connection: &Connection,
    source_id: &str,
    object_id: i64,
) -> AppResult<Vec<ImageCompanion>> {
    const MAX_TIMESYNC_FILES: usize = 64;
    const MAX_TIMESYNC_FILE_BYTES: u64 = 4 * 1024 * 1024;
    const MAX_TIMESYNC_TOTAL_BYTES: u64 = 16 * 1024 * 1024;

    let mut lookup = connection.prepare_cached(
        "SELECT fs_obj_id, name, COALESCE(parent_path,'') FROM tsk_files WHERE obj_id=?",
    )?;
    let (fs_object_id, primary_name, parent_path): (Option<i64>, String, String) = lookup
        .query_row(params![object_id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    let fs_object_id = fs_object_id.ok_or_else(|| {
        AppError::BadRequest("image catalog file does not belong to a filesystem".into())
    })?;
    if !primary_name.to_ascii_lowercase().ends_with(".tracev3") {
        return Ok(Vec::new());
    }

    let normalized_parent = parent_path.replace('\\', "/");
    let segments: Vec<&str> = normalized_parent
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect();
    let mut candidate_dirs: Vec<String> = Vec::new();
    let mut push_candidate = |parts: &[&str]| {
        let dir = if parts.is_empty() {
            "/timesync/".to_owned()
        } else {
            format!("/{}/timesync/", parts.join("/"))
        };
        if !candidate_dirs.iter().any(|existing| existing.eq_ignore_ascii_case(&dir)) {
            candidate_dirs.push(dir);
        }
    };
    if segments.len() >= 1 {
        push_candidate(&segments[..segments.len() - 1]);
    }
    push_candidate(&segments);
    if segments.len() >= 2 {
        push_candidate(&segments[..segments.len() - 2]);
    }

    let mut statement = connection.prepare_cached(
        "SELECT obj_id, name, COALESCE(parent_path,''), COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND lower(replace(COALESCE(parent_path,''), '\\', '/'))=lower(?) \
           AND lower(name) LIKE '%.timesync' \
           AND type=0 \
           AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
           AND (COALESCE(dir_flags,0) & 2)=0 AND (COALESCE(meta_flags,0) & 2)=0 \
         ORDER BY lower(name), obj_id",
    )?;

    for candidate_dir in candidate_dirs {
        let rows = statement.query_map(params![fs_object_id, candidate_dir], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut companions = Vec::new();
        let mut seen_names = HashSet::new();
        let mut total_bytes = 0u64;
        for row in rows {
            let (id, name, actual_parent, raw_size) = row?;
            if name.is_empty()
                || name.contains(['/', '\\'])
                || name.chars().any(char::is_control)
            {
                continue;
            }
            let Ok(size) = u64::try_from(raw_size) else {
                continue;
            };
            if size == 0 || size > MAX_TIMESYNC_FILE_BYTES {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            if !seen_names.insert(lower) {
                continue;
            }
            if companions.len() >= MAX_TIMESYNC_FILES {
                break;
            }
            let Some(next_total) = total_bytes.checked_add(size) else {
                break;
            };
            if next_total > MAX_TIMESYNC_TOTAL_BYTES {
                break;
            }
            total_bytes = next_total;
            companions.push(ImageCompanion {
                file_id: format!("{source_id}:tsk:{id}"),
                source_path: catalog_relative_path(&actual_parent, &name),
                name,
                size,
            });
        }
        if !companions.is_empty() {
            return Ok(companions);
        }
    }

    Ok(Vec::new())
}

fn load_cloud_vault_companions_with_connection(
    connection: &Connection,
    source_id: &str,
    object_id: i64,
) -> AppResult<Vec<(String, ImageCompanion)>> {
    const MAX_METADATA_BYTES: u64 = 1024 * 1024;
    const MAX_DATA_FILES: usize = 64;
    const MAX_DATA_FILE_BYTES: u64 = 16 * 1024 * 1024;
    const MAX_DATA_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
    const MAX_DATA_DEPTH: usize = 6;

    let mut lookup = connection.prepare_cached(
        "SELECT fs_obj_id, name, COALESCE(parent_path,'') FROM tsk_files WHERE obj_id=?",
    )?;
    let (fs_object_id, primary_name, parent_path): (Option<i64>, String, String) = lookup
        .query_row(params![object_id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    let fs_object_id = fs_object_id.ok_or_else(|| {
        AppError::BadRequest("image catalog file does not belong to a filesystem".into())
    })?;

    let lower = primary_name.to_ascii_lowercase();
    let mut results: Vec<(String, ImageCompanion)> = Vec::new();

    if lower == "vault.cryptomator" || lower == "masterkey.cryptomator" {
        let sibling_name = if lower == "vault.cryptomator" {
            "masterkey.cryptomator"
        } else {
            "vault.cryptomator"
        };
        if let Some(sibling) = load_same_dir_named_companion_with_connection(
            connection,
            source_id,
            object_id,
            sibling_name,
            MAX_METADATA_BYTES,
            "Cryptomator vault metadata",
        )? {
            results.push((sibling.name.clone(), sibling));
        }

        let normalized_parent = parent_path.replace('\\', "/");
        let parent_trimmed = normalized_parent.trim_matches('/');
        let d_prefix = if parent_trimmed.is_empty() {
            "/d/".to_owned()
        } else {
            format!("/{parent_trimmed}/d/")
        };
        let like_pattern = format!("{d_prefix}%");
        let mut stmt = connection.prepare_cached(
            "SELECT obj_id, name, COALESCE(parent_path,''), COALESCE(size,0) FROM tsk_files \
             WHERE fs_obj_id=? AND lower(replace(COALESCE(parent_path,''), '\\', '/')) LIKE lower(?) \
               AND (lower(name) LIKE '%.c9r' OR lower(name) LIKE '%.c9s') \
               AND type=0 \
               AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
               AND (COALESCE(dir_flags,0) & 2)=0 AND (COALESCE(meta_flags,0) & 2)=0 \
             ORDER BY lower(replace(COALESCE(parent_path,''), '\\', '/')), lower(name), obj_id",
        )?;
        let rows = stmt.query_map(params![fs_object_id, like_pattern], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let d_prefix_lower = d_prefix.to_ascii_lowercase();
        let mut seen_rel = HashSet::new();
        let mut data_count = 0usize;
        let mut total_bytes = 0u64;
        for row in rows {
            let (id, name, actual_parent, raw_size) = row?;
            if name.is_empty()
                || name == "."
                || name == ".."
                || name.contains(['/', '\\'])
                || name.chars().any(char::is_control)
            {
                continue;
            }
            let Ok(size) = u64::try_from(raw_size) else {
                continue;
            };
            if size > MAX_DATA_FILE_BYTES {
                continue;
            }
            let norm_actual = actual_parent.replace('\\', "/");
            let norm_actual_with_slashes = format!("/{}/", norm_actual.trim_matches('/'));
            if !norm_actual_with_slashes
                .to_ascii_lowercase()
                .starts_with(&d_prefix_lower)
            {
                continue;
            }
            let tail = &norm_actual_with_slashes[d_prefix.len()..];
            let mut rel_parts = vec!["d"];
            let mut safe = true;
            for seg in tail.split('/').filter(|s| !s.is_empty()) {
                if seg == "." || seg == ".." || seg.chars().any(char::is_control) {
                    safe = false;
                    break;
                }
                rel_parts.push(seg);
            }
            if !safe || rel_parts.len() > MAX_DATA_DEPTH {
                continue;
            }
            rel_parts.push(&name);
            let rel_path = rel_parts.join("/");
            if !seen_rel.insert(rel_path.to_ascii_lowercase()) {
                continue;
            }
            if data_count >= MAX_DATA_FILES {
                break;
            }
            let Some(next_total) = total_bytes.checked_add(size) else {
                break;
            };
            if next_total > MAX_DATA_TOTAL_BYTES {
                continue;
            }
            total_bytes = next_total;
            data_count += 1;
            results.push((
                rel_path,
                ImageCompanion {
                    file_id: format!("{source_id}:tsk:{id}"),
                    source_path: catalog_relative_path(&actual_parent, &name),
                    name,
                    size,
                },
            ));
        }
        return Ok(results);
    }

    if lower.ends_with(".c9r") && lower.len() > 4 {
        let normalized_parent = parent_path.replace('\\', "/");
        let segments: Vec<&str> = normalized_parent
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        let mut stmt = connection.prepare_cached(
            "SELECT obj_id, name, COALESCE(parent_path,''), COALESCE(size,0) FROM tsk_files \
             WHERE fs_obj_id=? AND lower(replace(COALESCE(parent_path,''), '\\', '/'))=lower(?) \
               AND lower(name)=lower(?) \
               AND type=0 \
               AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
               AND (COALESCE(dir_flags,0) & 2)=0 AND (COALESCE(meta_flags,0) & 2)=0 \
             ORDER BY obj_id",
        )?;
        for wanted in ["masterkey.cryptomator", "vault.cryptomator"] {
            for up in 0..=3usize {
                if up > segments.len() {
                    break;
                }
                let dir_slice = &segments[..segments.len() - up];
                let candidate_dir = if dir_slice.is_empty() {
                    "/".to_owned()
                } else {
                    format!("/{}/", dir_slice.join("/"))
                };
                let mut rows = stmt.query_map(params![fs_object_id, candidate_dir, wanted], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                })?;
                if let Some(first) = rows.next() {
                    let (id, name, actual_parent, raw_size) = first?;
                    let Ok(size) = u64::try_from(raw_size) else {
                        continue;
                    };
                    if size <= MAX_METADATA_BYTES {
                        results.push((
                            name.clone(),
                            ImageCompanion {
                                file_id: format!("{source_id}:tsk:{id}"),
                                source_path: catalog_relative_path(&actual_parent, &name),
                                name,
                                size,
                            },
                        ));
                    }
                    break;
                }
            }
        }
    }

    Ok(results)
}

fn decode_bounded_windows_text(bytes: &[u8]) -> AppResult<String> {
    if bytes.starts_with(&[0xff, 0xfe]) {
        if (bytes.len() - 2) % 2 != 0 {
            return Err(AppError::Conflict(
                "image Windows text has odd UTF-16 length".into(),
            ));
        }
        let units = bytes[2..]
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>();
        String::from_utf16(&units)
            .map_err(|_| AppError::Conflict("image Windows text is invalid UTF-16".into()))
    } else {
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| AppError::Conflict("image Windows text is not UTF-8/UTF-16LE".into()))
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn unique_dpapi_catalog_member(
    rows: &[(i64, String, u64)],
    wanted: &str,
    required: bool,
) -> AppResult<Option<(i64, String, u64)>> {
    let mut matches = rows
        .iter()
        .filter(|(_, name, _)| name.eq_ignore_ascii_case(wanted))
        .cloned()
        .collect::<Vec<_>>();
    if matches.len() > 1 {
        return Err(AppError::Conflict(format!(
            "image DPAPI context has ambiguous case-colliding {wanted} members"
        )));
    }
    let value = matches.pop();
    if required && value.is_none() {
        return Err(AppError::Conflict(format!(
            "image DPAPI context is missing required {wanted}"
        )));
    }
    Ok(value)
}

fn normalized_catalog_parent(parent: &str) -> String {
    let mut value = parent.replace('\\', "/");
    if !value.is_empty() && !value.ends_with('/') {
        value.push('/');
    }
    value
}

fn strip_catalog_parent_suffix(parent: &str, suffix: &str) -> Option<String> {
    let trimmed = parent.trim_end_matches('/');
    let suffix = suffix.trim_matches('/');
    let lower = trimmed.to_ascii_lowercase();
    let suffix_lower = suffix.to_ascii_lowercase();
    let prefix = if lower == suffix_lower {
        ""
    } else {
        let marker = format!("/{suffix_lower}");
        if !lower.ends_with(&marker) {
            return None;
        }
        &trimmed[..trimmed.len() - marker.len()]
    };
    Some(normalized_catalog_parent(prefix))
}

fn load_allocated_catalog_directory(
    connection: &Connection,
    fs_object_id: i64,
    parent: &str,
) -> AppResult<Vec<(i64, String, u64)>> {
    let mut statement = connection.prepare(
        "SELECT obj_id,name,COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND lower(replace(COALESCE(parent_path,''),char(92),'/'))=lower(?) \
           AND type=0 AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
           AND (COALESCE(dir_flags,0)&2)=0 AND (COALESCE(meta_flags,0)&2)=0 \
         ORDER BY obj_id",
    )?;
    let rows = statement.query_map(params![fs_object_id, parent], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?,
        ))
    })?;
    rows.map(|row| {
        let (id, name, size) = row?;
        let size = u64::try_from(size).map_err(|_| {
            AppError::Conflict("image Electron companion has a negative catalog size".into())
        })?;
        Ok((id, name, size))
    })
    .collect()
}

fn unique_catalog_member(
    rows: &[(i64, String, u64)],
    wanted: &str,
    required: bool,
) -> AppResult<Option<(i64, String, u64)>> {
    let mut matches = rows
        .iter()
        .filter(|(_, name, _)| name.eq_ignore_ascii_case(wanted))
        .cloned()
        .collect::<Vec<_>>();
    if matches.len() > 1 {
        return Err(AppError::Conflict(format!(
            "image Electron profile has ambiguous case-colliding {wanted} members"
        )));
    }
    let value = matches.pop();
    if required && value.is_none() {
        return Err(AppError::Conflict(format!(
            "image Electron profile is missing required {wanted}"
        )));
    }
    Ok(value)
}

const KEEPASS_KEYFILE_MAX_BYTES: u64 = 1024 * 1024;

fn keepass_keyfile_names(primary_name: &str) -> AppResult<[String; 2]> {
    let path = Path::new(primary_name);
    let extension = path.extension().and_then(|value| value.to_str());
    if !extension.is_some_and(|value| value.eq_ignore_ascii_case("kdbx")) {
        return Err(AppError::Conflict(
            "KeePass keyfile pairing requires a .kdbx primary".into(),
        ));
    }
    let stem = path
        .file_stem()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::Conflict("KeePass database has no bounded UTF-8 stem".into()))?;
    Ok([format!("{stem}.keyx"), format!("{stem}.key")])
}

#[cfg(test)]
fn load_keepass_keyfile_companion(
    catalog_path: &Path,
    source_id: &str,
    object_id: i64,
) -> AppResult<Option<ImageCompanion>> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    load_keepass_keyfile_companion_with_connection(&connection, source_id, object_id)
}

fn load_keepass_keyfile_companion_with_connection(
    connection: &Connection,
    source_id: &str,
    object_id: i64,
) -> AppResult<Option<ImageCompanion>> {
    let mut lookup = connection.prepare_cached(
        "SELECT fs_obj_id, COALESCE(parent_path,''), name FROM tsk_files WHERE obj_id=?",
    )?;
    let (fs_object_id, parent_path, primary_name): (Option<i64>, String, String) = lookup
        .query_row(params![object_id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    let fs_object_id = fs_object_id.ok_or_else(|| {
        AppError::BadRequest("image catalog file does not belong to a filesystem".into())
    })?;
    let wanted = keepass_keyfile_names(&primary_name)?;
    let wanted_lower = [
        wanted[0].to_ascii_lowercase(),
        wanted[1].to_ascii_lowercase(),
    ];
    let mut statement = connection.prepare_cached(
        "SELECT obj_id,name,COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND COALESCE(parent_path,'')=? AND lower(name) IN (?, ?) \
           AND type=0 \
           AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
           AND (COALESCE(dir_flags,0) & 2)=0 AND (COALESCE(meta_flags,0) & 2)=0 \
         ORDER BY obj_id",
    )?;
    let rows = statement.query_map(
        params![fs_object_id, parent_path, wanted_lower[0], wanted_lower[1]],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        },
    )?;
    let mut matches = Vec::new();
    for row in rows {
        let (id, name, size) = row?;
        if wanted
            .iter()
            .any(|candidate| name.eq_ignore_ascii_case(candidate))
        {
            matches.push((id, name, size));
        }
    }
    if matches.len() > 1 {
        return Err(AppError::Conflict(
            "image KeePass database has ambiguous same-directory keyfiles".into(),
        ));
    }
    let Some((id, name, size)) = matches.pop() else {
        return Ok(None);
    };
    let size = u64::try_from(size)
        .map_err(|_| AppError::Conflict("image KeePass keyfile has a negative size".into()))?;
    if size > KEEPASS_KEYFILE_MAX_BYTES {
        return Err(AppError::PayloadTooLarge(format!(
            "image KeePass keyfile exceeds the {KEEPASS_KEYFILE_MAX_BYTES}-byte limit"
        )));
    }
    Ok(Some(ImageCompanion {
        file_id: format!("{source_id}:tsk:{id}"),
        source_path: catalog_relative_path(&parent_path, &name),
        name,
        size,
    }))
}

fn load_sqlite_companions_with_connection(
    connection: &Connection,
    source_id: &str,
    object_id: i64,
) -> AppResult<Vec<ImageCompanion>> {
    let mut lookup = connection.prepare_cached(
        "SELECT fs_obj_id, COALESCE(parent_path,''), name FROM tsk_files WHERE obj_id=?",
    )?;
    let (fs_object_id, parent_path, name): (Option<i64>, String, String) = lookup
        .query_row(params![object_id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    let fs_object_id = fs_object_id.ok_or_else(|| {
        AppError::BadRequest("image catalog file does not belong to a filesystem".into())
    })?;
    let wanted = ["-wal", "-shm", "-journal"].map(|suffix| format!("{name}{suffix}"));
    let mut statement = connection.prepare_cached(
        "SELECT obj_id,name,COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND COALESCE(parent_path,'')=? \
           AND name IN (?,?,?) AND type=0 \
           AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
           AND (COALESCE(dir_flags,0) & 2)=0 AND (COALESCE(meta_flags,0) & 2)=0 \
         ORDER BY obj_id",
    )?;
    let rows = statement.query_map(
        params![fs_object_id, parent_path, wanted[0], wanted[1], wanted[2]],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        },
    )?;
    let mut available = std::collections::HashMap::new();
    for row in rows {
        let (id, candidate_name, size) = row?;
        if wanted
            .iter()
            .any(|wanted_name| wanted_name == &candidate_name)
        {
            available.entry(candidate_name).or_insert((id, size));
        }
    }
    let mut companions = Vec::new();
    for companion_name in wanted {
        let Some((id, size)) = available.remove(&companion_name) else {
            continue;
        };
        let size = u64::try_from(size).map_err(|_| {
            AppError::Conflict("image companion has a negative catalog size".into())
        })?;
        companions.push(ImageCompanion {
            file_id: format!("{source_id}:tsk:{id}"),
            source_path: catalog_relative_path(&parent_path, &companion_name),
            name: companion_name,
            size,
        });
    }
    Ok(companions)
}

fn load_registry_transaction_log_companions_with_connection(
    connection: &Connection,
    source_id: &str,
    object_id: i64,
) -> AppResult<Vec<ImageCompanion>> {
    let mut lookup = connection.prepare_cached(
        "SELECT fs_obj_id, COALESCE(parent_path,''), name FROM tsk_files WHERE obj_id=?",
    )?;
    let (fs_object_id, parent_path, primary_name): (Option<i64>, String, String) = lookup
        .query_row(params![object_id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    if !crate::registry_catalog::is_registry_hive_basename(&primary_name) {
        return Ok(Vec::new());
    }
    let fs_object_id = fs_object_id.ok_or_else(|| {
        AppError::BadRequest("image catalog file does not belong to a filesystem".into())
    })?;
    let wanted = [
        format!("{primary_name}.log1").to_ascii_lowercase(),
        format!("{primary_name}.log2").to_ascii_lowercase(),
    ];
    let mut statement = connection.prepare_cached(
        "SELECT obj_id,name,COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND COALESCE(parent_path,'')=? AND lower(name) IN (?, ?) \
           AND type=0 \
           AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
           AND (COALESCE(dir_flags,0) & 2)=0 AND (COALESCE(meta_flags,0) & 2)=0 \
         ORDER BY obj_id",
    )?;
    let rows = statement.query_map(
        params![fs_object_id, parent_path, wanted[0], wanted[1]],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        },
    )?;
    let mut available = std::collections::HashMap::new();
    for row in rows {
        let (id, candidate_name, size) = row?;
        let normalized = candidate_name.to_ascii_lowercase();
        if wanted.contains(&normalized) {
            available
                .entry(normalized)
                .or_insert((id, candidate_name, size));
        }
    }
    let mut companions = Vec::new();
    for wanted_name in wanted {
        let Some((id, companion_name, size)) = available.remove(&wanted_name) else {
            continue;
        };
        let size = u64::try_from(size).map_err(|_| {
            AppError::Conflict("image registry companion has a negative catalog size".into())
        })?;
        companions.push(ImageCompanion {
            file_id: format!("{source_id}:tsk:{id}"),
            source_path: catalog_relative_path(&parent_path, &companion_name),
            name: companion_name,
            size,
        });
    }
    Ok(companions)
}

fn load_windows_account_secret_companions(
    catalog_path: &Path,
    source_id: &str,
    object_id: i64,
) -> AppResult<Vec<ImageCompanion>> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let (fs_object_id, parent_path, primary_name): (Option<i64>, String, String) = connection
        .query_row(
            "SELECT fs_obj_id, COALESCE(parent_path,''), name FROM tsk_files WHERE obj_id=?",
            params![object_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    let primary_key = primary_name.to_ascii_lowercase();
    let suffix = match primary_key.as_str() {
        "sam" => "",
        "sam.bak" => ".bak",
        _ => {
            return Err(AppError::BadRequest(
                "Windows account-secret input is not a SAM or SAM.bak hive".into(),
            ));
        }
    };
    let system_key = format!("system{suffix}");
    let security_key = format!("security{suffix}");
    let fs_object_id = fs_object_id.ok_or_else(|| {
        AppError::BadRequest("image catalog file does not belong to a filesystem".into())
    })?;
    let mut statement = connection.prepare(
        "SELECT obj_id,name,COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND COALESCE(parent_path,'')=? AND type=0 \
           AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
           AND (COALESCE(dir_flags,0) & 2)=0 AND (COALESCE(meta_flags,0) & 2)=0 \
         ORDER BY obj_id",
    )?;
    let rows = statement.query_map(params![fs_object_id, parent_path], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?,
        ))
    })?;
    let relevant = [
        primary_key.clone(),
        system_key.clone(),
        security_key.clone(),
        format!("{primary_key}.log1"),
        format!("{primary_key}.log2"),
        format!("{system_key}.log1"),
        format!("{system_key}.log2"),
        format!("{security_key}.log1"),
        format!("{security_key}.log2"),
    ];
    let mut available: std::collections::HashMap<String, Vec<(i64, String, i64)>> =
        std::collections::HashMap::new();
    for row in rows {
        let (id, name, size) = row?;
        let normalized = name.to_ascii_lowercase();
        if relevant.contains(&normalized) {
            available
                .entry(normalized)
                .or_default()
                .push((id, name, size));
        }
    }
    let sam = available.remove(&primary_key).unwrap_or_default();
    if sam.len() != 1 || sam[0].0 != object_id {
        return Err(AppError::Conflict(format!(
            "Windows account-secret {primary_name} input is ambiguous in its evidence directory"
        )));
    }
    let systems = available.remove(&system_key).unwrap_or_default();
    if systems.len() != 1 {
        return Err(AppError::Conflict(format!(
            "Windows account-secret {primary_name} input requires exactly one allocated same-directory SYSTEM{suffix} hive"
        )));
    }
    let security = available.remove(&security_key).unwrap_or_default();
    if security.len() > 1 {
        return Err(AppError::Conflict(format!(
            "Windows account-secret {primary_name} input has ambiguous same-directory SECURITY{suffix} hives"
        )));
    }

    let mut selected = vec![systems.into_iter().next().expect("one SYSTEM variant")];
    let has_security = !security.is_empty();
    selected.extend(security);
    for name in [
        format!("{primary_key}.log1"),
        format!("{primary_key}.log2"),
        format!("{system_key}.log1"),
        format!("{system_key}.log2"),
    ] {
        let matches = available.remove(&name).unwrap_or_default();
        if matches.len() > 1 {
            return Err(AppError::Conflict(format!(
                "Windows account-secret {primary_name} input has ambiguous same-directory {name} companions"
            )));
        }
        selected.extend(matches);
    }
    if has_security {
        for name in [
            format!("{security_key}.log1"),
            format!("{security_key}.log2"),
        ] {
            let matches = available.remove(&name).unwrap_or_default();
            if matches.len() > 1 {
                return Err(AppError::Conflict(format!(
                    "Windows account-secret {primary_name} input has ambiguous same-directory {name} companions"
                )));
            }
            selected.extend(matches);
        }
    }

    selected
        .into_iter()
        .map(|(id, name, size)| {
            let size = u64::try_from(size).map_err(|_| {
                AppError::Conflict(
                    "image Windows account-secret companion has a negative catalog size".into(),
                )
            })?;
            Ok(ImageCompanion {
                file_id: format!("{source_id}:tsk:{id}"),
                source_path: catalog_relative_path(&parent_path, &name),
                name,
                size,
            })
        })
        .collect()
}

fn load_firefox_login_companions(
    catalog_path: &Path,
    source_id: &str,
    object_id: i64,
) -> AppResult<Vec<ImageCompanion>> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let (fs_object_id, parent_path, primary_name): (Option<i64>, String, String) = connection
        .query_row(
            "SELECT fs_obj_id, COALESCE(parent_path,''), name FROM tsk_files WHERE obj_id=?",
            params![object_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    if !matches!(
        primary_name.to_ascii_lowercase().as_str(),
        "logins.json" | "logins-backup.json" | "signons.sqlite"
    ) {
        return Ok(Vec::new());
    }
    let fs_object_id = fs_object_id.ok_or_else(|| {
        AppError::BadRequest("image catalog file does not belong to a filesystem".into())
    })?;
    let mut statement = connection.prepare(
        "SELECT obj_id,name,COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND COALESCE(parent_path,'')=? AND type=0 \
           AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
           AND (COALESCE(dir_flags,0) & 2)=0 AND (COALESCE(meta_flags,0) & 2)=0 \
         ORDER BY obj_id",
    )?;
    let rows = statement.query_map(params![fs_object_id, parent_path], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)?,
        ))
    })?;
    let relevant = ["key4.db", "key3.db", "key4.db-wal", "key4.db-shm"];
    let mut available: std::collections::HashMap<String, Vec<(i64, String, i64)>> =
        std::collections::HashMap::new();
    for row in rows {
        let (id, name, size) = row?;
        let normalized = name.to_ascii_lowercase();
        if relevant.contains(&normalized.as_str()) {
            available
                .entry(normalized)
                .or_default()
                .push((id, name, size));
        }
    }
    for key_name in ["key4.db", "key3.db"] {
        if available
            .get(key_name)
            .is_some_and(|matches| matches.len() > 1)
        {
            return Err(AppError::Conflict(format!(
                "image Firefox login input has ambiguous same-profile {key_name} companions"
            )));
        }
    }
    let key_name = if available
        .get("key4.db")
        .is_some_and(|matches| matches.len() == 1)
    {
        "key4.db"
    } else if available
        .get("key3.db")
        .is_some_and(|matches| matches.len() == 1)
    {
        "key3.db"
    } else {
        return Ok(Vec::new());
    };
    let mut selected = vec![key_name.to_owned()];
    if key_name == "key4.db" {
        for companion_name in ["key4.db-wal", "key4.db-shm"] {
            if available
                .get(companion_name)
                .is_some_and(|matches| matches.len() > 1)
            {
                return Err(AppError::Conflict(format!(
                    "image Firefox login input has ambiguous same-profile {companion_name} companions"
                )));
            }
            selected.push(companion_name.into());
        }
    }
    let mut companions = Vec::new();
    for wanted in selected {
        let Some((id, source_name, size)) = available
            .remove(&wanted)
            .and_then(|mut matches| matches.pop())
        else {
            continue;
        };
        let size = u64::try_from(size).map_err(|_| {
            AppError::Conflict("image Firefox login companion has a negative catalog size".into())
        })?;
        companions.push(ImageCompanion {
            file_id: format!("{source_id}:tsk:{id}"),
            name: wanted,
            source_path: catalog_relative_path(&parent_path, &source_name),
            size,
        });
    }
    Ok(companions)
}

fn load_firefox_cache2_members(
    catalog_path: &Path,
    source_id: &str,
    object_id: i64,
    maximum_members: usize,
) -> AppResult<Vec<ImageCompanion>> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let (fs_object_id, parent_path, primary_name): (Option<i64>, String, String) = connection
        .query_row(
            "SELECT fs_obj_id, COALESCE(parent_path,''), name FROM tsk_files WHERE obj_id=?",
            params![object_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    if !primary_name.eq_ignore_ascii_case("index")
        || !parent_path
            .trim_end_matches('/')
            .to_ascii_lowercase()
            .ends_with("/cache2")
    {
        return Ok(Vec::new());
    }
    let fs_object_id = fs_object_id.ok_or_else(|| {
        AppError::BadRequest("image catalog file does not belong to a filesystem".into())
    })?;
    let entries_parent = format!("{}/entries/", parent_path.trim_end_matches('/'));
    let mut statement = connection.prepare(
        "SELECT obj_id,name,COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND lower(COALESCE(parent_path,''))=lower(?) AND type=0 \
           AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
           AND (COALESCE(dir_flags,0) & 2)=0 AND (COALESCE(meta_flags,0) & 2)=0 \
         ORDER BY name COLLATE NOCASE,obj_id LIMIT ?",
    )?;
    let rows = statement.query_map(
        params![
            fs_object_id,
            entries_parent,
            i64::try_from(maximum_members.saturating_add(1)).unwrap_or(i64::MAX)
        ],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        },
    )?;
    let mut members = Vec::new();
    for row in rows {
        let (id, name, size) = row?;
        if !is_firefox_cache2_entry_name(&name) {
            continue;
        }
        if members.len() >= maximum_members {
            return Err(AppError::Unavailable(format!(
                "Firefox cache2 group exceeded the {maximum_members}-entry staging limit"
            )));
        }
        let size = u64::try_from(size).map_err(|_| {
            AppError::Conflict("image Firefox cache2 member has a negative catalog size".into())
        })?;
        members.push(ImageCompanion {
            file_id: format!("{source_id}:tsk:{id}"),
            name: name.clone(),
            source_path: catalog_relative_path(&entries_parent, &name),
            size,
        });
    }
    Ok(members)
}

fn load_firefox_cache_v1_members(
    catalog_path: &Path,
    source_id: &str,
    object_id: i64,
    maximum_members: usize,
) -> AppResult<Vec<ImageCompanion>> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let (fs_object_id, parent_path, primary_name): (Option<i64>, String, String) = connection
        .query_row(
            "SELECT fs_obj_id, COALESCE(parent_path,''), name FROM tsk_files WHERE obj_id=?",
            params![object_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("image catalog file".into()))?;
    if !primary_name.eq_ignore_ascii_case("_CACHE_MAP_")
        || !parent_path
            .trim_end_matches('/')
            .to_ascii_lowercase()
            .ends_with("/cache")
    {
        return Ok(Vec::new());
    }
    let fs_object_id = fs_object_id.ok_or_else(|| {
        AppError::BadRequest("image catalog file does not belong to a filesystem".into())
    })?;
    let cache_root = parent_path.trim_end_matches('/').replace('\\', "/");
    let cache_prefix = format!("{cache_root}/");
    let mut statement = connection.prepare(
        "SELECT obj_id,name,COALESCE(parent_path,''),COALESCE(size,0) FROM tsk_files \
         WHERE fs_obj_id=? AND substr(lower(replace(COALESCE(parent_path,''),'\\','/')),1,length(?))=lower(?) AND type=0 \
           AND COALESCE(meta_type,0)=1 AND COALESCE(dir_type,0)<>3 \
           AND (COALESCE(dir_flags,0) & 2)=0 AND (COALESCE(meta_flags,0) & 2)=0 \
         ORDER BY parent_path COLLATE NOCASE,name COLLATE NOCASE,obj_id LIMIT ?",
    )?;
    let rows = statement.query_map(
        params![
            fs_object_id,
            cache_prefix,
            cache_prefix,
            i64::try_from(maximum_members.saturating_add(5)).unwrap_or(i64::MAX)
        ],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        },
    )?;
    let mut members = Vec::new();
    for row in rows {
        let (id, name, member_parent, size) = row?;
        let source_path = catalog_relative_path(&member_parent, &name);
        let Some(relative_path) = strip_ascii_case_prefix(&source_path, &cache_prefix) else {
            continue;
        };
        if !is_firefox_cache_v1_member_path(&relative_path) {
            continue;
        }
        if members.len() >= maximum_members {
            return Err(AppError::Unavailable(format!(
                "Firefox Cache v1 group exceeded the {maximum_members}-member staging limit"
            )));
        }
        let size = u64::try_from(size).map_err(|_| {
            AppError::Conflict("image Firefox Cache v1 member has a negative catalog size".into())
        })?;
        members.push(ImageCompanion {
            file_id: format!("{source_id}:tsk:{id}"),
            name: relative_path,
            source_path,
            size,
        });
    }
    Ok(members)
}

fn catalog_relative_path(parent_path: &str, name: &str) -> String {
    format!("{}/{}", parent_path.trim_end_matches('/'), name)
        .trim_start_matches('/')
        .replace('\\', "/")
}

fn strip_ascii_case_prefix(value: &str, prefix: &str) -> Option<String> {
    let value = value.trim_start_matches('/');
    let prefix = prefix.trim_start_matches('/');
    if value.len() < prefix.len() || !value[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return None;
    }
    Some(value[prefix.len()..].trim_start_matches('/').to_owned())
}

fn is_firefox_cache2_entry_name(name: &str) -> bool {
    name.len() == 40 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_firefox_cache_v1_member_path(path: &str) -> bool {
    if matches!(
        path.to_ascii_uppercase().as_str(),
        "_CACHE_001_" | "_CACHE_002_" | "_CACHE_003_"
    ) {
        return true;
    }
    let components = path.split('/').collect::<Vec<_>>();
    if components.len() != 3
        || components[0].len() != 1
        || components[1].len() != 2
        || !components[0].bytes().all(|byte| byte.is_ascii_hexdigit())
        || !components[1].bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return false;
    }
    let name = components[2].as_bytes();
    name.len() == 8
        && name[..5].iter().all(u8::is_ascii_hexdigit)
        && matches!(name[5].to_ascii_lowercase(), b'd' | b'm')
        && name[6..].iter().all(u8::is_ascii_hexdigit)
}

pub(crate) fn is_slack_entry(
    data_dir: &Path,
    case_id: &str,
    source_id: &str,
    file_id: &str,
) -> AppResult<bool> {
    let ImageLocator::Catalog(id) = parse_image_locator(source_id, file_id)? else {
        return Ok(false);
    };
    let db = Connection::open_with_flags(
        catalog_path(data_dir, case_id, source_id)?,
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    Ok(db.query_row(
        "SELECT type = 7 FROM tsk_files WHERE obj_id = ?1",
        [id],
        |row| row.get(0),
    )?)
}

fn catalog_path(data_dir: &Path, case_id: &str, source_id: &str) -> AppResult<PathBuf> {
    for (label, value) in [("case", case_id), ("data source", source_id)] {
        if value.is_empty()
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(AppError::BadRequest(format!(
                "invalid {label} identifier for image catalog access"
            )));
        }
    }
    let path = data_dir
        .join("cases")
        .join(case_id)
        .join("sources")
        .join(source_id)
        .join("tsk.sqlite");
    let metadata = std::fs::symlink_metadata(&path)
        .map_err(|error| AppError::Conflict(format!("image catalog is not available: {error}")))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(AppError::Conflict(
            "image catalog is not a real regular file".into(),
        ));
    }
    Ok(path)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedEfsIstat {
    data_attribute_id: i64,
    data_size: u64,
    efs_attribute_id: Option<i64>,
    efs_size: Option<u64>,
}

#[derive(Debug)]
struct EfsDiscoveryCandidate {
    filesystem_object_id: i64,
    metadata_address: i64,
    data_attribute_id: i64,
    data_size: u64,
    filesystem_offset_bytes: u64,
    sector_size: u64,
}

fn mft_record_may_have_efs(record: &mut [u8]) -> bool {
    if record.len() < 512 || record.len() % 512 != 0 || &record[0..4] != b"FILE" {
        return true;
    }
    let usa_offset = u16::from_le_bytes([record[4], record[5]]) as usize;
    let usa_count = u16::from_le_bytes([record[6], record[7]]) as usize;
    let sectors = record.len() / 512;
    if usa_count < 1 + sectors
        || usa_offset
            .checked_add(usa_count.saturating_mul(2))
            .is_none_or(|end| end > record.len())
    {
        return true;
    }
    let usn = [record[usa_offset], record[usa_offset + 1]];
    for sector in 0..sectors {
        let tail = (sector + 1) * 512 - 2;
        if record[tail] != usn[0] || record[tail + 1] != usn[1] {
            return true;
        }
        let fix = usa_offset + (sector + 1) * 2;
        record[tail] = record[fix];
        record[tail + 1] = record[fix + 1];
    }
    let first_attr = u16::from_le_bytes([record[20], record[21]]) as usize;
    if first_attr < 48 || first_attr + 4 > record.len() {
        return true;
    }
    let mut pos = first_attr;
    while pos + 4 <= record.len() {
        let attr_type = u32::from_le_bytes([
            record[pos],
            record[pos + 1],
            record[pos + 2],
            record[pos + 3],
        ]);
        if attr_type == 0xFFFF_FFFF {
            return false;
        }
        if pos + 8 > record.len() {
            return true;
        }
        let attr_len = u32::from_le_bytes([
            record[pos + 4],
            record[pos + 5],
            record[pos + 6],
            record[pos + 7],
        ]) as usize;
        if attr_len < 16 || pos.checked_add(attr_len).is_none_or(|end| end > record.len()) {
            return true;
        }
        // $ATTRIBUTE_LIST (0x20) may reference extension records with $EFS;
        // $LOGGED_UTILITY_STREAM (0x100) may itself be $EFS.
        if attr_type == 0x20 || attr_type == 0x100 {
            return true;
        }
        if attr_type == 0x10 {
            // $STANDARD_INFORMATION: require resident attribute and check
            // FILE_ATTRIBUTE_ENCRYPTED (0x4000) at value offset 32.
            if record[pos + 8] != 0 || attr_len < 24 {
                return true;
            }
            let val_len = u32::from_le_bytes([
                record[pos + 16],
                record[pos + 17],
                record[pos + 18],
                record[pos + 19],
            ]) as usize;
            let val_off = u16::from_le_bytes([record[pos + 20], record[pos + 21]]) as usize;
            if val_len < 36 || val_off.checked_add(val_len).is_none_or(|end| end > attr_len) {
                return true;
            }
            let flags = u32::from_le_bytes([
                record[pos + val_off + 32],
                record[pos + val_off + 33],
                record[pos + val_off + 34],
                record[pos + val_off + 35],
            ]);
            if (flags & 0x4000) != 0 {
                return true;
            }
        }
        pos += attr_len;
    }
    true
}

fn read_exact_or_eof(reader: &mut impl Read, buf: &mut [u8]) -> IoResult<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

fn scan_mft_stream_for_efs(
    mut reader: impl Read,
    expected_mft_size: u64,
) -> IoResult<Option<(std::collections::HashSet<i64>, i64)>> {
    if expected_mft_size < 512 {
        return Ok(None);
    }
    let mut header = [0_u8; 512];
    if read_exact_or_eof(&mut reader, &mut header)? < 512 || &header[0..4] != b"FILE" {
        return Ok(None);
    }
    let record_size = u32::from_le_bytes([header[28], header[29], header[30], header[31]]) as usize;
    if !(512..=4096).contains(&record_size)
        || !record_size.is_power_of_two()
        || !expected_mft_size.is_multiple_of(record_size as u64)
    {
        return Ok(None);
    }
    let mut record = vec![0_u8; record_size];
    record[..512].copy_from_slice(&header);
    if record_size > 512 && read_exact_or_eof(&mut reader, &mut record[512..])? < record_size - 512 {
        return Ok(None);
    }
    let mut suspect = std::collections::HashSet::new();
    let mut index: i64 = 0;
    let mut total_read = record_size as u64;
    if mft_record_may_have_efs(&mut record) {
        suspect.insert(index);
    }
    index += 1;
    loop {
        let got = read_exact_or_eof(&mut reader, &mut record)?;
        if got == 0 {
            break;
        }
        if got != record_size {
            return Ok(None);
        }
        total_read = total_read.saturating_add(record_size as u64);
        if total_read > expected_mft_size {
            return Ok(None);
        }
        if mft_record_may_have_efs(&mut record) {
            suspect.insert(index);
        }
        index += 1;
    }
    if total_read != expected_mft_size {
        return Ok(None);
    }
    Ok(Some((suspect, index)))
}

fn prefilter_ntfs_efs_via_mft(
    connection: &mut Connection,
    segments: &[PathBuf],
    image_type: Option<&str>,
    direct_reader: Option<&crate::direct_image::DirectImageCache>,
    icat_program: &OsStr,
    timeout: Duration,
    runner: &dyn TskCommandRunner,
) -> AppResult<()> {
    let mft_rows: Vec<(i64, i64, u64, u64, u64)> = {
        let mut statement = connection.prepare(
            "SELECT fs.obj_id, mft.attr_id, mft.size, fs.img_offset,
                    COALESCE(NULLIF(img.ssize,0),512)
               FROM tsk_fs_info fs
               JOIN tsk_files mft ON mft.fs_obj_id=fs.obj_id
                AND mft.meta_addr=0 AND mft.type=0 AND mft.attr_type=128
                AND mft.attr_id>=0 AND mft.size>=512
               JOIN tsk_image_info img ON img.obj_id=mft.data_source_obj_id
              WHERE fs.fs_type=1
                AND EXISTS(
                    SELECT 1 FROM tsk_files data
                     WHERE data.fs_obj_id=fs.obj_id
                       AND data.type=0 AND data.attr_type=128 AND data.obj_id>0
                       AND data.meta_addr>=0 AND data.attr_id>=0
                       AND data.size>0 AND COALESCE(data.has_layout,0)=0
                       AND COALESCE(data.meta_type,0)=1 AND COALESCE(data.dir_type,0)<>3
                       AND (COALESCE(data.dir_flags,0)&3)=1
                       AND (COALESCE(data.meta_flags,0)&3)=1
                       AND NOT EXISTS(SELECT 1 FROM tsk_files efs
                           WHERE efs.fs_obj_id=data.fs_obj_id AND efs.meta_addr=data.meta_addr
                             AND efs.type=0 AND efs.attr_type=256)
                       AND NOT EXISTS(SELECT 1 FROM martyrdom_ntfs_efs_scans scan
                           WHERE scan.fs_obj_id=data.fs_obj_id AND scan.meta_addr=data.meta_addr)
                )
              GROUP BY fs.obj_id
              ORDER BY fs.obj_id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (fs_id, attr_id, size, offset, sector) = row?;
            let Ok(size) = u64::try_from(size) else {
                continue;
            };
            let Ok(offset) = u64::try_from(offset) else {
                continue;
            };
            let sector = u64::try_from(sector)
                .ok()
                .filter(|v| *v > 0)
                .unwrap_or(DEFAULT_SECTOR_SIZE);
            if offset % sector == 0 {
                out.push((fs_id, attr_id, size, offset, sector));
            }
        }
        out
    };

    for (fs_obj_id, attr_id, mft_size, fs_offset, sector_size) in mft_rows {
        let native_scan = direct_reader
            .and_then(|cache| cache.scan_mft_efs_candidates(segments, image_type, fs_offset));
        let Some((suspect, total_records)) = native_scan.or_else(|| {
            let invocation = TskInvocation {
                segments: segments.to_vec(),
                image_type: image_type.map(str::to_owned),
                sector_size,
                filesystem_offset_sectors: fs_offset / sector_size,
                address: format!("0-128-{attr_id}"),
                stream_name: Some(String::new()),
                slack: false,
                recover_deleted: false,
                output_prefix_bytes: 0,
            };
            runner.scan_mft_efs_candidates(
                icat_program,
                &invocation,
                mft_size,
                timeout.max(MFT_EFS_PREFILTER_TIMEOUT),
            )
        }) else {
            continue;
        };
        let non_efs_candidates: Vec<(i64, i64, i64)> = {
            let mut statement = connection.prepare(
                "SELECT data.meta_addr, data.attr_id, data.size
                   FROM tsk_files data
                  WHERE data.fs_obj_id=?1
                    AND data.type=0 AND data.attr_type=128 AND data.obj_id>0
                    AND data.meta_addr>=0 AND data.meta_addr<?2 AND data.attr_id>=0
                    AND data.size>0 AND COALESCE(data.has_layout,0)=0
                    AND COALESCE(data.meta_type,0)=1 AND COALESCE(data.dir_type,0)<>3
                    AND (COALESCE(data.dir_flags,0)&3)=1
                    AND (COALESCE(data.meta_flags,0)&3)=1
                    AND NOT EXISTS(SELECT 1 FROM tsk_files efs
                        WHERE efs.fs_obj_id=data.fs_obj_id AND efs.meta_addr=data.meta_addr
                          AND efs.type=0 AND efs.attr_type=256)
                    AND NOT EXISTS(SELECT 1 FROM martyrdom_ntfs_efs_scans scan
                        WHERE scan.fs_obj_id=data.fs_obj_id AND scan.meta_addr=data.meta_addr)
                  GROUP BY data.meta_addr",
            )?;
            let rows = statement.query_map(params![fs_obj_id, total_records], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?))
            })?;
            let mut out = Vec::new();
            for row in rows {
                let (meta_addr, data_attr_id, data_size) = row?;
                if !suspect.contains(&meta_addr) {
                    out.push((meta_addr, data_attr_id, data_size));
                }
            }
            out
        };
        if !non_efs_candidates.is_empty() {
            let transaction = connection.transaction()?;
            {
                let mut insert = transaction.prepare(
                    "INSERT OR IGNORE INTO martyrdom_ntfs_efs_scans(fs_obj_id,meta_addr,data_attr_id,data_size) VALUES(?,?,?,?)",
                )?;
                for (meta_addr, data_attr_id, data_size) in non_efs_candidates {
                    insert.execute(params![fs_obj_id, meta_addr, data_attr_id, data_size])?;
                }
            }
            transaction.commit()?;
        }
    }
    Ok(())
}

fn discover_ntfs_efs_streams(
    catalog_path: &Path,
    segments: &[PathBuf],
    image_type: Option<&str>,
    direct_reader: Option<&crate::direct_image::DirectImageCache>,
    icat_program: &OsStr,
    istat_program: &OsStr,
    timeout: Duration,
    runner: &dyn TskCommandRunner,
) -> AppResult<()> {
    let mut connection = Connection::open(catalog_path)?;
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS martyrdom_ntfs_efs_streams(
            fs_obj_id INTEGER NOT NULL,
            meta_addr INTEGER NOT NULL,
            data_attr_id INTEGER NOT NULL,
            efs_attr_id INTEGER NOT NULL,
            efs_size INTEGER NOT NULL CHECK(efs_size > 0),
            PRIMARY KEY(fs_obj_id,meta_addr)
         );
         CREATE TABLE IF NOT EXISTS martyrdom_ntfs_efs_scans(
            fs_obj_id INTEGER NOT NULL,
            meta_addr INTEGER NOT NULL,
            data_attr_id INTEGER NOT NULL,
            data_size INTEGER NOT NULL,
            PRIMARY KEY(fs_obj_id,meta_addr)
         );",
    )?;
    prefilter_ntfs_efs_via_mft(
        &mut connection,
        segments,
        image_type,
        direct_reader,
        icat_program,
        timeout,
        runner,
    )?;
    loop {
        let candidates = {
            let mut statement = connection.prepare(
                "SELECT data.fs_obj_id,data.meta_addr,data.attr_id,data.size,fs.img_offset,
                        COALESCE(NULLIF(img.ssize,0),512)
                   FROM tsk_files data
                   JOIN tsk_fs_info fs ON fs.obj_id=data.fs_obj_id AND fs.fs_type=1
                   JOIN tsk_image_info img ON img.obj_id=data.data_source_obj_id
                  WHERE data.type=0 AND data.attr_type=128 AND data.obj_id>0
                    AND data.fs_obj_id>0 AND data.meta_addr>=0 AND data.attr_id>=0
                    AND data.size>0 AND COALESCE(data.has_layout,0)=0
                    AND COALESCE(data.meta_type,0)=1 AND COALESCE(data.dir_type,0)<>3
                    AND (COALESCE(data.dir_flags,0)&3)=1
                    AND (COALESCE(data.meta_flags,0)&3)=1
                    AND NOT EXISTS(SELECT 1 FROM tsk_files efs
                        WHERE efs.fs_obj_id=data.fs_obj_id AND efs.meta_addr=data.meta_addr
                          AND efs.type=0 AND efs.attr_type=256)
                    AND NOT EXISTS(SELECT 1 FROM martyrdom_ntfs_efs_scans scan
                        WHERE scan.fs_obj_id=data.fs_obj_id AND scan.meta_addr=data.meta_addr)
                  GROUP BY data.fs_obj_id,data.meta_addr
                  ORDER BY data.fs_obj_id,data.meta_addr
                  LIMIT ?",
            )?;
            let rows = statement.query_map(params![EFS_DISCOVERY_CHUNK_SIZE], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })?;
            let mut candidates = Vec::new();
            for row in rows {
                let (fs, meta, attr, size, offset, sector) = row?;
                candidates.push(EfsDiscoveryCandidate {
                    filesystem_object_id: fs,
                    metadata_address: meta,
                    data_attribute_id: attr,
                    data_size: u64::try_from(size).map_err(|_| {
                        AppError::Conflict("NTFS data attribute has a negative size".into())
                    })?,
                    filesystem_offset_bytes: u64::try_from(offset).map_err(|_| {
                        AppError::Conflict("NTFS filesystem has a negative image offset".into())
                    })?,
                    sector_size: u64::try_from(sector)
                        .ok()
                        .filter(|value| *value > 0)
                        .unwrap_or(DEFAULT_SECTOR_SIZE),
                });
            }
            candidates
        };
        if candidates.is_empty() {
            break;
        }
        for candidate in candidates {
            if candidate.filesystem_offset_bytes % candidate.sector_size != 0 {
                return Err(AppError::Conflict(
                    "NTFS filesystem offset is not sector aligned".into(),
                ));
            }
            let parsed = if let Some(cache) = direct_reader
                && let Ok(meta_u64) = u64::try_from(candidate.metadata_address)
                && let Some((data_attr_id, data_size, efs_info)) = cache.inspect_ntfs_efs_record(
                    segments,
                    image_type,
                    candidate.filesystem_offset_bytes,
                    meta_u64,
                )
            {
                ParsedEfsIstat {
                    data_attribute_id: data_attr_id,
                    data_size,
                    efs_attribute_id: efs_info.map(|(id, _)| id),
                    efs_size: efs_info.map(|(_, sz)| sz),
                }
            } else {
                let output = runner.inspect_file(
                    istat_program,
                    &TskMetadataInvocation {
                        segments: segments.to_vec(),
                        sector_size: candidate.sector_size,
                        filesystem_offset_sectors: candidate.filesystem_offset_bytes
                            / candidate.sector_size,
                        metadata_address: candidate.metadata_address,
                    },
                    timeout,
                )?;
                parse_efs_istat(&output, candidate.metadata_address)?
            };
            if parsed.efs_attribute_id.is_some()
                && (parsed.data_attribute_id != candidate.data_attribute_id
                    || parsed.data_size != candidate.data_size)
            {
                return Err(AppError::Conflict(
                    "istat data attribute no longer matches the TSK catalog".into(),
                ));
            }
            let transaction = connection.transaction()?;
            transaction.execute(
                "INSERT INTO martyrdom_ntfs_efs_scans(fs_obj_id,meta_addr,data_attr_id,data_size) VALUES(?,?,?,?)",
                params![candidate.filesystem_object_id,candidate.metadata_address,candidate.data_attribute_id,i64::try_from(candidate.data_size).map_err(|_| AppError::Conflict("NTFS data size exceeds catalog range".into()))?],
            )?;
            if let (Some(attribute_id), Some(size)) = (parsed.efs_attribute_id, parsed.efs_size) {
                transaction.execute(
                    "INSERT INTO martyrdom_ntfs_efs_streams(fs_obj_id,meta_addr,data_attr_id,efs_attr_id,efs_size) VALUES(?,?,?,?,?)",
                    params![candidate.filesystem_object_id,candidate.metadata_address,candidate.data_attribute_id,attribute_id,i64::try_from(size).map_err(|_| AppError::Conflict("EFS metadata size exceeds catalog range".into()))?],
                )?;
            }
            transaction.commit()?;
        }
    }
    Ok(())
}

fn parse_efs_istat(output: &[u8], expected_metadata_address: i64) -> AppResult<ParsedEfsIstat> {
    let text = std::str::from_utf8(output)
        .map_err(|_| AppError::Conflict("istat returned non-UTF-8 metadata".into()))?;
    let entry = text
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("Entry:")
                .and_then(|rest| rest.split_whitespace().next())
        })
        .and_then(|value| value.parse::<i64>().ok());
    if entry != Some(expected_metadata_address)
        || !text.lines().any(|line| line.trim() == "Allocated File")
    {
        return Err(AppError::Conflict(
            "istat did not return the expected allocated NTFS record".into(),
        ));
    }
    let mut data = Vec::new();
    let mut efs = Vec::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("Type: "))
    {
        let Some(open) = line.find('(') else { continue };
        let Some(close_rel) = line[open + 1..].find(')') else {
            continue;
        };
        let close = open + 1 + close_rel;
        let mut identity = line[open + 1..close].split('-');
        let attribute_type = identity.next().and_then(|value| value.parse::<i64>().ok());
        let attribute_id = identity.next().and_then(|value| value.parse::<i64>().ok());
        if identity.next().is_some() || attribute_type.is_none() || attribute_id.is_none() {
            return Err(AppError::Conflict(
                "istat returned a malformed NTFS attribute identity".into(),
            ));
        }
        let suffix = &line[close + 1..];
        let name = suffix
            .strip_prefix("   Name: ")
            .and_then(|value| value.split("   ").next())
            .unwrap_or("");
        let size = suffix
            .split_once("   size: ")
            .and_then(|(_, value)| value.split_whitespace().next())
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| {
                AppError::Conflict("istat returned an NTFS attribute without a valid size".into())
            })?;
        match attribute_type.unwrap() {
            128 => data.push((attribute_id.unwrap(), name.to_owned(), size)),
            256 => efs.push((attribute_id.unwrap(), name.to_owned(), size)),
            _ => {}
        }
    }
    // Most allocated NTFS records are not EFS records. A named or otherwise
    // non-canonical `$DATA` layout without `$EFS` is safely remembered as
    // scanned and skipped; it must not prevent discovery of later records.
    // Once a record claims `$EFS`, however, its complete attribute pairing is
    // security-sensitive and every ambiguity remains fail-closed.
    if efs.is_empty() {
        return Ok(ParsedEfsIstat {
            data_attribute_id: 0,
            data_size: 0,
            efs_attribute_id: None,
            efs_size: None,
        });
    }
    if data.len() != 1 || data[0].1 != "N/A" || data[0].2 == 0 {
        return Err(AppError::Conflict(
            "istat returned ambiguous or named NTFS data attributes for an EFS record".into(),
        ));
    }
    if efs.len() > 1
        || efs
            .first()
            .is_some_and(|attribute| attribute.1 != "$EFS" || attribute.2 == 0)
    {
        return Err(AppError::Conflict(
            "istat returned ambiguous or invalid EFS metadata attributes".into(),
        ));
    }
    Ok(ParsedEfsIstat {
        data_attribute_id: data[0].0,
        data_size: data[0].2,
        efs_attribute_id: efs.first().map(|attribute| attribute.0),
        efs_size: efs.first().map(|attribute| attribute.2),
    })
}

#[derive(Debug)]
struct EfsCatalogRow {
    object_id: i64,
    filesystem_object_id: i64,
    metadata_address: i64,
    attribute_type: i64,
    attribute_id: i64,
    database_type: i64,
    has_layout: i64,
    directory_type: i64,
    metadata_type: i64,
    directory_flags: i64,
    metadata_flags: i64,
    size: i64,
    name: String,
    parent_path: String,
    discovered: bool,
}

fn load_verified_efs_groups(
    catalog_path: &Path,
    source_id: &str,
    maximum_files: usize,
    maximum_file_bytes: u64,
    maximum_total_bytes: u64,
) -> AppResult<Vec<EfsImageGroup>> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let mut statement = connection.prepare(
        "SELECT obj_id,fs_obj_id,meta_addr,attr_type,attr_id,type,COALESCE(has_layout,0),
                COALESCE(dir_type,0),COALESCE(meta_type,0),COALESCE(dir_flags,0),
                COALESCE(meta_flags,0),COALESCE(size,0),name,COALESCE(parent_path,'')
           FROM tsk_files
          WHERE fs_obj_id IS NOT NULL AND meta_addr IS NOT NULL
            AND type=0 AND attr_type IN (128,256)
          ORDER BY fs_obj_id,meta_addr,attr_type,attr_id,obj_id",
    )?;
    let rows = statement.query_map([], |row| {
        Ok(EfsCatalogRow {
            object_id: row.get(0)?,
            filesystem_object_id: row.get(1)?,
            metadata_address: row.get(2)?,
            attribute_type: row.get(3)?,
            attribute_id: row.get(4)?,
            database_type: row.get(5)?,
            has_layout: row.get(6)?,
            directory_type: row.get(7)?,
            metadata_type: row.get(8)?,
            directory_flags: row.get(9)?,
            metadata_flags: row.get(10)?,
            size: row.get(11)?,
            name: row.get(12)?,
            parent_path: row.get(13)?,
            discovered: false,
        })
    })?;
    let mut records: HashMap<(i64, i64), Vec<EfsCatalogRow>> = HashMap::new();
    for row in rows {
        let row = row?;
        if (!row.discovered && row.object_id <= 0)
            || row.filesystem_object_id <= 0
            || row.metadata_address < 0
            || row.attribute_id < 0
        {
            return Err(AppError::Conflict(
                "EFS catalog contains a negative or invalid object identifier".into(),
            ));
        }
        records
            .entry((row.filesystem_object_id, row.metadata_address))
            .or_default()
            .push(row);
    }
    let table_exists = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='martyrdom_ntfs_efs_streams')",
        [],
        |row| row.get::<_, bool>(0),
    )?;
    if table_exists {
        let mut statement = connection.prepare(
            "SELECT stream.fs_obj_id,stream.meta_addr,stream.efs_attr_id,stream.efs_size,
                    data.data_source_obj_id,COALESCE(data.has_layout,0),
                    COALESCE(data.dir_type,0),COALESCE(data.meta_type,0),
                    COALESCE(data.dir_flags,0),COALESCE(data.meta_flags,0),
                    data.name,COALESCE(data.parent_path,'')
               FROM martyrdom_ntfs_efs_streams stream
               JOIN tsk_files data ON data.fs_obj_id=stream.fs_obj_id
                    AND data.meta_addr=stream.meta_addr AND data.type=0
                    AND data.attr_type=128 AND data.attr_id=stream.data_attr_id
              ORDER BY stream.fs_obj_id,stream.meta_addr",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(EfsCatalogRow {
                object_id: 0,
                filesystem_object_id: row.get(0)?,
                metadata_address: row.get(1)?,
                attribute_type: 256,
                attribute_id: row.get(2)?,
                database_type: 0,
                size: row.get(3)?,
                has_layout: row.get(5)?,
                directory_type: row.get(6)?,
                metadata_type: row.get(7)?,
                directory_flags: row.get(8)?,
                metadata_flags: row.get(9)?,
                name: format!("{}:$EFS", row.get::<_, String>(10)?),
                parent_path: row.get(11)?,
                discovered: true,
            })
        })?;
        for row in rows {
            let row = row?;
            records
                .entry((row.filesystem_object_id, row.metadata_address))
                .or_default()
                .push(row);
        }
    }

    let mut groups = Vec::new();
    let mut names = HashSet::new();
    let mut total = 0u64;
    for ((_filesystem, _metadata), rows) in records {
        if !rows.iter().any(|row| row.attribute_type == 256) {
            continue;
        }
        // Any competing `$DATA` or logged-utility row makes the record
        // ambiguous. This also rejects alternate streams without guessing
        // which attr_id is unnamed.
        let data = rows
            .iter()
            .filter(|row| row.attribute_type == 128)
            .collect::<Vec<_>>();
        let efs = rows
            .iter()
            .filter(|row| row.attribute_type == 256)
            .collect::<Vec<_>>();
        if data.len() != 1 || efs.len() != 1 {
            return Err(AppError::Conflict(
                "EFS record has ambiguous data or metadata attributes".into(),
            ));
        }
        let data = data[0];
        let efs = efs[0];
        for row in [data, efs] {
            if row.database_type != 0
                || row.has_layout != 0
                || row.metadata_type != 1
                || row.directory_type == 3
                || row.directory_flags & 3 != 1
                || row.metadata_flags & 3 != 1
            {
                return Err(AppError::Conflict(
                    "EFS record is deleted, virtual, non-regular, or unallocated".into(),
                ));
            }
        }
        let data_parent = data.parent_path.replace('\\', "/");
        let efs_parent = efs.parent_path.replace('\\', "/");
        let inline_stream_name = format!("{}:$EFS", data.name);
        let nested_stream_parent = format!("{}/{}/", data_parent.trim_end_matches('/'), data.name);
        let exact_efs_path = (efs_parent == data_parent
            && (efs.name == data.name || efs.name == inline_stream_name))
            || (efs.name == "$EFS" && efs_parent == nested_stream_parent);
        if !exact_efs_path {
            return Err(AppError::Conflict(
                "EFS attributes do not have one exact same-record path".into(),
            ));
        }
        if data.name.is_empty()
            || data.name == "."
            || data.name == ".."
            || data.name.contains(['/', ':', '\0', '\\'])
        {
            return Err(AppError::Conflict(
                "EFS catalog contains an unsafe filename".into(),
            ));
        }
        let logical_size = u64::try_from(data.size)
            .ok()
            .filter(|size| *size > 0)
            .ok_or_else(|| AppError::Conflict("EFS data has an invalid logical size".into()))?;
        let efs_size = u64::try_from(efs.size)
            .ok()
            .filter(|size| *size > 0)
            .ok_or_else(|| AppError::Conflict("EFS metadata has an invalid size".into()))?;
        let ciphertext_size = logical_size
            .checked_add(EFS_CIPHERTEXT_SECTOR_BYTES - 1)
            .map(|size| size / EFS_CIPHERTEXT_SECTOR_BYTES * EFS_CIPHERTEXT_SECTOR_BYTES)
            .ok_or_else(|| AppError::Conflict("EFS ciphertext size overflow".into()))?;
        if ciphertext_size > maximum_file_bytes || efs_size > maximum_file_bytes {
            continue;
        }
        let item_bytes = ciphertext_size
            .checked_add(efs_size)
            .ok_or_else(|| AppError::Conflict("EFS staged size overflow".into()))?;
        total = total
            .checked_add(item_bytes)
            .ok_or_else(|| AppError::Conflict("EFS aggregate size overflow".into()))?;
        if total > maximum_total_bytes {
            return Err(AppError::Conflict(format!(
                "EFS inputs exceed the {maximum_total_bytes}-byte aggregate limit"
            )));
        }
        let parent = data_parent;
        let collision_key = (
            data.filesystem_object_id,
            parent.to_lowercase(),
            data.name.to_lowercase(),
        );
        if !names.insert(collision_key) {
            return Err(AppError::Conflict(
                "EFS catalog contains case-colliding file paths".into(),
            ));
        }
        let source_path = if parent.is_empty() || parent == "/" {
            format!("/{}", data.name)
        } else {
            format!("{}/{}", parent.trim_end_matches('/'), data.name)
        };
        groups.push(EfsImageGroup {
            data_file_id: format!("{source_id}:tsk:{}", data.object_id),
            efs_file_id: if efs.discovered {
                ntfs_efs_stream_file_id(
                    source_id,
                    efs.filesystem_object_id,
                    efs.metadata_address,
                    efs.attribute_id,
                )
            } else {
                format!("{source_id}:tsk:{}", efs.object_id)
            },
            name: data.name.clone(),
            source_path,
            logical_size,
            ciphertext_size,
            efs_size,
        });
        if groups.len() > maximum_files {
            return Err(AppError::Conflict(format!(
                "EFS inputs exceed the {maximum_files}-file limit"
            )));
        }
    }
    groups.sort_by(|left, right| {
        left.source_path
            .cmp(&right.source_path)
            .then_with(|| left.data_file_id.cmp(&right.data_file_id))
    });
    Ok(groups)
}

/// O(1)/O(log N) single-record re-verification for `extract_ntfs_efs_group`.
/// Looks up `(fs_obj_id, meta_addr)` from `data_file_id` via primary key and
/// verifies only that record's `$DATA` and `$EFS` attributes via the indexed
/// `(fs_obj_id, meta_addr, ...)` lookup instead of scanning the entire catalog.
fn verify_single_efs_group(
    connection: &Connection,
    source_id: &str,
    group: &EfsImageGroup,
    maximum_file_bytes: u64,
) -> AppResult<EfsImageGroup> {
    let data_object_id = parse_object_id(source_id, &group.data_file_id)?;
    let mut locator_stmt = connection.prepare_cached(
        "SELECT fs_obj_id, meta_addr FROM tsk_files WHERE obj_id=?1",
    )?;
    let (fs_obj_id, meta_addr): (Option<i64>, Option<i64>) = locator_stmt
        .query_row([data_object_id], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?
        .ok_or_else(|| AppError::NotFound("EFS image file".into()))?;
    let (Some(filesystem_object_id), Some(metadata_address)) = (fs_obj_id, meta_addr) else {
        return Err(AppError::NotFound("EFS image file".into()));
    };
    if filesystem_object_id <= 0 || metadata_address < 0 {
        return Err(AppError::Conflict(
            "EFS catalog contains a negative or invalid object identifier".into(),
        ));
    }

    let mut rows_stmt = connection.prepare_cached(
        "SELECT obj_id,fs_obj_id,meta_addr,attr_type,attr_id,type,COALESCE(has_layout,0),
                COALESCE(dir_type,0),COALESCE(meta_type,0),COALESCE(dir_flags,0),
                COALESCE(meta_flags,0),COALESCE(size,0),name,COALESCE(parent_path,'')
           FROM tsk_files
          WHERE type=0 AND fs_obj_id=?1 AND meta_addr=?2 AND attr_type IN (128,256)
          ORDER BY attr_type,attr_id,obj_id",
    )?;
    let mut rows = rows_stmt
        .query_map(params![filesystem_object_id, metadata_address], |row| {
            Ok(EfsCatalogRow {
                object_id: row.get(0)?,
                filesystem_object_id: row.get(1)?,
                metadata_address: row.get(2)?,
                attribute_type: row.get(3)?,
                attribute_id: row.get(4)?,
                database_type: row.get(5)?,
                has_layout: row.get(6)?,
                directory_type: row.get(7)?,
                metadata_type: row.get(8)?,
                directory_flags: row.get(9)?,
                metadata_flags: row.get(10)?,
                size: row.get(11)?,
                name: row.get(12)?,
                parent_path: row.get(13)?,
                discovered: false,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let table_exists = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='martyrdom_ntfs_efs_streams')",
        [],
        |row| row.get::<_, bool>(0),
    )?;
    if table_exists {
        let mut disc_stmt = connection.prepare_cached(
            "SELECT stream.fs_obj_id,stream.meta_addr,stream.efs_attr_id,stream.efs_size,
                    data.data_source_obj_id,COALESCE(data.has_layout,0),
                    COALESCE(data.dir_type,0),COALESCE(data.meta_type,0),
                    COALESCE(data.dir_flags,0),COALESCE(data.meta_flags,0),
                    data.name,COALESCE(data.parent_path,'')
               FROM martyrdom_ntfs_efs_streams stream
               JOIN tsk_files data ON data.fs_obj_id=stream.fs_obj_id
                    AND data.meta_addr=stream.meta_addr AND data.type=0
                    AND data.attr_type=128 AND data.attr_id=stream.data_attr_id
              WHERE stream.fs_obj_id=?1 AND stream.meta_addr=?2",
        )?;
        for item in disc_stmt.query_map(params![filesystem_object_id, metadata_address], |row| {
            Ok(EfsCatalogRow {
                object_id: 0,
                filesystem_object_id: row.get(0)?,
                metadata_address: row.get(1)?,
                attribute_type: 256,
                attribute_id: row.get(2)?,
                database_type: 0,
                size: row.get(3)?,
                has_layout: row.get(5)?,
                directory_type: row.get(6)?,
                metadata_type: row.get(7)?,
                directory_flags: row.get(8)?,
                metadata_flags: row.get(9)?,
                name: format!("{}:$EFS", row.get::<_, String>(10)?),
                parent_path: row.get(11)?,
                discovered: true,
            })
        })? {
            rows.push(item?);
        }
    }

    for row in &rows {
        if (!row.discovered && row.object_id <= 0)
            || row.filesystem_object_id <= 0
            || row.metadata_address < 0
            || row.attribute_id < 0
        {
            return Err(AppError::Conflict(
                "EFS catalog contains a negative or invalid object identifier".into(),
            ));
        }
    }
    if !rows.iter().any(|row| row.attribute_type == 256) {
        return Err(AppError::NotFound("EFS image file".into()));
    }
    let data = rows
        .iter()
        .filter(|row| row.attribute_type == 128)
        .collect::<Vec<_>>();
    let efs = rows
        .iter()
        .filter(|row| row.attribute_type == 256)
        .collect::<Vec<_>>();
    if data.len() != 1 || efs.len() != 1 {
        return Err(AppError::Conflict(
            "EFS record has ambiguous data or metadata attributes".into(),
        ));
    }
    let data = data[0];
    let efs = efs[0];
    for row in [data, efs] {
        if row.database_type != 0
            || row.has_layout != 0
            || row.metadata_type != 1
            || row.directory_type == 3
            || row.directory_flags & 3 != 1
            || row.metadata_flags & 3 != 1
        {
            return Err(AppError::Conflict(
                "EFS record is deleted, virtual, non-regular, or unallocated".into(),
            ));
        }
    }
    let data_parent = data.parent_path.replace('\\', "/");
    let efs_parent = efs.parent_path.replace('\\', "/");
    let inline_stream_name = format!("{}:$EFS", data.name);
    let nested_stream_parent = format!("{}/{}/", data_parent.trim_end_matches('/'), data.name);
    let exact_efs_path = (efs_parent == data_parent
        && (efs.name == data.name || efs.name == inline_stream_name))
        || (efs.name == "$EFS" && efs_parent == nested_stream_parent);
    if !exact_efs_path {
        return Err(AppError::Conflict(
            "EFS attributes do not have one exact same-record path".into(),
        ));
    }
    if data.name.is_empty()
        || data.name == "."
        || data.name == ".."
        || data.name.contains(['/', ':', '\0', '\\'])
    {
        return Err(AppError::Conflict(
            "EFS catalog contains an unsafe filename".into(),
        ));
    }
    let logical_size = u64::try_from(data.size)
        .ok()
        .filter(|size| *size > 0)
        .ok_or_else(|| AppError::Conflict("EFS data has an invalid logical size".into()))?;
    let efs_size = u64::try_from(efs.size)
        .ok()
        .filter(|size| *size > 0)
        .ok_or_else(|| AppError::Conflict("EFS metadata has an invalid size".into()))?;
    let ciphertext_size = logical_size
        .checked_add(EFS_CIPHERTEXT_SECTOR_BYTES - 1)
        .map(|size| size / EFS_CIPHERTEXT_SECTOR_BYTES * EFS_CIPHERTEXT_SECTOR_BYTES)
        .ok_or_else(|| AppError::Conflict("EFS ciphertext size overflow".into()))?;
    if ciphertext_size > maximum_file_bytes || efs_size > maximum_file_bytes {
        return Err(AppError::NotFound("EFS image file".into()));
    }
    let source_path = if data_parent.is_empty() || data_parent == "/" {
        format!("/{}", data.name)
    } else {
        format!("{}/{}", data_parent.trim_end_matches('/'), data.name)
    };
    Ok(EfsImageGroup {
        data_file_id: format!("{source_id}:tsk:{}", data.object_id),
        efs_file_id: if efs.discovered {
            ntfs_efs_stream_file_id(
                source_id,
                efs.filesystem_object_id,
                efs.metadata_address,
                efs.attribute_id,
            )
        } else {
            format!("{source_id}:tsk:{}", efs.object_id)
        },
        name: data.name.clone(),
        source_path,
        logical_size,
        ciphertext_size,
        efs_size,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ImageLocator {
    Catalog(i64),
    NtfsStream {
        filesystem_object_id: i64,
        metadata_address: i64,
        attribute_type: i64,
        attribute_id: i64,
    },
    EfsStream {
        filesystem_object_id: i64,
        metadata_address: i64,
        attribute_id: i64,
    },
}

fn ntfs_efs_stream_file_id(
    source_id: &str,
    filesystem_object_id: i64,
    metadata_address: i64,
    attribute_id: i64,
) -> String {
    format!("{source_id}:ntfs-efs:{filesystem_object_id}:{metadata_address}:{attribute_id}")
}

fn ntfs_stream_file_id(
    source_id: &str,
    filesystem_object_id: i64,
    metadata_address: i64,
    attribute_type: i64,
    attribute_id: i64,
) -> String {
    format!(
        "{source_id}:ntfs-usn:{filesystem_object_id}:{metadata_address}:{attribute_type}:{attribute_id}"
    )
}

fn parse_image_locator(source_id: &str, file_id: &str) -> AppResult<ImageLocator> {
    let catalog_prefix = format!("{source_id}:tsk:");
    if let Some(value) = file_id.strip_prefix(&catalog_prefix) {
        let object_id = value
            .parse::<i64>()
            .ok()
            .filter(|value| *value > 0)
            .ok_or_else(|| {
                AppError::BadRequest("invalid image catalog object identifier".into())
            })?;
        if object_id.to_string() != value {
            return Err(AppError::BadRequest(
                "non-canonical image catalog object identifier".into(),
            ));
        }
        return Ok(ImageLocator::Catalog(object_id));
    }

    let efs_prefix = format!("{source_id}:ntfs-efs:");
    if let Some(value) = file_id.strip_prefix(&efs_prefix) {
        let parts = value.split(':').collect::<Vec<_>>();
        if parts.len() != 3 {
            return Err(AppError::BadRequest(
                "invalid NTFS EFS stream catalog identifier".into(),
            ));
        }
        let filesystem_object_id = parse_locator_integer(parts[0], true)?;
        let metadata_address = parse_locator_integer(parts[1], false)?;
        let attribute_id = parse_locator_integer(parts[2], false)?;
        if ntfs_efs_stream_file_id(
            source_id,
            filesystem_object_id,
            metadata_address,
            attribute_id,
        ) != file_id
        {
            return Err(AppError::BadRequest(
                "non-canonical NTFS EFS stream catalog identifier".into(),
            ));
        }
        return Ok(ImageLocator::EfsStream {
            filesystem_object_id,
            metadata_address,
            attribute_id,
        });
    }

    let stream_prefix = format!("{source_id}:ntfs-usn:");
    let value = file_id
        .strip_prefix(&stream_prefix)
        .ok_or_else(|| AppError::BadRequest("file is not backed by this image catalog".into()))?;
    let parts = value.split(':').collect::<Vec<_>>();
    if parts.len() != 4 {
        return Err(AppError::BadRequest(
            "invalid NTFS USN stream catalog identifier".into(),
        ));
    }
    let filesystem_object_id = parse_locator_integer(parts[0], true)?;
    let metadata_address = parse_locator_integer(parts[1], false)?;
    let attribute_type = parse_locator_integer(parts[2], true)?;
    let attribute_id = parse_locator_integer(parts[3], false)?;
    let locator = ImageLocator::NtfsStream {
        filesystem_object_id,
        metadata_address,
        attribute_type,
        attribute_id,
    };
    if ntfs_stream_file_id(
        source_id,
        filesystem_object_id,
        metadata_address,
        attribute_type,
        attribute_id,
    ) != file_id
    {
        return Err(AppError::BadRequest(
            "non-canonical NTFS USN stream catalog identifier".into(),
        ));
    }
    Ok(locator)
}

fn parse_locator_integer(value: &str, positive: bool) -> AppResult<i64> {
    let parsed = value
        .parse::<i64>()
        .ok()
        .filter(|parsed| if positive { *parsed > 0 } else { *parsed >= 0 })
        .ok_or_else(|| AppError::BadRequest("invalid NTFS USN stream locator".into()))?;
    if parsed.to_string() != value {
        return Err(AppError::BadRequest(
            "non-canonical NTFS USN stream locator".into(),
        ));
    }
    Ok(parsed)
}

fn parse_object_id(source_id: &str, file_id: &str) -> AppResult<i64> {
    match parse_image_locator(source_id, file_id)? {
        ImageLocator::Catalog(object_id) => Ok(object_id),
        ImageLocator::NtfsStream { .. } | ImageLocator::EfsStream { .. } => {
            Err(AppError::BadRequest(
                "named NTFS streams do not have ordinary catalog companion objects".into(),
            ))
        }
    }
}

fn load_locator_invocation_with_connection(
    connection: &Connection,
    locator: &ImageLocator,
    expected_size: u64,
) -> AppResult<TskInvocation> {
    match locator {
        ImageLocator::Catalog(object_id) => {
            load_catalog_invocation_with_connection(connection, *object_id, expected_size, false)
        }
        ImageLocator::NtfsStream {
            filesystem_object_id,
            metadata_address,
            attribute_type,
            attribute_id,
        } => load_ntfs_stream_invocation_with_connection(
            connection,
            *filesystem_object_id,
            *metadata_address,
            *attribute_type,
            *attribute_id,
            expected_size,
        ),
        ImageLocator::EfsStream {
            filesystem_object_id,
            metadata_address,
            attribute_id,
        } => load_ntfs_efs_stream_invocation_with_connection(
            connection,
            *filesystem_object_id,
            *metadata_address,
            *attribute_id,
            expected_size,
        ),
    }
}

fn load_ntfs_efs_stream_invocation_with_connection(
    connection: &Connection,
    filesystem_object_id: i64,
    metadata_address: i64,
    attribute_id: i64,
    expected_size: u64,
) -> AppResult<TskInvocation> {
    let mut statement = connection.prepare_cached(
        "SELECT stream.efs_size,fs.img_offset,COALESCE(NULLIF(img.ssize,0),512)
           FROM martyrdom_ntfs_efs_streams stream
           JOIN tsk_fs_info fs ON fs.obj_id=stream.fs_obj_id
           JOIN tsk_files data ON data.fs_obj_id=stream.fs_obj_id AND data.meta_addr=stream.meta_addr
                AND data.type=0 AND data.attr_type=128 AND data.attr_id=stream.data_attr_id
           JOIN tsk_image_info img ON img.obj_id=data.data_source_obj_id
          WHERE stream.fs_obj_id=? AND stream.meta_addr=? AND stream.efs_attr_id=?",
    )?;
    let record = statement
        .query_row(
            params![filesystem_object_id, metadata_address, attribute_id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("NTFS EFS stream catalog entry".into()))?;
    let size = u64::try_from(record.0)
        .map_err(|_| AppError::Conflict("EFS stream has a negative size".into()))?;
    if size != expected_size {
        return Err(AppError::Conflict(
            "indexed EFS stream size no longer matches the image catalog".into(),
        ));
    }
    let filesystem_offset = u64::try_from(record.1)
        .map_err(|_| AppError::Conflict("NTFS filesystem has a negative image offset".into()))?;
    let sector_size = u64::try_from(record.2)
        .ok()
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_SECTOR_SIZE);
    if filesystem_offset % sector_size != 0 {
        return Err(AppError::Conflict(
            "NTFS filesystem offset is not sector aligned".into(),
        ));
    }
    Ok(TskInvocation {
        segments: Vec::new(),
        image_type: None,
        sector_size,
        filesystem_offset_sectors: filesystem_offset / sector_size,
        address: format!("{metadata_address}-256-{attribute_id}"),
        stream_name: Some("$EFS".into()),
        slack: false,
        recover_deleted: false,
        output_prefix_bytes: 0,
    })
}

fn load_ntfs_stream_invocation_with_connection(
    connection: &Connection,
    filesystem_object_id: i64,
    metadata_address: i64,
    attribute_type: i64,
    attribute_id: i64,
    expected_size: u64,
) -> AppResult<TskInvocation> {
    let mut exists_stmt = connection.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master
         WHERE type='table' AND name='martyrdom_ntfs_usn_streams')",
    )?;
    let table_exists = exists_stmt.query_row([], |row| row.get::<_, bool>(0))?;
    if !table_exists {
        return Err(AppError::NotFound("NTFS USN stream catalog entry".into()));
    }
    let mut statement = connection.prepare_cached(
        "SELECT stream.size,fs.img_offset,COALESCE(NULLIF(img.ssize,0),512),stream.name
         FROM martyrdom_ntfs_usn_streams stream
         JOIN tsk_fs_info fs ON fs.obj_id=stream.fs_obj_id
         JOIN tsk_image_info img ON img.obj_id=(
            SELECT data_source_obj_id FROM tsk_files
             WHERE fs_obj_id=stream.fs_obj_id LIMIT 1
         )
         WHERE stream.fs_obj_id=? AND stream.meta_addr=?
           AND stream.attr_type=? AND stream.attr_id=?",
    )?;
    let record = statement
        .query_row(
            params![
                filesystem_object_id,
                metadata_address,
                attribute_type,
                attribute_id
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| AppError::NotFound("NTFS USN stream catalog entry".into()))?;
    if !record.3.eq_ignore_ascii_case("$UsnJrnl:$J") {
        return Err(AppError::Conflict(
            "named-stream catalog entry is not the NTFS USN journal".into(),
        ));
    }
    let size = u64::try_from(record.0)
        .map_err(|_| AppError::Conflict("NTFS USN stream has a negative size".into()))?;
    if size != expected_size {
        return Err(AppError::Conflict(
            "indexed NTFS USN stream size no longer matches the image catalog".into(),
        ));
    }
    let filesystem_offset = u64::try_from(record.1)
        .map_err(|_| AppError::Conflict("NTFS filesystem has a negative image offset".into()))?;
    let sector_size = u64::try_from(record.2)
        .ok()
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_SECTOR_SIZE);
    if filesystem_offset % sector_size != 0 {
        return Err(AppError::Conflict(format!(
            "filesystem offset {filesystem_offset} is not aligned to the image sector size {sector_size}"
        )));
    }
    Ok(TskInvocation {
        segments: Vec::new(),
        image_type: None,
        sector_size,
        filesystem_offset_sectors: filesystem_offset / sector_size,
        address: format!("{metadata_address}-{attribute_type}-{attribute_id}"),
        stream_name: Some("$J".into()),
        slack: false,
        recover_deleted: false,
        output_prefix_bytes: 0,
    })
}

const LOAD_INVOCATION_SQL: &str = "SELECT f.fs_obj_id, f.attr_type, f.attr_id, f.meta_addr, f.type, \
     COALESCE(f.has_layout,0), COALESCE(f.dir_type,0), COALESCE(f.meta_type,0), \
     COALESCE(f.dir_flags,0), COALESCE(f.meta_flags,0), COALESCE(f.size,0), \
     fs.img_offset, COALESCE(NULLIF(img.ssize,0),512), \
     CASE WHEN f.type=7 THEN \
       (SELECT base.size FROM tsk_files base \
        WHERE base.type=0 AND base.fs_obj_id=f.fs_obj_id \
          AND base.meta_addr=f.meta_addr \
          AND COALESCE(base.attr_type,-1)=COALESCE(f.attr_type,-1) \
          AND COALESCE(base.attr_id,-1)=COALESCE(f.attr_id,-1) \
        ORDER BY base.obj_id LIMIT 1) \
     ELSE NULL END, \
     CAST(COALESCE(f.name,'') AS BLOB) \
     FROM tsk_files f \
     LEFT JOIN tsk_fs_info fs ON fs.obj_id=f.fs_obj_id \
     LEFT JOIN tsk_image_info img ON img.obj_id=f.data_source_obj_id \
     WHERE f.obj_id=?";

#[cfg(test)]
fn load_invocation(
    catalog_path: &Path,
    object_id: i64,
    expected_size: u64,
) -> AppResult<TskInvocation> {
    let connection = Connection::open_with_flags(
        catalog_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    load_catalog_invocation_with_connection(&connection, object_id, expected_size, false)
}

fn load_catalog_invocation_with_connection(
    connection: &Connection,
    object_id: i64,
    expected_size: u64,
    recover_deleted: bool,
) -> AppResult<TskInvocation> {
    // icat addresses an inode, not its generation. Require both name and
    // metadata to be unallocated, and reject competing records (including
    // other generations) in the same snapshot rather than guessing a stream.
    let recovery_sql;
    let sql = if recover_deleted {
        recovery_sql = format!(
            "{LOAD_INVOCATION_SQL}
            AND f.obj_id>0 AND f.fs_obj_id>0 AND img.obj_id>0 AND f.type=0
            AND (f.dir_flags & 3)=2 AND (f.meta_flags & 3)=2
            AND ((f.attr_type IS NULL AND f.attr_id IS NULL)
                 OR (f.attr_type BETWEEN 1 AND 4294967295 AND f.attr_id BETWEEN 0 AND 65535))
            AND f.meta_addr>=0 AND COALESCE(img.ssize,0)>=0
            AND NOT EXISTS (SELECT 1 FROM tsk_files other
                 WHERE other.fs_obj_id=f.fs_obj_id AND other.meta_addr=f.meta_addr
                   AND other.type=0 AND other.obj_id<>f.obj_id)"
        );
        recovery_sql.as_str()
    } else {
        LOAD_INVOCATION_SQL
    };
    let mut statement = connection.prepare_cached(sql)?;
    let record = statement
        .query_row(params![object_id], |row| {
            Ok(CatalogRecord {
                fs_object_id: row.get(0)?,
                attribute_type: row.get(1)?,
                attribute_id: row.get(2)?,
                metadata_address: row.get(3)?,
                database_type: row.get(4)?,
                has_layout: row.get(5)?,
                directory_type: row.get(6)?,
                metadata_type: row.get(7)?,
                directory_flags: row.get(8)?,
                metadata_flags: row.get(9)?,
                size: row.get(10)?,
                filesystem_offset: row.get(11)?,
                sector_size: row.get(12)?,
                base_file_size: row.get(13)?,
                raw_name: row.get(14)?,
            })
        })
        .optional()?
        .ok_or_else(|| {
            if recover_deleted {
                AppError::Conflict(
                    "deleted file is not recoverable: missing, reused or ambiguous inode or stream"
                        .into(),
                )
            } else {
                AppError::NotFound("image catalog file".into())
            }
        })?;
    record.into_invocation(expected_size, recover_deleted)
}

#[derive(Debug)]
struct CatalogRecord {
    fs_object_id: Option<i64>,
    attribute_type: Option<i64>,
    attribute_id: Option<i64>,
    metadata_address: Option<i64>,
    database_type: i64,
    has_layout: i64,
    directory_type: i64,
    metadata_type: i64,
    directory_flags: i64,
    metadata_flags: i64,
    size: i64,
    filesystem_offset: Option<i64>,
    sector_size: i64,
    base_file_size: Option<i64>,
    raw_name: Vec<u8>,
}

fn ntfs_stream_name_from_tsk_name(raw_name: &[u8], slack: bool) -> Option<String> {
    let trimmed = if slack {
        raw_name.strip_suffix(b"-slack").unwrap_or(raw_name)
    } else {
        raw_name
    };
    if let Some(colon) = trimmed.iter().position(|&b| b == b':') {
        std::str::from_utf8(&trimmed[colon + 1..])
            .ok()
            .map(str::to_owned)
    } else {
        Some(String::new())
    }
}

impl CatalogRecord {
    fn into_invocation(
        self,
        expected_size: u64,
        recover_deleted: bool,
    ) -> AppResult<TskInvocation> {
        if !matches!(self.database_type, 0 | 7)
            || self.has_layout != 0
            || self.fs_object_id.is_none()
        {
            return Err(AppError::BadRequest(
                "content preview is not supported for virtual, carved, layout, or derived image objects"
                    .into(),
            ));
        }
        if self.metadata_type != 1 || self.directory_type == 3 {
            return Err(AppError::BadRequest(
                "content is available only for regular filesystem files".into(),
            ));
        }
        if !recover_deleted && (self.directory_flags & 2 != 0 || self.metadata_flags & 2 != 0) {
            return Err(AppError::BadRequest(
                "content preview for unallocated or deleted image files is disabled".into(),
            ));
        }
        let size = u64::try_from(self.size).map_err(|_| {
            AppError::Conflict("image catalog contains a negative file size".into())
        })?;
        if size != expected_size {
            return Err(AppError::Conflict(
                "indexed file size no longer matches the image catalog".into(),
            ));
        }
        let metadata_address = self
            .metadata_address
            .filter(|value| *value >= 0)
            .ok_or_else(|| {
                AppError::BadRequest("image file has no readable inode address".into())
            })?;
        let filesystem_offset = self
            .filesystem_offset
            .and_then(|value| u64::try_from(value).ok())
            .ok_or_else(|| AppError::BadRequest("image file has no filesystem offset".into()))?;
        let sector_size = u64::try_from(self.sector_size)
            .ok()
            .filter(|value| *value > 0)
            .unwrap_or(DEFAULT_SECTOR_SIZE);
        if filesystem_offset % sector_size != 0 {
            return Err(AppError::Conflict(format!(
                "filesystem offset {filesystem_offset} is not aligned to the image sector size {sector_size}"
            )));
        }
        let address = match (self.attribute_type, self.attribute_id) {
            (Some(attribute_type), Some(attribute_id))
                if attribute_type > 0 && attribute_id >= 0 =>
            {
                format!("{metadata_address}-{attribute_type}-{attribute_id}")
            }
            _ => metadata_address.to_string(),
        };
        let slack = self.database_type == 7;
        let output_prefix_bytes = if slack {
            self.base_file_size
                .and_then(|value| u64::try_from(value).ok())
                .ok_or_else(|| {
                    AppError::BadRequest(
                        "slack pseudo-file has no matching allocated base file".into(),
                    )
                })?
        } else {
            0
        };
        let stream_name = ntfs_stream_name_from_tsk_name(&self.raw_name, slack);
        Ok(TskInvocation {
            segments: Vec::new(),
            image_type: None,
            sector_size,
            filesystem_offset_sectors: filesystem_offset / sector_size,
            address,
            stream_name,
            slack,
            recover_deleted,
            output_prefix_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tempfile::tempdir;

    use super::*;

    fn create_electron_catalog(path: &Path) -> Connection {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE tsk_files(
                    obj_id INTEGER PRIMARY KEY,
                    fs_obj_id INTEGER,
                    parent_path TEXT,
                    name TEXT,
                    size INTEGER,
                    type INTEGER,
                    meta_type INTEGER,
                    dir_type INTEGER,
                    dir_flags INTEGER,
                    meta_flags INTEGER
                );",
            )
            .unwrap();
        connection
    }

    fn insert_electron_file(connection: &Connection, id: i64, parent: &str, name: &str, size: i64) {
        connection
            .execute(
                "INSERT INTO tsk_files(obj_id,fs_obj_id,parent_path,name,size,type,meta_type,dir_type,dir_flags,meta_flags) VALUES(?,1,?,?,?,0,1,1,1,1)",
                params![id, parent, name, size],
            )
            .unwrap();
    }

    #[test]
    fn image_keepass_keyfile_is_same_directory_bounded_and_unambiguous() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("keepass.sqlite");
        let connection = create_electron_catalog(&catalog);
        insert_electron_file(&connection, 1, "/vaults/", "work.kdbx", 4096);
        insert_electron_file(&connection, 2, "/vaults/", "work.keyx", 128);
        insert_electron_file(&connection, 3, "/other/", "work.key", 64);
        drop(connection);

        let companion = load_keepass_keyfile_companion(&catalog, "source", 1)
            .unwrap()
            .unwrap();
        assert_eq!(companion.file_id, "source:tsk:2");
        assert_eq!(companion.name, "work.keyx");
        assert_eq!(companion.source_path, "vaults/work.keyx");
        assert_eq!(companion.size, 128);

        let connection = Connection::open(&catalog).unwrap();
        insert_electron_file(&connection, 4, "/vaults/", "WORK.KEYX", 128);
        drop(connection);
        let error = load_keepass_keyfile_companion(&catalog, "source", 1).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("ambiguous same-directory keyfiles"),
            "{error}"
        );
    }

    #[test]
    fn image_keepass_keyfile_rejects_oversize_and_non_database_primaries() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("keepass-invalid.sqlite");
        let connection = create_electron_catalog(&catalog);
        insert_electron_file(&connection, 1, "/vaults/", "work.kdbx", 4096);
        insert_electron_file(
            &connection,
            2,
            "/vaults/",
            "work.key",
            i64::try_from(KEEPASS_KEYFILE_MAX_BYTES + 1).unwrap(),
        );
        insert_electron_file(&connection, 3, "/vaults/", "notes.txt", 12);
        drop(connection);

        let error = load_keepass_keyfile_companion(&catalog, "source", 1).unwrap_err();
        assert!(matches!(error, AppError::PayloadTooLarge(_)), "{error}");
        let error = load_keepass_keyfile_companion(&catalog, "source", 3).unwrap_err();
        assert!(
            error.to_string().contains("requires a .kdbx primary"),
            "{error}"
        );
    }

    #[test]
    fn image_electron_companions_are_exact_profile_local_and_case_unambiguous() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("catalog.sqlite");
        let connection = create_electron_catalog(&catalog);
        let profile = "/Users/alice/AppData/Roaming/discord/";
        let network = "/Users/alice/AppData/Roaming/discord/Network/";
        insert_electron_file(&connection, 1, network, "Cookies", 6);
        insert_electron_file(&connection, 2, profile, "Local State", 2);
        insert_electron_file(&connection, 3, network, "Cookies-wal", 3);
        insert_electron_file(
            &connection,
            4,
            "/Users/alice/AppData/Roaming/Slack/",
            "Local State",
            999,
        );
        drop(connection);

        let group = load_electron_profile_companions(&catalog, "source", 1, None).unwrap();
        assert_eq!(group.app, "discord");
        assert_eq!(group.profile_path, "Users/alice/AppData/Roaming/discord");
        assert_eq!(
            group
                .companions
                .iter()
                .map(|member| (member.name.as_str(), member.file_id.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("Local State", "source:tsk:2"),
                ("Cookies-wal", "source:tsk:3")
            ]
        );

        let connection = Connection::open(&catalog).unwrap();
        insert_electron_file(&connection, 5, profile, "LOCAL STATE", 2);
        drop(connection);
        let error = load_electron_profile_companions(&catalog, "source", 1, None).unwrap_err();
        assert!(
            error.to_string().contains("case-colliding Local State"),
            "{error}"
        );
    }

    #[test]
    fn image_chromium_dpapi_context_is_same_user_guid_exact_and_case_unambiguous() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("chromium-dpapi.sqlite");
        let connection = create_electron_catalog(&catalog);
        let profile = "/Users/alice/AppData/Local/Google/Chrome/User Data/Default/";
        let user_data = "/Users/alice/AppData/Local/Google/Chrome/User Data/";
        let alice_sid = "/Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/";
        let bob_sid = "/Users/bob/AppData/Roaming/Microsoft/Protect/S-1-5-21-2/";
        let guid = "00112233-4455-6677-8899-aabbccddeeff";
        insert_electron_file(&connection, 1, profile, "Login Data", 10);
        insert_electron_file(&connection, 2, user_data, "Local State", 20);
        insert_electron_file(&connection, 3, alice_sid, guid, 30);
        insert_electron_file(&connection, 4, bob_sid, guid, 40);
        drop(connection);

        let pending = load_chromium_dpapi_context(&catalog, "source", 1).unwrap();
        assert_eq!(
            pending.companions[0].source_path,
            "Users/alice/AppData/Local/Google/Chrome/User Data/Local State"
        );
        let group = complete_chromium_dpapi_context(&catalog, "source", pending, guid).unwrap();
        assert_eq!(group.companions.len(), 2);
        assert_eq!(group.companions[1].file_id, "source:tsk:3");
        assert!(group.companions[1].source_path.contains("/alice/"));

        let connection = Connection::open(&catalog).unwrap();
        insert_electron_file(&connection, 5, user_data, "LOCAL STATE", 20);
        drop(connection);
        let error = load_chromium_dpapi_context(&catalog, "source", 1).unwrap_err();
        assert!(
            error.to_string().contains("case-colliding Local State"),
            "{error}"
        );
    }

    #[test]
    fn image_chromium_appb_stages_system_masterkey_hives_and_user_masterkeys() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("chromium-appb.sqlite");
        let connection = create_electron_catalog(&catalog);
        let profile = "/Users/alice/AppData/Local/Google/Chrome/User Data/Default/";
        let user_data = "/Users/alice/AppData/Local/Google/Chrome/User Data/";
        let alice_sid = "/Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/";
        let system_protect = "/Windows/System32/Microsoft/Protect/S-1-5-18/User/";
        let config_dir = "/Windows/System32/config/";
        let v10_guid = "00112233-4455-6677-8899-aabbccddeeff";
        let appb_guid = "11223344-5566-7788-99aa-bbccddeeff00";
        insert_electron_file(&connection, 1, profile, "Cookies", 10);
        insert_electron_file(&connection, 2, user_data, "Local State", 20);
        insert_electron_file(&connection, 3, alice_sid, v10_guid, 30);
        insert_electron_file(&connection, 4, system_protect, appb_guid, 40);
        insert_electron_file(&connection, 5, config_dir, "SYSTEM", 50);
        insert_electron_file(&connection, 6, config_dir, "SECURITY", 60);
        insert_electron_file(&connection, 7, config_dir, "SYSTEM.LOG1", 70);
        drop(connection);

        let pending = load_chromium_dpapi_context(&catalog, "source", 1).unwrap();
        let group = complete_chromium_dpapi_context_with_appb(
            &catalog,
            "source",
            pending,
            Some(v10_guid),
            Some(appb_guid),
        )
        .unwrap();
        let names = group
            .companions
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>();
        assert!(names.contains(&"Local State"));
        assert!(names.contains(&v10_guid));
        assert!(names.contains(&appb_guid));
        assert!(names.contains(&"SYSTEM"));
        assert!(names.contains(&"SECURITY"));
        assert!(names.contains(&"SYSTEM.LOG1"));
    }

    #[test]
    fn image_wireguard_dpapi_stages_system_masterkey_and_hives() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("wireguard-dpapi.sqlite");
        let connection = create_electron_catalog(&catalog);
        let wg_dir = "/ProgramData/WireGuard/Data/Configurations/";
        let system_protect = "/Windows/System32/Microsoft/Protect/S-1-5-18/User/";
        let config_dir = "/Windows/System32/config/";
        let guid = "22334455-6677-8899-aabb-ccddeeff0011";
        insert_electron_file(&connection, 1, wg_dir, "corp0.conf.dpapi", 128);
        insert_electron_file(&connection, 2, system_protect, guid, 64);
        insert_electron_file(&connection, 3, config_dir, "SYSTEM", 50);
        insert_electron_file(&connection, 4, config_dir, "SECURITY", 60);
        insert_electron_file(&connection, 5, config_dir, "SECURITY.LOG1", 20);
        drop(connection);

        let group = complete_windows_wireguard_dpapi_context(&catalog, "source", 1, guid).unwrap();
        let names = group
            .companions
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(names, vec![guid, "SYSTEM", "SECURITY", "SECURITY.LOG1"]);
    }

    #[test]
    fn image_linux_keyring_companions_are_same_user_exact_and_unambiguous() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("linux-keyring.sqlite");
        let connection = create_electron_catalog(&catalog);
        let chromium = "/home/alice/.config/chromium/Default/";
        let electron = "/home/alice/.config/discord/Network/";
        let alice_keyrings = "/home/alice/.local/share/keyrings/";
        let bob_keyrings = "/home/bob/.local/share/keyrings/";
        insert_electron_file(&connection, 1, chromium, "Login Data", 10);
        insert_electron_file(&connection, 2, electron, "Cookies", 20);
        insert_electron_file(&connection, 3, alice_keyrings, "login.keyring", 30);
        insert_electron_file(&connection, 4, bob_keyrings, "login.keyring", 40);
        drop(connection);

        let chromium_members =
            load_linux_keyring_companion(&catalog, "source", 1, LinuxKeyringConsumer::Chromium)
                .unwrap();
        assert_eq!(chromium_members.len(), 1);
        assert_eq!(chromium_members[0].file_id, "source:tsk:3");
        assert_eq!(
            chromium_members[0].source_path,
            "/home/alice/.local/share/keyrings/login.keyring"
        );
        let electron_members =
            load_linux_keyring_companion(&catalog, "source", 2, LinuxKeyringConsumer::Electron)
                .unwrap();
        assert_eq!(electron_members.len(), 1);
        assert_eq!(electron_members[0].file_id, "source:tsk:3");

        let connection = Connection::open(&catalog).unwrap();
        insert_electron_file(&connection, 5, alice_keyrings, "LOGIN.KEYRING", 30);
        drop(connection);
        let error =
            load_linux_keyring_companion(&catalog, "source", 1, LinuxKeyringConsumer::Chromium)
                .unwrap_err();
        assert!(error.to_string().contains("case-colliding"), "{error}");
    }

    #[test]
    fn image_kwallet_companions_include_only_exact_same_user_matching_salt() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("kwallet.sqlite");
        let connection = create_electron_catalog(&catalog);
        insert_electron_file(
            &connection,
            1,
            "/home/alice/.config/chromium/Default/",
            "Login Data",
            10,
        );
        insert_electron_file(
            &connection,
            2,
            "/home/alice/.local/share/kwalletd/",
            "kdewallet.kwl",
            100,
        );
        insert_electron_file(
            &connection,
            3,
            "/home/alice/.local/share/kwalletd/",
            "kdewallet.salt",
            56,
        );
        insert_electron_file(
            &connection,
            4,
            "/home/bob/.local/share/kwalletd/",
            "kdewallet.kwl",
            100,
        );
        drop(connection);

        let members =
            load_linux_keyring_companion(&catalog, "source", 1, LinuxKeyringConsumer::Chromium)
                .unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].name, "kdewallet.kwl");
        assert_eq!(members[1].name, "kdewallet.salt");
        assert_eq!(
            members[1].source_path,
            "/home/alice/.local/share/kwalletd/kdewallet.salt"
        );
    }

    #[test]
    fn image_kwallet_rejects_wallet_ambiguity_and_invalid_salt_size() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("kwallet-invalid.sqlite");
        let connection = create_electron_catalog(&catalog);
        insert_electron_file(
            &connection,
            1,
            "/home/alice/.config/chromium/Default/",
            "Login Data",
            10,
        );
        insert_electron_file(
            &connection,
            2,
            "/home/alice/.local/share/kwalletd/",
            "kdewallet.kwl",
            100,
        );
        insert_electron_file(
            &connection,
            3,
            "/home/alice/.local/share/kwalletd/",
            "kdewallet.salt",
            55,
        );
        drop(connection);
        let error =
            load_linux_keyring_companion(&catalog, "source", 1, LinuxKeyringConsumer::Chromium)
                .unwrap_err();
        assert!(error.to_string().contains("exactly 56 bytes"), "{error}");

        let connection = Connection::open(&catalog).unwrap();
        connection
            .execute("UPDATE tsk_files SET size=56 WHERE obj_id=3", [])
            .unwrap();
        insert_electron_file(
            &connection,
            4,
            "/home/alice/.kde/share/apps/kwallet/",
            "other.kwl",
            100,
        );
        drop(connection);
        let error =
            load_linux_keyring_companion(&catalog, "source", 1, LinuxKeyringConsumer::Chromium)
                .unwrap_err();
        assert!(error.to_string().contains("exactly one"), "{error}");
    }

    #[test]
    fn image_linux_keyring_rejects_cross_user_and_non_profile_contexts() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("linux-keyring-cross-user.sqlite");
        let connection = create_electron_catalog(&catalog);
        insert_electron_file(
            &connection,
            1,
            "/home/bob/.config/chromium/Default/",
            "Cookies",
            10,
        );
        insert_electron_file(
            &connection,
            2,
            "/home/alice/.local/share/keyrings/",
            "login.keyring",
            30,
        );
        insert_electron_file(&connection, 3, "/opt/chromium/Default/", "Cookies", 10);
        drop(connection);

        let error =
            load_linux_keyring_companion(&catalog, "source", 1, LinuxKeyringConsumer::Chromium)
                .unwrap_err();
        assert!(
            error.to_string().contains("exactly one same-user"),
            "{error}"
        );
        let error =
            load_linux_keyring_companion(&catalog, "source", 3, LinuxKeyringConsumer::Chromium)
                .unwrap_err();
        assert!(error.to_string().contains("canonical /home"), "{error}");
    }

    #[test]
    fn image_chromium_dpapi_rejects_ambiguous_same_user_masterkeys() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("chromium-ambiguous.sqlite");
        let connection = create_electron_catalog(&catalog);
        let profile = "/Users/alice/AppData/Local/Chromium/User Data/Profile 1/";
        let user_data = "/Users/alice/AppData/Local/Chromium/User Data/";
        let guid = "00112233-4455-6677-8899-aabbccddeeff";
        insert_electron_file(&connection, 1, profile, "Cookies", 10);
        insert_electron_file(&connection, 2, user_data, "Local State", 20);
        insert_electron_file(
            &connection,
            3,
            "/Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/",
            guid,
            30,
        );
        insert_electron_file(
            &connection,
            4,
            "/Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-9/",
            &guid.to_ascii_uppercase(),
            30,
        );
        drop(connection);
        let pending = load_chromium_dpapi_context(&catalog, "source", 1).unwrap();
        let error = complete_chromium_dpapi_context(&catalog, "source", pending, guid).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("exactly one referenced master key"),
            "{error}"
        );
    }

    #[test]
    fn image_windows_credential_context_is_same_user_and_vault_records_are_strict() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("credential-dpapi.sqlite");
        let connection = create_electron_catalog(&catalog);
        let credentials = "/Users/alice/AppData/Local/Microsoft/Credentials/";
        let vault =
            "/Users/alice/AppData/Local/Microsoft/Vault/01234567-89ab-cdef-0123-456789abcdef/";
        let protect = "/Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/";
        let guid = "00112233-4455-6677-8899-aabbccddeeff";
        let record = "11112222-3333-4444-5555-666677778888.vcrd";
        insert_electron_file(&connection, 1, credentials, "ABCDEF", 100);
        insert_electron_file(&connection, 2, protect, guid, 30);
        insert_electron_file(&connection, 3, vault, "Policy.vpol", 100);
        insert_electron_file(&connection, 4, vault, record, 200);
        insert_electron_file(&connection, 5, vault, "unrelated.vcrd", 20);
        insert_electron_file(
            &connection,
            6,
            "/Users/bob/AppData/Roaming/Microsoft/Protect/S-1-5-21-2/",
            guid,
            30,
        );
        drop(connection);

        let (pending, vault_parent) =
            load_windows_credential_dpapi_context(&catalog, "source", 1).unwrap();
        assert!(vault_parent.is_none());
        let group = complete_dpapi_context(&catalog, "source", pending, guid).unwrap();
        assert_eq!(group.companions.len(), 1);
        assert!(group.companions[0].source_path.contains("/alice/"));

        let (pending, vault_parent) =
            load_windows_credential_dpapi_context(&catalog, "source", 3).unwrap();
        assert_eq!(vault_parent.as_deref(), Some(vault));
        let group = complete_dpapi_context(&catalog, "source", pending, guid).unwrap();
        assert_eq!(group.companions.len(), 1);
        let records = load_vault_record_companions(&catalog, "source", 1, vault).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].name, record);

        let connection = Connection::open(&catalog).unwrap();
        insert_electron_file(&connection, 7, vault, &record.to_ascii_uppercase(), 200);
        insert_electron_file(
            &connection,
            8,
            "/Windows/System32/config/systemprofile/AppData/Local/Microsoft/Credentials/",
            "SYSCRED",
            100,
        );
        insert_electron_file(
            &connection,
            9,
            "/Windows/System32/Microsoft/Protect/S-1-5-18/User/",
            guid,
            30,
        );
        drop(connection);
        let error = load_vault_record_companions(&catalog, "source", 1, vault).unwrap_err();
        assert!(error.to_string().contains("case-colliding"), "{error}");
        let (sys_pending, sys_vault) =
            load_windows_credential_dpapi_context(&catalog, "source", 8).unwrap();
        assert!(sys_vault.is_none());
        let sys_group = complete_dpapi_context(&catalog, "source", sys_pending, guid).unwrap();
        assert_eq!(sys_group.companions.len(), 1);
        assert!(sys_group.companions[0].source_path.contains("S-1-5-18/User/"));
    }

    #[test]
    fn image_windows_wifi_dpapi_is_system_scoped_and_rejects_case_collisions() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("wifi-dpapi.sqlite");
        let connection = create_electron_catalog(&catalog);
        let profiles = "/ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/{iface}/";
        let system = "/Windows/System32/Microsoft/Protect/S-1-5-18/User/";
        let guid = "00112233-4455-6677-8899-aabbccddeeff";
        insert_electron_file(&connection, 1, profiles, "profile.xml", 100);
        insert_electron_file(&connection, 2, system, guid, 30);
        insert_electron_file(
            &connection,
            3,
            "/Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/",
            guid,
            30,
        );
        drop(connection);
        let pending = load_windows_wifi_dpapi_context(&catalog, "source", 1).unwrap();
        let group = complete_windows_wifi_dpapi_context(&catalog, "source", pending, guid).unwrap();
        assert_eq!(group.companions.len(), 1);
        assert_eq!(group.companions[0].file_id, "source:tsk:2");
        assert!(
            group.companions[0]
                .source_path
                .starts_with("Windows/System32/")
        );

        let connection = Connection::open(&catalog).unwrap();
        insert_electron_file(&connection, 4, system, &guid.to_ascii_uppercase(), 30);
        drop(connection);
        let pending = load_windows_wifi_dpapi_context(&catalog, "source", 1).unwrap();
        let error =
            complete_windows_wifi_dpapi_context(&catalog, "source", pending, guid).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("exactly one referenced master key"),
            "{error}"
        );
    }

    #[test]
    fn image_wifi_hives_match_volume_and_reject_ambiguity() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("wifi-hives.sqlite");
        let connection = create_electron_catalog(&catalog);
        let profile = "/ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/i/";
        insert_electron_file(&connection, 1, profile, "p.xml", 80);
        insert_electron_file(&connection, 2, "/Windows/System32/config/", "SYSTEM", 20);
        insert_electron_file(&connection, 3, "/Windows/System32/config/", "SECURITY", 20);
        insert_electron_file(
            &connection,
            4,
            "/Other/Windows/System32/config/",
            "SECURITY",
            20,
        );
        drop(connection);
        let context = load_windows_wifi_dpapi_context(&catalog, "source", 1).unwrap();
        let pair = load_windows_wifi_system_hives(&catalog, "source", &context).unwrap();
        assert_eq!(pair.len(), 2);
        assert_eq!(pair[0].file_id, "source:tsk:2");
        assert_eq!(pair[1].file_id, "source:tsk:3");
        let connection = Connection::open(&catalog).unwrap();
        insert_electron_file(&connection, 5, "/Windows/System32/config/", "system", 20);
        drop(connection);
        let error = load_windows_wifi_system_hives(&catalog, "source", &context).unwrap_err();
        assert!(error.to_string().contains("unambiguous"));
    }

    #[test]
    fn image_electron_signal_config_requires_database_and_leveldb_manifest_is_exact() {
        let temp = tempdir().unwrap();
        let signal_catalog = temp.path().join("signal.sqlite");
        let connection = create_electron_catalog(&signal_catalog);
        let profile = "/Users/alice/AppData/Roaming/Signal/";
        insert_electron_file(&connection, 1, profile, "config.json", 12);
        insert_electron_file(&connection, 2, profile, "Local State", 2);
        drop(connection);
        let error =
            load_electron_profile_companions(&signal_catalog, "source", 1, None).unwrap_err();
        assert!(error.to_string().contains("db.sqlite"), "{error}");
        let connection = Connection::open(&signal_catalog).unwrap();
        insert_electron_file(&connection, 3, &format!("{profile}sql/"), "db.sqlite", 100);
        insert_electron_file(
            &connection,
            4,
            &format!("{profile}sql/"),
            "db.sqlite-wal",
            10,
        );
        drop(connection);
        let group = load_electron_profile_companions(&signal_catalog, "source", 1, None).unwrap();
        assert_eq!(group.app, "signal");
        assert!(
            group
                .companions
                .iter()
                .any(|member| member.name == "db.sqlite")
        );

        let leveldb_catalog = temp.path().join("leveldb.sqlite");
        let connection = create_electron_catalog(&leveldb_catalog);
        let discord = "/home/alice/.config/discord/";
        let leveldb = "/home/alice/.config/discord/Local Storage/leveldb/";
        insert_electron_file(&connection, 10, leveldb, "CURRENT", 16);
        insert_electron_file(&connection, 11, discord, "Local State", 2);
        insert_electron_file(&connection, 12, leveldb, "MANIFEST-000001", 20);
        insert_electron_file(&connection, 13, leveldb, "000003.log", 30);
        drop(connection);
        let group = load_electron_profile_companions(
            &leveldb_catalog,
            "source",
            10,
            Some("MANIFEST-000001"),
        )
        .unwrap();
        assert_eq!(group.app, "discord");
        assert!(
            group
                .companions
                .iter()
                .any(|member| member.name == "000003.log")
        );
        assert!(
            load_electron_profile_companions(
                &leveldb_catalog,
                "source",
                10,
                Some("MANIFEST-999999"),
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn cli_extraction_wakes_on_exact_output_and_rejects_short_or_failed_output() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempdir().unwrap();
        let script = temp.path().join("mock-icat");
        let invocation = TskInvocation {
            segments: vec![temp.path().join("unused.img")],
            image_type: None,
            sector_size: 512,
            filesystem_offset_sectors: 0,
            address: "1".into(),
            stream_name: Some(String::new()),
            slack: false,
            recover_deleted: false,
            output_prefix_bytes: 2,
        };
        let runner = CliTskCommandRunner;
        std::fs::write(&script, "#!/bin/sh\nprintf abcdef\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let exact = temp.path().join("exact.bin");
        runner
            .extract_to(
                script.as_os_str(),
                &invocation,
                &exact,
                4,
                Duration::from_secs(3),
            )
            .unwrap();
        assert_eq!(std::fs::read(&exact).unwrap(), b"cdef");

        std::fs::write(&script, "#!/bin/sh\nprintf abc\n").unwrap();
        let short = temp.path().join("short.bin");
        assert!(
            runner
                .extract_to(
                    script.as_os_str(),
                    &invocation,
                    &short,
                    4,
                    Duration::from_secs(3)
                )
                .is_err()
        );
        assert!(!short.exists());

        std::fs::write(&script, "#!/bin/sh\necho failure >&2\nexit 7\n").unwrap();
        let failed = temp.path().join("failed.bin");
        assert!(
            runner
                .extract_to(
                    script.as_os_str(),
                    &invocation,
                    &failed,
                    4,
                    Duration::from_secs(3)
                )
                .is_err()
        );
        assert!(!failed.exists());

        std::fs::write(&script, "#!/bin/sh\nprintf abcdef\nexit 7\n").unwrap();
        let failed_after_output = temp.path().join("failed-after-output.bin");
        assert!(
            runner
                .extract_to(
                    script.as_os_str(),
                    &invocation,
                    &failed_after_output,
                    4,
                    Duration::from_secs(3),
                )
                .is_err()
        );
        assert!(!failed_after_output.exists());

        // A zero deadline must not block for a full polling interval waiting
        // for a process that never produces output.
        std::fs::write(&script, "#!/bin/sh\nwhile :; do :; done\n").unwrap();
        let timed_out = temp.path().join("timed-out.bin");
        assert!(
            runner
                .extract_to(
                    script.as_os_str(),
                    &invocation,
                    &timed_out,
                    4,
                    Duration::ZERO
                )
                .is_err()
        );
        assert!(!timed_out.exists());
    }

    #[cfg(unix)]
    fn local_tsk_execution(script: &str, timeout: Duration) -> TskExecution {
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg(script)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        isolate_tsk_process(&mut command);
        TskExecution::new(command.spawn().unwrap(), Instant::now() + timeout)
    }

    #[cfg(unix)]
    fn assert_tsk_child_reaped(pid: u32) {
        // WNOWAIT avoids accidentally hiding a zombie if cleanup regresses.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        assert_eq!(result, -1, "TSK child remained waitable after cleanup");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }

    // A scoped, owned test reader, not a production callback: signal that bytes
    // reached the real staging loop while retaining the writer in the test.
    #[cfg(unix)]
    struct NotifyFirstRead<R> {
        inner: R,
        ready: Option<mpsc::SyncSender<()>>,
    }

    #[cfg(unix)]
    impl<R: Read> Read for NotifyFirstRead<R> {
        fn read(&mut self, bytes: &mut [u8]) -> IoResult<usize> {
            let read = self.inner.read(bytes)?;
            if read > 0 {
                if let Some(ready) = self.ready.take() {
                    let _ = ready.send(());
                }
            }
            Ok(read)
        }
    }

    #[cfg(unix)]
    #[test]
    fn cli_range_directory_and_blocks_preserve_bounded_output_contracts() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempdir().unwrap();
        let script = temp.path().join("synthetic-tsk");
        fs::write(&script, "#!/bin/sh\nprintf abcdef\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        let invocation = TskInvocation {
            segments: vec![temp.path().join("unused.img")],
            image_type: Some("raw".into()),
            sector_size: 512,
            filesystem_offset_sectors: 0,
            address: "1-128-4".into(),
            stream_name: Some(String::new()),
            slack: true,
            recover_deleted: false,
            output_prefix_bytes: 2,
        };
        let directory = TskDirectoryInvocation {
            segments: invocation.segments.clone(),
            sector_size: 512,
            filesystem_offset_sectors: 0,
            metadata_address: 1,
        };
        let blocks = TskBlockInvocation {
            segments: invocation.segments.clone(),
            image_type: Some("raw".into()),
            sector_size: 512,
            filesystem_offset_sectors: 0,
            block_address: 0,
            block_count: 1,
            block_size: 6,
        };
        let runner = CliTskCommandRunner;
        let timeout = Duration::from_secs(3);
        assert_eq!(
            runner
                .read_range(script.as_os_str(), &invocation, 1, 2, timeout)
                .unwrap(),
            b"de"
        );
        assert_eq!(
            runner
                .list_directory(script.as_os_str(), &directory, timeout)
                .unwrap(),
            b"abcdef"
        );
        let exact = temp.path().join("blocks-exact.bin");
        runner
            .extract_blocks_to(script.as_os_str(), &blocks, &exact, 6, timeout)
            .unwrap();
        assert_eq!(fs::read(&exact).unwrap(), b"abcdef");

        fs::write(&script, "#!/bin/sh\nprintf abc\n").unwrap();
        assert!(
            runner
                .read_range(script.as_os_str(), &invocation, 1, 2, timeout)
                .is_err()
        );
        let short = temp.path().join("blocks-short.bin");
        assert!(
            runner
                .extract_blocks_to(script.as_os_str(), &blocks, &short, 6, timeout)
                .is_err()
        );
        assert!(!short.exists());
        fs::write(
            &script,
            "#!/bin/sh\nprintf abcdef\necho failure >&2\nexit 7\n",
        )
        .unwrap();
        assert!(
            runner
                .list_directory(script.as_os_str(), &directory, timeout)
                .is_err()
        );

        // fls must still require a successful exit even when stdout closes early.
        fs::write(&script, "#!/bin/sh\nexec 1>&-\nwhile :; do :; done\n").unwrap();
        assert!(
            runner
                .list_directory(script.as_os_str(), &directory, Duration::from_millis(20),)
                .is_err()
        );
        fs::write(&script, "#!/bin/sh\nwhile :; do :; done\n").unwrap();
        let started = Instant::now();
        assert!(
            runner
                .read_range(
                    script.as_os_str(),
                    &invocation,
                    0,
                    1,
                    Duration::from_millis(20),
                )
                .is_err()
        );
        let timed_out = temp.path().join("blocks-timeout.bin");
        assert!(
            runner
                .extract_blocks_to(
                    script.as_os_str(),
                    &blocks,
                    &timed_out,
                    6,
                    Duration::from_millis(20),
                )
                .is_err()
        );
        assert!(!timed_out.exists());
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[cfg(unix)]
    #[test]
    fn tsk_pipe_stop_and_deadline_do_not_require_peer_eof() {
        use std::os::unix::net::UnixStream;

        let (reader, _retained_writer) = UnixStream::pair().unwrap();
        let control = Arc::new(TskIoControl {
            stopped: AtomicBool::new(false),
            deadline: Instant::now() + Duration::from_secs(5),
        });
        let mut pipe = tsk_pipe(reader, control.clone()).unwrap();
        thread::scope(|scope| {
            let (ready, receiver) = mpsc::sync_channel(1);
            let task = scope.spawn(move || {
                ready.send(()).unwrap();
                pipe.read(&mut [0_u8; 1]).unwrap_err().kind()
            });
            receiver.recv_timeout(Duration::from_secs(2)).unwrap();
            control.stopped.store(true, Ordering::Release);
            assert_eq!(task.join().unwrap(), std::io::ErrorKind::BrokenPipe);
        });

        let (reader, _retained_writer) = UnixStream::pair().unwrap();
        let mut pipe = tsk_pipe(
            reader,
            Arc::new(TskIoControl {
                stopped: AtomicBool::new(false),
                deadline: Instant::now() + Duration::from_millis(20),
            }),
        )
        .unwrap();
        let started = Instant::now();
        assert_eq!(
            pipe.read(&mut [0_u8; 1]).unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[cfg(unix)]
    #[test]
    fn tsk_guard_joins_retained_pipes_after_child_exit_before_target_reuse() {
        use std::os::{fd::OwnedFd, unix::net::UnixStream};

        let temp = tempdir().unwrap();
        let target = temp.path().join("retained.bin");
        let (stdout, mut retained_stdout) = UnixStream::pair().unwrap();
        let (stderr, mut retained_stderr) = UnixStream::pair().unwrap();
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "printf a; printf diagnostic >&2"])
            .stdin(Stdio::null())
            .stdout(Stdio::from(OwnedFd::from(
                retained_stdout.try_clone().unwrap(),
            )))
            .stderr(Stdio::from(OwnedFd::from(
                retained_stderr.try_clone().unwrap(),
            )));
        isolate_tsk_process(&mut command);
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut execution = TskExecution::new(command.spawn().unwrap(), deadline);
        let pid = execution.child.id();
        // Custom Stdio is not auto-captured by Command. These owned read ends
        // let the test itself retain both writers without an escaped process.
        execution.child.stdout = Some(std::process::ChildStdout::from(OwnedFd::from(stdout)));
        execution.child.stderr = Some(std::process::ChildStderr::from(OwnedFd::from(stderr)));
        let (ready, first_read) = mpsc::sync_channel(1);
        let staged_target = target.clone();
        let receiver = execution
            .start_io("retained", move |stdout| {
                stream_exact_to_file(
                    NotifyFirstRead {
                        inner: stdout,
                        ready: Some(ready),
                    },
                    0,
                    2,
                    &staged_target,
                )
            })
            .unwrap();
        first_read.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(wait_until(&mut execution, deadline).unwrap().success());
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));

        // Keep the receiver alive and unread during finish: its single result
        // send must not pin the join. Neither retained writer has reached EOF.
        let started = Instant::now();
        execution.finish().unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(
            receiver.recv().unwrap().unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
        assert!(execution.stdout_reader.is_none());
        assert!(execution.stderr_reader.is_none());
        assert!(!execution.unreaped);
        assert!(execution.group_signalled);
        assert_tsk_child_reaped(pid);
        assert_eq!(fs::read(&target).unwrap(), b"a");
        assert!(retained_stdout.write_all(b"b").is_err());
        assert!(retained_stderr.write_all(b"late diagnostic").is_err());
        // Reuse the owned staging pathname immediately: no detached writer may
        // subsequently modify it. The read ends and both task handles are gone.
        fs::write(&target, b"replacement").unwrap();
        execution.finish().unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"replacement");
    }

    #[cfg(unix)]
    #[test]
    fn tsk_guard_cleans_partial_setup_and_wait_error_on_question_mark() {
        let mut execution = local_tsk_execution("while :; do :; done", Duration::from_secs(5));
        let pid = execution.child.id();
        let control = execution.io.clone();
        drop(execution.child.stderr.take());
        let result = (move || -> AppResult<()> {
            let mut execution = execution;
            execution.start_io("missing-stderr", |stdout| read_limited(stdout, 8))?;
            Ok(())
        })();
        assert!(result.is_err());
        assert!(control.stopped.load(Ordering::Acquire));
        assert_tsk_child_reaped(pid);

        let execution = local_tsk_execution("while :; do :; done", Duration::from_secs(5));
        let pid = execution.child.id();
        let result = (move || -> AppResult<()> {
            let mut execution = execution;
            let _receiver = execution.start_io("wait-timeout", |stdout| read_limited(stdout, 8))?;
            wait_until(&mut execution, Instant::now())?;
            Ok(())
        })();
        assert!(result.is_err());
        assert_tsk_child_reaped(pid);

        // A private owned-helper test may deliberately bypass the guard's reap
        // path. Cleanup must then fail closed, without signalling a stale PGID.
        let mut execution = local_tsk_execution("exit 0", Duration::from_secs(5));
        let pid = execution.child.id();
        let _receiver = execution
            .start_io("external-reap", |stdout| read_limited(stdout, 8))
            .unwrap();
        execution.child.wait().unwrap();
        assert!(execution.finish().is_err());
        assert!(!execution.group_signalled);
        assert!(!execution.unreaped);
        assert!(execution.stdout_reader.is_none());
        assert!(execution.stderr_reader.is_none());
        assert_tsk_child_reaped(pid);
    }

    #[cfg(unix)]
    #[test]
    fn tsk_guard_partial_setup_drop_joins_staging_writer_before_error_returns() {
        use std::os::unix::net::UnixStream;

        let temp = tempdir().unwrap();
        let target = temp.path().join("partial-setup.bin");
        let mut execution = local_tsk_execution("while :; do :; done", Duration::from_secs(10));
        let pid = execution.child.id();
        let (reader, mut retained_writer) = UnixStream::pair().unwrap();
        let reader = tsk_pipe(reader, execution.io.clone()).unwrap();
        let (ready, first_read) = mpsc::sync_channel(1);
        let (finished, result) = mpsc::sync_channel(1);
        let staged_target = target.clone();
        // Model failure after the first owned task was installed but before the
        // stderr task/setup finished. No production failure hook is required.
        execution.stdout_reader = Some(thread::spawn(move || {
            let _ = finished.send(stream_exact_to_file(
                NotifyFirstRead {
                    inner: reader,
                    ready: Some(ready),
                },
                0,
                2,
                &staged_target,
            ));
        }));
        retained_writer.write_all(b"a").unwrap();
        first_read.recv_timeout(Duration::from_secs(2)).unwrap();
        let failed = (move || -> AppResult<()> {
            let _execution = execution;
            Err(AppError::Internal("synthetic partial setup failure".into()))
        })();
        assert!(failed.is_err());
        assert_eq!(
            result.recv().unwrap().unwrap_err().kind(),
            std::io::ErrorKind::BrokenPipe
        );
        assert_tsk_child_reaped(pid);
        assert_eq!(fs::read(&target).unwrap(), b"a");
        assert!(retained_writer.write_all(b"b").is_err());
        fs::write(&target, b"replacement").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"replacement");
    }

    #[cfg(unix)]
    #[test]
    fn tsk_guard_reaps_on_unwind_and_rejects_reader_panic() {
        let execution = local_tsk_execution("while :; do :; done", Duration::from_secs(5));
        let pid = execution.child.id();
        let control = execution.io.clone();
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let mut execution = execution;
            let _receiver = execution
                .start_io("unwind", |stdout| read_limited(stdout, 8))
                .unwrap();
            panic!("synthetic caller panic");
        }));
        assert!(unwind.is_err());
        assert!(control.stopped.load(Ordering::Acquire));
        assert_tsk_child_reaped(pid);

        let mut execution = local_tsk_execution("while :; do :; done", Duration::from_secs(5));
        let pid = execution.child.id();
        let receiver = execution
            .start_io::<(), _>("reader-panic", |_| panic!("synthetic reader panic"))
            .unwrap();
        assert!(matches!(
            receiver.recv_timeout(Duration::from_secs(2)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
        assert!(
            execution
                .finish()
                .unwrap_err()
                .to_string()
                .contains("panicked")
        );
        assert!(execution.stdout_reader.is_none());
        assert!(execution.stderr_reader.is_none());
        assert_tsk_child_reaped(pid);
    }

    #[derive(Default)]
    struct MockRunner {
        calls: Mutex<Vec<(TskInvocation, u64, usize)>>,
        extractions: Mutex<Vec<(TskInvocation, PathBuf, u64)>>,
        block_extractions: Mutex<Vec<(TskBlockInvocation, PathBuf, u64)>>,
        directory_calls: Mutex<Vec<TskDirectoryInvocation>>,
        result: Vec<u8>,
        directory_result: Vec<u8>,
        extract_error: Option<String>,
    }

    impl TskCommandRunner for MockRunner {
        fn read_range(
            &self,
            _program: &OsStr,
            invocation: &TskInvocation,
            offset: u64,
            length: usize,
            _timeout: Duration,
        ) -> AppResult<Vec<u8>> {
            self.calls
                .lock()
                .unwrap()
                .push((invocation.clone(), offset, length));
            Ok(self.result.clone())
        }

        fn extract_to(
            &self,
            _program: &OsStr,
            invocation: &TskInvocation,
            target: &Path,
            expected_size: u64,
            _timeout: Duration,
        ) -> AppResult<()> {
            self.extractions.lock().unwrap().push((
                invocation.clone(),
                target.to_owned(),
                expected_size,
            ));
            if let Some(error) = &self.extract_error {
                fs::write(target, b"partial")?;
                return Err(AppError::Unavailable(error.clone()));
            }
            let length = usize::try_from(expected_size).unwrap();
            let bytes = if self.result.len() == length {
                self.result.clone()
            } else {
                vec![0_u8; length]
            };
            fs::write(target, bytes)?;
            Ok(())
        }

        fn inspect_file(
            &self,
            _program: &OsStr,
            invocation: &TskMetadataInvocation,
            _timeout: Duration,
        ) -> AppResult<Vec<u8>> {
            let _ = invocation;
            Ok(self.directory_result.clone())
        }

        fn extract_blocks_to(
            &self,
            _program: &OsStr,
            invocation: &TskBlockInvocation,
            target: &Path,
            expected_size: u64,
            _timeout: Duration,
        ) -> AppResult<()> {
            self.block_extractions.lock().unwrap().push((
                invocation.clone(),
                target.to_owned(),
                expected_size,
            ));
            if let Some(error) = &self.extract_error {
                fs::write(target, b"partial")?;
                return Err(AppError::Unavailable(error.clone()));
            }
            fs::write(target, vec![0x6a; usize::try_from(expected_size).unwrap()])?;
            Ok(())
        }

        fn list_directory(
            &self,
            _program: &OsStr,
            invocation: &TskDirectoryInvocation,
            _timeout: Duration,
        ) -> AppResult<Vec<u8>> {
            self.directory_calls
                .lock()
                .unwrap()
                .push(invocation.clone());
            Ok(self.directory_result.clone())
        }
    }

    fn create_catalog(path: &Path, flags: i64, database_type: i64) {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE tsk_files (
                    obj_id INTEGER PRIMARY KEY, fs_obj_id INTEGER, data_source_obj_id INTEGER,
                    attr_type INTEGER, attr_id INTEGER, meta_addr INTEGER, type INTEGER,
                    has_layout INTEGER, dir_type INTEGER, meta_type INTEGER,
                    dir_flags INTEGER, meta_flags INTEGER, size INTEGER,
                    name TEXT NOT NULL DEFAULT '', parent_path TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE tsk_fs_info (obj_id INTEGER PRIMARY KEY, img_offset INTEGER, fs_type INTEGER);
                CREATE TABLE tsk_image_info (obj_id INTEGER PRIMARY KEY, ssize INTEGER);
                INSERT INTO tsk_fs_info VALUES(7, 1048576, 1);
                INSERT INTO tsk_image_info VALUES(1, 512);",
            )
            .unwrap();
        if database_type == 7 {
            connection
                .execute(
                    "INSERT INTO tsk_files(obj_id,fs_obj_id,data_source_obj_id,attr_type,attr_id,meta_addr,type,has_layout,dir_type,meta_type,dir_flags,meta_flags,size,name,parent_path) VALUES(41,7,1,128,4,99,0,0,5,1,1,5,1042,'base.db','/profile/')",
                    [],
                )
                .unwrap();
        }
        let size = if database_type == 7 { 3054 } else { 4096 };
        connection
            .execute(
                "INSERT INTO tsk_files(obj_id,fs_obj_id,data_source_obj_id,attr_type,attr_id,meta_addr,type,has_layout,dir_type,meta_type,dir_flags,meta_flags,size,name,parent_path) VALUES(42,7,1,128,4,99,?,0,5,1,?,?,?,'History','/profile/')",
                params![database_type, flags, flags, size],
            )
            .unwrap();
    }

    fn create_deleted_catalog(path: &Path) {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE tsk_files (
                    obj_id INTEGER PRIMARY KEY, fs_obj_id INTEGER, data_source_obj_id INTEGER,
                    attr_type INTEGER, attr_id INTEGER, meta_addr INTEGER, meta_seq INTEGER,
                    type INTEGER, has_layout INTEGER, dir_type INTEGER, meta_type INTEGER,
                    dir_flags INTEGER, meta_flags INTEGER, size INTEGER,
                    name TEXT NOT NULL, parent_path TEXT
                );
                CREATE TABLE tsk_fs_info (
                    obj_id INTEGER PRIMARY KEY, img_offset INTEGER NOT NULL
                );
                CREATE TABLE tsk_image_info (
                    obj_id INTEGER PRIMARY KEY, ssize INTEGER
                );
                INSERT INTO tsk_image_info VALUES(1,512);
                INSERT INTO tsk_fs_info VALUES(7,1048576);
                INSERT INTO tsk_files VALUES(
                    60,7,1,128,3,58,4,0,0,0,1,2,6,12,
                    'deleted.txt','/Users/Alice/'
                );",
            )
            .unwrap();
    }

    fn create_unallocated_catalog(path: &Path) {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE tsk_files (
                    obj_id INTEGER PRIMARY KEY, fs_obj_id INTEGER, data_source_obj_id INTEGER,
                    type INTEGER, has_layout INTEGER, dir_type INTEGER, meta_type INTEGER,
                    dir_flags INTEGER, meta_flags INTEGER, size INTEGER, name TEXT NOT NULL
                );
                CREATE TABLE tsk_file_layout (
                    obj_id INTEGER NOT NULL, byte_start INTEGER NOT NULL,
                    byte_len INTEGER NOT NULL, sequence INTEGER NOT NULL
                );
                CREATE TABLE tsk_fs_info (
                    obj_id INTEGER PRIMARY KEY, img_offset INTEGER NOT NULL,
                    block_size INTEGER NOT NULL, block_count INTEGER NOT NULL
                );
                CREATE TABLE tsk_image_info (
                    obj_id INTEGER PRIMARY KEY, ssize INTEGER, size INTEGER NOT NULL
                );
                INSERT INTO tsk_image_info VALUES(1,512,200000);
                INSERT INTO tsk_fs_info VALUES(7,65536,4096,16);
                INSERT INTO tsk_files VALUES(
                    50,7,1,4,1,5,1,2,2,8192,'Unalloc_49_73728_81920'
                );
                INSERT INTO tsk_file_layout VALUES(50,73728,8192,0);",
            )
            .unwrap();
    }

    fn create_efs_catalog(path: &Path) {
        let connection = Connection::open(path).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE tsk_files (
                    obj_id INTEGER PRIMARY KEY, fs_obj_id INTEGER, data_source_obj_id INTEGER,
                    attr_type INTEGER, attr_id INTEGER, meta_addr INTEGER, type INTEGER,
                    has_layout INTEGER, dir_type INTEGER, meta_type INTEGER,
                    dir_flags INTEGER, meta_flags INTEGER, size INTEGER,
                    name TEXT NOT NULL, parent_path TEXT
                );
                CREATE TABLE tsk_fs_info (obj_id INTEGER PRIMARY KEY, img_offset INTEGER, fs_type INTEGER);
                CREATE TABLE tsk_image_info (obj_id INTEGER PRIMARY KEY, ssize INTEGER);
                INSERT INTO tsk_fs_info VALUES(7,1048576,1);
                INSERT INTO tsk_image_info VALUES(1,512);
                INSERT INTO tsk_files VALUES(
                    70,7,1,128,1,500,0,0,5,1,1,1,513,'report.txt','/Users/Alice/Documents/'
                );
                INSERT INTO tsk_files VALUES(
                    71,7,1,256,2,500,0,0,5,1,1,1,180,'report.txt:$EFS','/Users/Alice/Documents/'
                );",
            )
            .unwrap();
    }

    fn source(case_id: &str, source_id: &str, image: &Path) -> DataSourceRecord {
        DataSourceRecord {
            id: source_id.into(),
            case_id: case_id.into(),
            name: "Image".into(),
            path: image.display().to_string(),
            canonical_path: image.display().to_string(),
            kind: "disk-image".into(),
            status: "ready".into(),
            file_count: 1,
            artifact_count: 0,
            technique_ids: vec![],
            error: None,
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    #[test]
    fn efs_istat_skips_non_efs_named_data_but_rejects_malformed_efs_pair() {
        let ordinary = b"MFT Entry Header Values:\nEntry: 42 Sequence: 1\nAllocated File\nAttributes:\nType: $DATA (128-1)   Name: N/A   Resident   size: 64\nType: $DATA (128-2)   Name: named   Resident   size: 12\n";
        let parsed = parse_efs_istat(ordinary, 42).unwrap();
        assert_eq!(parsed.efs_attribute_id, None);
        assert_eq!(parsed.efs_size, None);

        let malformed_efs = b"MFT Entry Header Values:\nEntry: 42 Sequence: 1\nAllocated File\nAttributes:\nType: $DATA (128-1)   Name: N/A   Resident   size: 64\nType: $DATA (128-2)   Name: named   Resident   size: 12\nType: $LOGGED_UTILITY_STREAM (256-4)   Name: $EFS   Non-Resident   size: 424\n";
        assert!(
            parse_efs_istat(malformed_efs, 42)
                .unwrap_err()
                .to_string()
                .contains("for an EFS record")
        );
    }

    #[test]
    fn efs_istat_parses_exact_canonical_pair() {
        let output = b"MFT Entry Header Values:\nEntry: 64 Sequence: 1\nAllocated File\nAttributes:\nType: $DATA (128-2)   Name: N/A   Resident   size: 512\nType: $LOGGED_UTILITY_STREAM (256-4)   Name: $EFS   Non-Resident   size: 424  init_size: 424\n";
        assert_eq!(
            parse_efs_istat(output, 64).unwrap(),
            ParsedEfsIstat {
                data_attribute_id: 2,
                data_size: 512,
                efs_attribute_id: Some(4),
                efs_size: Some(424),
            }
        );
    }

    #[test]
    fn efs_catalog_requires_one_allocated_same_record_pair() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("tsk.sqlite");
        create_efs_catalog(&catalog);
        let groups = load_verified_efs_groups(&catalog, "SOURCE1", 10, 4096, 8192).unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].data_file_id, "SOURCE1:tsk:70");
        assert_eq!(groups[0].efs_file_id, "SOURCE1:tsk:71");
        assert_eq!(groups[0].logical_size, 513);
        assert_eq!(groups[0].ciphertext_size, 1024);
        assert_eq!(groups[0].efs_size, 180);
        assert_eq!(groups[0].source_path, "/Users/Alice/Documents/report.txt");

        let connection = Connection::open(&catalog).unwrap();
        connection.execute(
            "INSERT INTO tsk_files VALUES(72,7,1,128,3,500,0,0,5,1,1,1,513,'report.txt','/Users/Alice/Documents/')",
            [],
        ).unwrap();
        assert!(
            load_verified_efs_groups(&catalog, "SOURCE1", 10, 4096, 8192)
                .unwrap_err()
                .to_string()
                .contains("ambiguous")
        );
        connection
            .execute("DELETE FROM tsk_files WHERE obj_id=72", [])
            .unwrap();
        connection
            .execute("UPDATE tsk_files SET meta_flags=2 WHERE obj_id=71", [])
            .unwrap();
        assert!(
            load_verified_efs_groups(&catalog, "SOURCE1", 10, 4096, 8192)
                .unwrap_err()
                .to_string()
                .contains("unallocated")
        );
        connection
            .execute(
                "UPDATE tsk_files SET meta_flags=1,parent_path='/Other/' WHERE obj_id=71",
                [],
            )
            .unwrap();
        assert!(
            load_verified_efs_groups(&catalog, "SOURCE1", 10, 4096, 8192)
                .unwrap_err()
                .to_string()
                .contains("same-record path")
        );
    }

    #[test]
    fn efs_catalog_rejects_case_collisions_and_bounds_total_bytes() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("tsk.sqlite");
        create_efs_catalog(&catalog);
        let connection = Connection::open(&catalog).unwrap();
        connection.execute_batch(
            "INSERT INTO tsk_files VALUES(80,7,1,128,1,600,0,0,5,1,1,1,512,'REPORT.TXT','/users/alice/documents/');
             INSERT INTO tsk_files VALUES(81,7,1,256,2,600,0,0,5,1,1,1,128,'REPORT.TXT:$EFS','/users/alice/documents/');",
        ).unwrap();
        assert!(
            load_verified_efs_groups(&catalog, "SOURCE1", 10, 4096, 8192)
                .unwrap_err()
                .to_string()
                .contains("case-colliding")
        );
        connection
            .execute("DELETE FROM tsk_files WHERE meta_addr=600", [])
            .unwrap();
        assert!(
            load_verified_efs_groups(&catalog, "SOURCE1", 10, 4096, 1203)
                .unwrap_err()
                .to_string()
                .contains("aggregate limit")
        );
        assert!(
            load_verified_efs_groups(&catalog, "SOURCE1", 10, 1000, 8192)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn efs_extraction_uses_slack_but_writes_only_sector_rounded_ciphertext() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        fs::create_dir_all(&workspace).unwrap();
        let catalog = workspace.join("tsk.sqlite");
        create_efs_catalog(&catalog);
        let image = temp.path().join("disk.raw");
        fs::write(&image, vec![0u8; 4096]).unwrap();
        let source = source("CASE1", "SOURCE1", &image);
        let runner = Arc::new(MockRunner {
            result: vec![0x5a; 1024],
            ..Default::default()
        });
        let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
        let group = reader
            .ntfs_efs_groups("CASE1", &source, 10, 4096, 8192)
            .unwrap()
            .remove(0);
        let stage = workspace.join("techniques/RUN/input-000000");
        fs::create_dir_all(&stage).unwrap();
        let data = stage.join("report.txt");
        let efs = stage.join("report.txt.EFS");
        reader
            .extract_ntfs_efs_group("CASE1", &source, &group, 4096, &data, &efs)
            .unwrap();
        assert_eq!(fs::read(&data).unwrap(), vec![0x5a; 1024]);
        assert_eq!(fs::metadata(&efs).unwrap().len(), 180);
        let calls = runner.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].0.slack);
        assert_eq!(calls[0].2, 1024);
    }

    #[test]
    fn ad1_catalog_preview_and_staging_preserve_identity() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        let target = workspace.join("techniques/run/input-000000/note.txt");
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        let catalog = workspace.join("tsk.sqlite");
        let image = temp.path().join("logical.AD1");
        fs::write(&image, crate::ad1::test_image()).unwrap();
        let source = source("CASE1", "SOURCE1", &image);
        ad1_catalog::create(&catalog, &source, &image).unwrap();
        let reader = TskImageContentReader::with_runner(
            temp.path().to_owned(),
            Arc::new(MockRunner::default()),
        );
        reader.ensure_companion_index("CASE1", &source).unwrap();
        let id = "SOURCE1:tsk:2";
        let read = |file, size| reader.read_range("CASE1", &source, file, size, 4094, 10);
        assert_eq!(read(id, 4099).unwrap(), b"AAxyz");
        #[cfg(unix)]
        {
            let db = Connection::open(&catalog).unwrap();
            db.execute(
                "UPDATE ad1_source SET stamp='0'||substr(stamp,instr(stamp,':'))",
                [],
            )
            .unwrap();
            assert_eq!(read(id, 4099).unwrap(), b"AAxyz");
            db.execute("UPDATE tsk_files SET name='wrong.txt' WHERE obj_id=2", [])
                .unwrap();
            assert!(read(id, 4099).is_err());
            db.execute("UPDATE tsk_files SET name='note.txt' WHERE obj_id=2", [])
                .unwrap();
        }
        assert!(read(id, 4098).is_err());
        assert!(read("SOURCE1:tsk:1", 0).is_err());
        assert!(read("OTHER:tsk:2", 4099).is_err());
        reader
            .extract_file_prefix("CASE1", &source, id, 4099, 3, &target)
            .unwrap();
        assert!(
            reader
                .extract_file("CASE1", &source, id, 4099, &target)
                .is_err()
        );
        assert_eq!(fs::read(&target).unwrap(), b"AAA");
        fs::remove_file(&target).unwrap();
        reader
            .extract_file("CASE1", &source, id, 4099, &target)
            .unwrap();
        assert_eq!(&fs::read(&target).unwrap()[4096..], b"xyz");
        fs::write(&image, b"changed").unwrap();
        assert!(read(id, 4099).is_err());
    }

    fn prefix_fixture(
        logical_size: u64,
    ) -> (tempfile::TempDir, DataSourceRecord, PathBuf, PathBuf) {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        let target = workspace.join("techniques/run/input-000000/prefix.bin");
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        let catalog = workspace.join("tsk.sqlite");
        create_catalog(&catalog, 1, 0);
        Connection::open(&catalog)
            .unwrap()
            .execute(
                "UPDATE tsk_files SET size=? WHERE obj_id=42",
                [i64::try_from(logical_size).unwrap()],
            )
            .unwrap();
        let image = temp.path().join("evidence.img");
        fs::write(&image, b"synthetic image").unwrap();
        let source = source("CASE1", "SOURCE1", &image.canonicalize().unwrap());
        (temp, source, catalog, target)
    }

    #[test]
    fn prefix_staging_reads_only_a_bounded_range_and_clamps_to_logical_size() {
        for (logical_size, requested, expected_length) in [
            (1024 * 1024 * 1024_u64, 8, 8),
            (3, 8, 3),
            (0, 8, 0),
            (4096, 0, 0),
            (
                MAX_FILE_PREFIX_BYTES as u64,
                MAX_FILE_PREFIX_BYTES,
                MAX_FILE_PREFIX_BYTES,
            ),
        ] {
            let (temp, source, _, target) = prefix_fixture(logical_size);
            let runner = Arc::new(MockRunner {
                result: vec![0x5a; expected_length],
                ..MockRunner::default()
            });
            let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
            reader
                .extract_file_prefix(
                    "CASE1",
                    &source,
                    "SOURCE1:tsk:42",
                    logical_size,
                    requested,
                    &target,
                )
                .unwrap();
            assert_eq!(fs::read(&target).unwrap(), vec![0x5a; expected_length]);
            assert!(runner.extractions.lock().unwrap().is_empty());
            let calls = runner.calls.lock().unwrap();
            if expected_length == 0 {
                assert!(calls.is_empty());
            } else {
                assert_eq!(calls.len(), 1);
                assert_eq!((calls[0].1, calls[0].2), (0, expected_length));
                assert_eq!(calls[0].0.address, "99-128-4");
                assert_eq!(calls[0].0.filesystem_offset_sectors, 2048);
                assert_eq!(
                    calls[0].0.segments,
                    vec![PathBuf::from(&source.canonical_path)]
                );
            }
        }

        let (temp, source, _, target) = prefix_fixture(3);
        let runner = Arc::new(MockRunner::default());
        let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
        let error = reader
            .extract_file_prefix(
                "CASE1",
                &source,
                "SOURCE1:tsk:42",
                3,
                MAX_FILE_PREFIX_BYTES + 1,
                &target,
            )
            .unwrap_err();
        assert!(error.to_string().contains("prefix exceeds"));
        assert!(runner.calls.lock().unwrap().is_empty());
        assert!(!target.exists());
    }

    #[test]
    fn prefix_staging_preserves_named_ntfs_and_slack_stream_identity() {
        for slack in [false, true] {
            let (temp, source, catalog, target) = prefix_fixture(4096);
            let connection = Connection::open(&catalog).unwrap();
            let (file_id, logical_size, address, skipped_bytes) = if slack {
                connection
                    .execute_batch(
                        "UPDATE tsk_files SET type=7,size=3054 WHERE obj_id=42;
                     INSERT INTO tsk_files VALUES(41,7,1,128,4,99,0,0,5,1,1,1,1042,'base','/');",
                    )
                    .unwrap();
                ("SOURCE1:tsk:42", 3054, "99-128-4", 1042)
            } else {
                connection
                    .execute_batch(
                        "CREATE TABLE martyrdom_ntfs_usn_streams(
                        fs_obj_id INTEGER,meta_addr INTEGER,attr_type INTEGER,attr_id INTEGER,
                        parent_obj_id INTEGER,name TEXT,size INTEGER
                     );
                     INSERT INTO martyrdom_ntfs_usn_streams
                        VALUES(7,35,128,3,42,'$UsnJrnl:$J',4096);",
                    )
                    .unwrap();
                ("SOURCE1:ntfs-usn:7:35:128:3", 4096, "35-128-3", 0)
            };
            let runner = Arc::new(MockRunner {
                result: b"stream!!".to_vec(),
                ..MockRunner::default()
            });
            let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
            reader.ensure_companion_index("CASE1", &source).unwrap();
            reader
                .extract_file_prefix("CASE1", &source, file_id, logical_size, 8, &target)
                .unwrap();
            assert_eq!(fs::read(&target).unwrap(), b"stream!!");
            let calls = runner.calls.lock().unwrap();
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].0.address, address);
            assert_eq!(calls[0].0.slack, slack);
            assert_eq!(calls[0].0.output_prefix_bytes, skipped_bytes);
            assert_eq!((calls[0].1, calls[0].2), (0, 8));
            drop(calls);
            let rejected = target.with_file_name("wrong-logical-size.bin");
            assert!(
                reader
                    .extract_file_prefix("CASE1", &source, file_id, 8, 8, &rejected)
                    .is_err()
            );
            assert!(!rejected.exists());
            assert_eq!(runner.calls.lock().unwrap().len(), 1);
            assert!(runner.extractions.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn prefix_staging_rejects_short_and_overlong_results_without_leaking_output() {
        for bytes in [b"short".to_vec(), b"overlong!".to_vec()] {
            let (temp, source, _, target) = prefix_fixture(4096);
            let runner = Arc::new(MockRunner {
                result: bytes,
                ..MockRunner::default()
            });
            let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
            let error = reader
                .extract_file_prefix("CASE1", &source, "SOURCE1:tsk:42", 4096, 8, &target)
                .unwrap_err();
            assert!(error.to_string().contains("prefix length mismatch"));
            assert!(!target.exists());
            assert_eq!(runner.calls.lock().unwrap().len(), 1);
            assert!(runner.extractions.lock().unwrap().is_empty());
        }
    }

    struct FailedPrefixRunner {
        replace_target: Option<PathBuf>,
    }

    impl TskCommandRunner for FailedPrefixRunner {
        fn read_range(
            &self,
            _program: &OsStr,
            _invocation: &TskInvocation,
            _offset: u64,
            _length: usize,
            _timeout: Duration,
        ) -> AppResult<Vec<u8>> {
            if let Some(target) = &self.replace_target {
                fs::remove_file(target)?;
                fs::write(target, b"replacement must survive")?;
            }
            Err(AppError::Unavailable(
                "synthetic bounded read failure".into(),
            ))
        }

        fn extract_to(
            &self,
            _program: &OsStr,
            _invocation: &TskInvocation,
            _target: &Path,
            _expected_size: u64,
            _timeout: Duration,
        ) -> AppResult<()> {
            panic!("prefix extraction must never materialize the complete file")
        }
    }

    #[test]
    fn prefix_staging_removes_its_new_target_on_reader_failure() {
        let (temp, source, _, target) = prefix_fixture(4096);
        let reader = TskImageContentReader::with_runner(
            temp.path().to_owned(),
            Arc::new(FailedPrefixRunner {
                replace_target: None,
            }),
        );
        let error = reader
            .extract_file_prefix("CASE1", &source, "SOURCE1:tsk:42", 4096, 8, &target)
            .unwrap_err();
        assert!(error.to_string().contains("synthetic bounded read failure"));
        assert!(!target.exists());
    }

    #[cfg(unix)]
    #[test]
    fn prefix_failure_does_not_remove_a_replacement_for_its_owned_handle() {
        let (temp, source, _, target) = prefix_fixture(4096);
        let reader = TskImageContentReader::with_runner(
            temp.path().to_owned(),
            Arc::new(FailedPrefixRunner {
                replace_target: Some(target.clone()),
            }),
        );
        assert!(
            reader
                .extract_file_prefix("CASE1", &source, "SOURCE1:tsk:42", 4096, 8, &target)
                .is_err()
        );
        assert_eq!(fs::read(target).unwrap(), b"replacement must survive");
    }

    #[test]
    fn prefix_staging_preserves_scope_size_and_catalog_integrity_checks() {
        for (mutation, expected_size, requested, expected_error) in [
            ("", 8, 8, "indexed file size no longer matches"),
            ("", 8, 0, "indexed file size no longer matches"),
            (
                "UPDATE tsk_files SET dir_flags=2 WHERE obj_id=42",
                4096,
                8,
                "unallocated or deleted",
            ),
            (
                "UPDATE tsk_files SET type=6 WHERE obj_id=42",
                4096,
                8,
                "virtual, carved, layout, or derived",
            ),
            (
                "UPDATE tsk_files SET meta_type=2 WHERE obj_id=42",
                4096,
                8,
                "regular filesystem files",
            ),
            (
                "UPDATE tsk_files SET has_layout=1 WHERE obj_id=42",
                4096,
                8,
                "virtual, carved, layout, or derived",
            ),
            (
                "UPDATE tsk_files SET size=-1 WHERE obj_id=42",
                4096,
                8,
                "negative file size",
            ),
            (
                "UPDATE tsk_fs_info SET img_offset=1048577 WHERE obj_id=7",
                4096,
                8,
                "not aligned",
            ),
        ] {
            let (temp, source, catalog, target) = prefix_fixture(4096);
            Connection::open(catalog)
                .unwrap()
                .execute_batch(mutation)
                .unwrap();
            let runner = Arc::new(MockRunner::default());
            let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
            let error = reader
                .extract_file_prefix(
                    "CASE1",
                    &source,
                    "SOURCE1:tsk:42",
                    expected_size,
                    requested,
                    &target,
                )
                .unwrap_err();
            assert!(error.to_string().contains(expected_error), "{error}");
            assert!(runner.calls.lock().unwrap().is_empty());
            assert!(runner.extractions.lock().unwrap().is_empty());
            assert!(!target.exists());
        }

        let (temp, source, _, target) = prefix_fixture(4096);
        let runner = Arc::new(MockRunner::default());
        let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
        for (case_id, file_id) in [("OTHER", "SOURCE1:tsk:42"), ("CASE1", "OTHER:tsk:42")] {
            assert!(
                reader
                    .extract_file_prefix(case_id, &source, file_id, 4096, 8, &target)
                    .is_err()
            );
        }
        assert!(runner.calls.lock().unwrap().is_empty());
        assert!(!target.exists());
    }

    #[test]
    fn prefix_staging_never_overwrites_existing_or_escaped_targets() {
        let (temp, source, _, target) = prefix_fixture(4096);
        let runner = Arc::new(MockRunner::default());
        let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
        fs::write(&target, b"existing target must survive").unwrap();
        assert!(
            reader
                .extract_file_prefix("CASE1", &source, "SOURCE1:tsk:42", 4096, 8, &target)
                .is_err()
        );
        assert_eq!(fs::read(&target).unwrap(), b"existing target must survive");
        let escaped = temp.path().join("escaped-prefix.bin");
        assert!(
            reader
                .extract_file_prefix("CASE1", &source, "SOURCE1:tsk:42", 4096, 8, &escaped)
                .is_err()
        );
        assert!(!escaped.exists());
        assert!(runner.calls.lock().unwrap().is_empty());
        assert!(runner.extractions.lock().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn prefix_staging_refuses_live_and_dangling_target_symlinks() {
        let (temp, source, _, target) = prefix_fixture(4096);
        let runner = Arc::new(MockRunner::default());
        let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
        let outside = temp.path().join("outside.bin");
        fs::write(&outside, b"outside must survive").unwrap();
        let missing = temp.path().join("missing.bin");
        for destination in [&outside, &missing] {
            std::os::unix::fs::symlink(destination, &target).unwrap();
            assert!(
                reader
                    .extract_file_prefix("CASE1", &source, "SOURCE1:tsk:42", 4096, 8, &target)
                    .is_err()
            );
            assert!(
                fs::symlink_metadata(&target)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            fs::remove_file(&target).unwrap();
        }
        assert_eq!(fs::read(&outside).unwrap(), b"outside must survive");
        assert!(!temp.path().join("missing.bin").exists());
        assert!(runner.calls.lock().unwrap().is_empty());
        assert!(runner.extractions.lock().unwrap().is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prefix_staging_uses_only_the_verified_derived_raw_representation() {
        use serde_json::json;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let (temp, mut source, _, target) = prefix_fixture(4096);
        let image = temp.path().join("synthetic.vmdk");
        let mut header = vec![0_u8; 65536];
        header[..4].copy_from_slice(b"KDMV");
        header[4..8].copy_from_slice(&3_u32.to_le_bytes());
        header[8..12].copy_from_slice(&0x30001_u32.to_le_bytes());
        header[12..20].copy_from_slice(&2048_u64.to_le_bytes());
        header[77..79].copy_from_slice(&1_u16.to_le_bytes());
        fs::write(&image, header).unwrap();
        fs::set_permissions(&image, fs::Permissions::from_mode(0o600)).unwrap();
        source.path = image.display().to_string();
        source.canonical_path = image.canonicalize().unwrap().display().to_string();
        let root = temp
            .path()
            .join("cases/CASE1/sources/SOURCE1/image-representation");
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let raw = root.join("disk.raw");
        fs::write(&raw, vec![0_u8; 1024 * 1024]).unwrap();
        fs::set_permissions(&raw, fs::Permissions::from_mode(0o600)).unwrap();
        let metadata = |info: fs::Metadata| {
            json!({
                "device":info.dev(), "inode":info.ino(), "uid":info.uid(),
                "mode":info.mode() & 0o7777, "links":info.nlink(), "bytes":info.len(),
                "atimeNs":info.atime() * 1_000_000_000 + info.atime_nsec(),
                "mtimeNs":info.mtime() * 1_000_000_000 + info.mtime_nsec(),
                "ctimeNs":info.ctime() * 1_000_000_000 + info.ctime_nsec(),
            })
        };
        let manifest = json!({
            "schemaVersion":1, "profile":"standalone-streamOptimized-v1",
            "caseId":"CASE1", "sourceId":"SOURCE1", "sourcePath":source.canonical_path,
            "source":metadata(fs::metadata(&image).unwrap()),
            "raw":metadata(fs::metadata(&raw).unwrap()),
            "sourceSha256":"a".repeat(64), "stagedSha256":"a".repeat(64),
            "rawSha256":"b".repeat(64), "probe":{"verified":true},
            "execution":{"verified":true}, "nativeHeader":{"virtualBytes":1024 * 1024},
        });
        let manifest_path = root.join("manifest.json");
        fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600)).unwrap();
        let runner = Arc::new(MockRunner {
            result: b"prefix!!".to_vec(),
            ..MockRunner::default()
        });
        let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
        reader
            .extract_file_prefix("CASE1", &source, "SOURCE1:tsk:42", 4096, 8, &target)
            .unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"prefix!!");
        let calls = runner.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0.segments, vec![raw]);
        assert_eq!(calls[0].0.image_type.as_deref(), Some("raw"));
        drop(calls);
        assert!(runner.extractions.lock().unwrap().is_empty());

        // No fallback to the sparse original if the durable representation is
        // incomplete, including empty-prefix requests that do not start TSK.
        fs::remove_file(&manifest_path).unwrap();
        let failed_target = target.with_file_name("refused-prefix.bin");
        for requested in [0, 8] {
            assert!(
                reader
                    .extract_file_prefix(
                        "CASE1",
                        &source,
                        "SOURCE1:tsk:42",
                        4096,
                        requested,
                        &failed_target,
                    )
                    .is_err()
            );
            assert!(!failed_target.exists());
        }
        assert_eq!(runner.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn slack_base_index_matches_exact_query_and_preserves_stream_boundaries() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        fs::create_dir_all(&workspace).unwrap();
        let catalog = workspace.join("tsk.sqlite");
        create_catalog(&catalog, 1, 7);
        let connection = Connection::open(&catalog).unwrap();
        connection.execute_batch(
            "INSERT INTO tsk_files VALUES(43,7,1,128,4,99,0,0,5,1,1,1,2048,'second-base','/');
             INSERT INTO tsk_files VALUES(30,7,1,128,5,99,0,0,5,1,1,1,2222,'other-stream','/');
             INSERT INTO tsk_files VALUES(31,8,1,128,4,99,0,0,5,1,1,1,3333,'other-fs','/');
             INSERT INTO tsk_files VALUES(32,7,1,128,4,100,0,0,5,1,1,1,4444,'other-inode','/');
             INSERT INTO tsk_files VALUES(50,7,1,NULL,NULL,101,0,0,5,1,1,1,512,'missing-attrs','/');
             INSERT INTO tsk_files VALUES(51,7,1,NULL,NULL,101,7,0,5,1,1,1,3584,'missing-attrs-slack','/');
             INSERT INTO tsk_files VALUES(60,7,1,NULL,7,102,0,0,5,1,1,1,256,'missing-type','/');
             INSERT INTO tsk_files VALUES(61,7,1,NULL,7,102,7,0,5,1,1,1,3840,'missing-type-slack','/');
             INSERT INTO tsk_files VALUES(70,7,1,128,NULL,103,0,0,5,1,1,1,768,'missing-id','/');
             INSERT INTO tsk_files VALUES(71,7,1,128,NULL,103,7,0,5,1,1,1,3328,'missing-id-slack','/');
             INSERT INTO tsk_files VALUES(80,7,1,128,1,104,0,0,5,1,1,1,900,'stream-one','/');
             INSERT INTO tsk_files VALUES(81,7,1,128,2,104,0,0,5,1,1,1,1000,'stream-two','/');
             INSERT INTO tsk_files VALUES(82,7,1,128,1,104,7,0,5,1,1,1,3196,'stream-one-slack','/');
             INSERT INTO tsk_files VALUES(83,7,1,128,2,104,7,0,5,1,1,1,3096,'stream-two-slack','/');"
        ).unwrap();
        let image = temp.path().join("evidence.img");
        fs::write(&image, b"original synthetic image must not change").unwrap();
        let image_source = source("CASE1", "SOURCE1", &image.canonicalize().unwrap());
        let reader = TskImageContentReader::with_runner(
            temp.path().to_owned(),
            Arc::new(MockRunner::default()),
        );
        let mut reference = None;
        let mut reference_errors = None;
        for indexed in [false, true] {
            if indexed {
                reader
                    .ensure_companion_index("CASE1", &image_source)
                    .unwrap();
                reader
                    .ensure_companion_index("CASE1", &image_source)
                    .unwrap();
                // The upgrade uses a separate connection. EXPLAIN does not
                // execute the query's schema-cookie check, so a fixture writer
                // opened before the upgrade can explain a stale cached schema.
                // Match load_invocation: inspect the exact production SQL on a
                // fresh read-only connection that observes the completed index.
                let plan_connection = Connection::open_with_flags(
                    &catalog,
                    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )
                .unwrap();
                let mut statement = plan_connection
                    .prepare(&format!("EXPLAIN QUERY PLAN {LOAD_INVOCATION_SQL}"))
                    .unwrap();
                let plan = statement
                    .query_map([42], |row| row.get::<_, String>(3))
                    .unwrap()
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                let base_plan = plan
                    .iter()
                    .find(|step| step.contains("martyrdom_slack_base_by_stream"))
                    .unwrap_or_else(|| {
                        panic!(
                            "exact slack-base index must be used by the production query: {plan:?}"
                        )
                    });
                assert!(base_plan.contains("fs_obj_id=?"), "{plan:?}");
                assert!(base_plan.contains("meta_addr=?"), "{plan:?}");
                assert_eq!(base_plan.matches("<expr>=?").count(), 2, "{plan:?}");
                assert!(
                    !plan.iter().any(|step| step.contains("TEMP B-TREE")),
                    "{plan:?}"
                );
            }
            let invocations = [
                (42, 3054, 1042, "99-128-4"),
                (51, 3584, 512, "101"),
                (61, 3840, 256, "102"),
                (71, 3328, 768, "103"),
                (82, 3196, 900, "104-128-1"),
                (83, 3096, 1000, "104-128-2"),
            ]
            .into_iter()
            .map(|(id, size, prefix, address)| {
                let invocation = load_invocation(&catalog, id, size).unwrap();
                assert!(invocation.slack);
                assert_eq!(invocation.output_prefix_bytes, prefix);
                assert_eq!(invocation.address, address);
                invocation
            })
            .collect::<Vec<_>>();
            if let Some(expected) = &reference {
                assert_eq!(&invocations, expected);
            } else {
                reference = Some(invocations);
            }
            let mut errors = vec![load_invocation(&catalog, 42, 3053).unwrap_err().to_string()];
            for (mutation, restore, expected) in [
                (
                    "UPDATE tsk_files SET dir_flags=2 WHERE obj_id=42",
                    "UPDATE tsk_files SET dir_flags=1 WHERE obj_id=42",
                    "unallocated or deleted",
                ),
                (
                    "UPDATE tsk_files SET type=6 WHERE obj_id=42",
                    "UPDATE tsk_files SET type=7 WHERE obj_id=42",
                    "virtual, carved, layout, or derived",
                ),
                (
                    "UPDATE tsk_files SET meta_addr=500 WHERE obj_id IN (41,43)",
                    "UPDATE tsk_files SET meta_addr=99 WHERE obj_id IN (41,43)",
                    "no matching allocated base file",
                ),
                (
                    "UPDATE tsk_files SET size=-1 WHERE obj_id=41",
                    "UPDATE tsk_files SET size=1042 WHERE obj_id=41",
                    "no matching allocated base file",
                ),
                (
                    "UPDATE tsk_fs_info SET img_offset=1048577 WHERE obj_id=7",
                    "UPDATE tsk_fs_info SET img_offset=1048576 WHERE obj_id=7",
                    "not aligned",
                ),
            ] {
                connection.execute_batch(mutation).unwrap();
                let error = load_invocation(&catalog, 42, 3054).unwrap_err().to_string();
                connection.execute_batch(restore).unwrap();
                assert!(error.contains(expected), "{error}");
                errors.push(error);
            }
            if let Some(expected) = &reference_errors {
                assert_eq!(&errors, expected);
            } else {
                reference_errors = Some(errors);
            }
        }
        assert_eq!(
            fs::read(&image).unwrap(),
            b"original synthetic image must not change"
        );
    }

    #[test]
    fn catalog_metadata_drives_exact_bounded_icat_invocation() {
        let temp = tempdir().unwrap();
        let case_id = "CASE1";
        let source_id = "SOURCE1";
        let workspace = temp
            .path()
            .join("cases")
            .join(case_id)
            .join("sources")
            .join(source_id);
        std::fs::create_dir_all(&workspace).unwrap();
        create_catalog(&workspace.join("tsk.sqlite"), 1, 0);
        let image = temp.path().join("evidence.E01");
        std::fs::write(&image, b"image").unwrap();
        let runner = Arc::new(MockRunner {
            calls: Mutex::new(Vec::new()),
            extractions: Mutex::new(Vec::new()),
            directory_calls: Mutex::new(Vec::new()),
            block_extractions: Mutex::new(Vec::new()),
            result: b"eightbyt".to_vec(),
            directory_result: Vec::new(),
            extract_error: None,
        });
        let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());

        let bytes = reader
            .read_range(
                case_id,
                &source(case_id, source_id, &image.canonicalize().unwrap()),
                "SOURCE1:tsk:42",
                4096,
                2048,
                8,
            )
            .unwrap();
        assert_eq!(bytes, b"eightbyt");
        let calls = runner.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0.sector_size, 512);
        assert_eq!(calls[0].0.filesystem_offset_sectors, 2048);
        assert_eq!(calls[0].0.address, "99-128-4");
        assert!(!calls[0].0.slack);
        assert_eq!(calls[0].0.output_prefix_bytes, 0);
        assert_eq!(calls[0].0.segments, vec![image.canonicalize().unwrap()]);
        assert_eq!((calls[0].1, calls[0].2), (2048, 8));
    }

    #[test]
    fn deleted_preview_is_range_only_and_rejects_reused_or_ambiguous_inodes() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        std::fs::create_dir_all(&workspace).unwrap();
        let catalog = workspace.join("tsk.sqlite");
        create_deleted_catalog(&catalog);
        let image = temp.path().join("evidence.img");
        std::fs::write(&image, b"image").unwrap();
        let runner = Arc::new(MockRunner {
            result: b"eted".to_vec(),
            ..MockRunner::default()
        });
        let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
        let source = source("CASE1", "SOURCE1", &image.canonicalize().unwrap());
        let id = "SOURCE1:tsk:60";
        let preview = |id: &str, size, offset| {
            reader.read_deleted_preview("CASE1", &source, id, size, offset, 4)
        };
        assert_eq!(preview(id, 12, 3).unwrap(), b"eted");
        assert!(reader.read_range("CASE1", &source, id, 12, 3, 4).is_err());
        assert!(preview("OTHER:tsk:60", 12, 3).is_err());
        assert!(preview(id, 11, 3).is_err());
        assert!(preview(id, 12, 10).is_err());
        let db = Connection::open(&catalog).unwrap();
        for change in [
            "meta_flags=5",
            "dir_flags=1",
            "meta_flags=7",
            "type=7",
            "has_layout=1",
            "meta_type=2",
            "attr_id=NULL",
        ] {
            db.execute_batch(&format!("UPDATE tsk_files SET {change}"))
                .unwrap();
            assert!(preview(id, 12, 3).is_err(), "{change}");
            db.execute_batch(
                "UPDATE tsk_files SET meta_flags=6, dir_flags=2, type=0,
                 has_layout=0, meta_type=1, attr_id=3",
            )
            .unwrap();
        }
        db.execute_batch(
            "INSERT INTO tsk_files VALUES(61,7,1,128,3,58,5,0,0,0,1,1,5,12,'new','/')",
        )
        .unwrap();
        assert!(preview(id, 12, 3).is_err());
        let calls = runner.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].0.recover_deleted);
        assert_eq!(calls[0].0.address, "58-128-3");
        assert_eq!((calls[0].1, calls[0].2), (3, 4));
        assert!(runner.extractions.lock().unwrap().is_empty());
    }

    #[test]
    fn enumerates_and_stages_one_exact_deleted_regular_stream() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        std::fs::create_dir_all(workspace.join("techniques/run/input-000000")).unwrap();
        create_deleted_catalog(&workspace.join("tsk.sqlite"));
        let image = temp.path().join("evidence.img");
        std::fs::write(&image, b"image").unwrap();
        let runner = Arc::new(MockRunner {
            result: b"deleted-data".to_vec(),
            ..MockRunner::default()
        });
        let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
        let source = source("CASE1", "SOURCE1", &image.canonicalize().unwrap());

        let candidates = reader
            .deleted_file_candidates("CASE1", &source, 10, 1024, 1024)
            .unwrap();
        assert_eq!(
            candidates,
            vec![DeletedFileCandidate {
                id: "tsk-deleted:60:7:58:128:3".into(),
                source_object_id: 60,
                filesystem_id: "tsk-fs:7".into(),
                filesystem_offset_sectors: 2048,
                sector_size: 512,
                metadata_address: 58,
                metadata_sequence: Some(4),
                attribute_type: Some(128),
                attribute_id: Some(3),
                logical_path: "/Users/Alice/deleted.txt".into(),
                name: "deleted.txt".into(),
                size: 12,
            }]
        );
        let target = workspace.join("techniques/run/input-000000/recovered.bin");
        reader
            .extract_deleted_file("CASE1", &source, &candidates[0], 12, &target)
            .unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"deleted-data");
        let calls = runner.extractions.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0.address, "58-128-3");
        assert_eq!(calls[0].0.filesystem_offset_sectors, 2048);
        assert_eq!(calls[0].0.sector_size, 512);
        assert!(calls[0].0.recover_deleted);
        assert!(!calls[0].0.slack);
        assert_eq!(calls[0].0.segments, vec![image.canonicalize().unwrap()]);
    }

    #[test]
    fn deleted_file_candidates_escape_non_utf8_catalog_paths() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        std::fs::create_dir_all(&workspace).unwrap();
        let catalog = workspace.join("tsk.sqlite");
        create_deleted_catalog(&catalog);
        Connection::open(&catalog)
            .unwrap()
            .execute_batch(
                "UPDATE tsk_files SET \
                    name=CAST(X'41ff00' AS TEXT), \
                    parent_path=CAST(X'2f55736572732fff2f' AS TEXT) \
                 WHERE obj_id=60;",
            )
            .unwrap();
        let image = temp.path().join("evidence.img");
        std::fs::write(&image, b"image").unwrap();
        let reader = TskImageContentReader::with_runner(
            temp.path().to_owned(),
            Arc::new(MockRunner::default()),
        );

        let candidates = reader
            .deleted_file_candidates(
                "CASE1",
                &source("CASE1", "SOURCE1", &image.canonicalize().unwrap()),
                10,
                1024,
                1024,
            )
            .unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].name, "__tsk_raw_hex_41ff00__");
        assert_eq!(
            candidates[0].logical_path,
            "/Users/__tsk_raw_hex_ff__/__tsk_raw_hex_41ff00__"
        );
    }

    #[test]
    fn deleted_file_boundary_rejects_ambiguous_forged_and_oversized_streams() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        std::fs::create_dir_all(workspace.join("techniques/run/input-000000")).unwrap();
        let catalog = workspace.join("tsk.sqlite");
        create_deleted_catalog(&catalog);
        let image = temp.path().join("evidence.img");
        std::fs::write(&image, b"image").unwrap();
        let runner = Arc::new(MockRunner::default());
        let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
        let source = source("CASE1", "SOURCE1", &image.canonicalize().unwrap());
        let candidate = reader
            .deleted_file_candidates("CASE1", &source, 10, 1024, 1024)
            .unwrap()
            .remove(0);
        Connection::open(&catalog)
            .unwrap()
            .execute(
                "INSERT INTO tsk_files VALUES(
                    61,7,1,128,4,58,4,0,0,0,1,2,6,4,
                    'deleted.txt:ads','/Users/Alice/'
                )",
                [],
            )
            .unwrap();
        assert!(
            reader
                .deleted_file_candidates("CASE1", &source, 10, 1024, 1024)
                .unwrap()
                .is_empty()
        );

        let target = workspace.join("techniques/run/input-000000/recovered.bin");
        let error = reader
            .extract_deleted_file("CASE1", &source, &candidate, 11, &target)
            .unwrap_err();
        assert!(error.to_string().contains("staging limit"));
        let error = reader
            .extract_deleted_file("CASE1", &source, &candidate, 12, &target)
            .unwrap_err();
        assert!(matches!(error, AppError::NotFound(_)));
        assert!(runner.extractions.lock().unwrap().is_empty());
        assert!(!target.exists());
    }

    #[test]
    fn enumerates_and_stages_exact_aligned_unallocated_layout_ranges() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        std::fs::create_dir_all(workspace.join("techniques/run/input-000000")).unwrap();
        create_unallocated_catalog(&workspace.join("tsk.sqlite"));
        let image = temp.path().join("evidence.img");
        std::fs::write(&image, b"image").unwrap();
        let runner = Arc::new(MockRunner::default());
        let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
        let source = source("CASE1", "SOURCE1", &image.canonicalize().unwrap());

        let ranges = reader
            .contiguous_unallocated_ranges("CASE1", &source)
            .unwrap();
        assert_eq!(
            ranges,
            vec![UnallocatedRange {
                id: "tsk-unallocated:50:0".into(),
                source_offset: 73728,
                length: 8192,
            }]
        );
        let target = workspace.join("techniques/run/input-000000/unallocated-000000.bin");
        reader
            .extract_unallocated_range("CASE1", &source, &ranges[0], 8192, &target)
            .unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), vec![0x6a; 8192]);
        let calls = runner.block_extractions.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0.segments, vec![image.canonicalize().unwrap()]);
        assert_eq!(calls[0].0.image_type, None);
        assert_eq!(calls[0].0.sector_size, 512);
        assert_eq!(calls[0].0.filesystem_offset_sectors, 128);
        assert_eq!(calls[0].0.block_size, 4096);
        assert_eq!(calls[0].0.block_address, 2);
        assert_eq!(calls[0].0.block_count, 2);
        assert_eq!(calls[0].2, 8192);
    }

    #[test]
    fn unallocated_range_name_filter_keeps_ascii_case_and_literal_underscore() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("tsk.sqlite");
        create_unallocated_catalog(&catalog);
        let connection = Connection::open(&catalog).unwrap();
        for (name, expected) in [
            ("Unalloc_49_73728_81920", 1),
            ("unalloc_49_73728_81920", 1),
            ("UNALLOC_49_73728_81920", 1),
            ("UnallocX49_73728_81920", 0),
            ("Unalloc49_73728_81920", 0),
        ] {
            connection
                .execute("UPDATE tsk_files SET name=?1 WHERE obj_id=50", [name])
                .unwrap();
            assert_eq!(
                load_verified_unallocated_ranges(&catalog).unwrap().len(),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn unallocated_ranges_reject_misalignment_overlap_and_layout_size_mismatch() {
        for (sql, expected) in [
            (
                "UPDATE tsk_file_layout SET byte_start=73729 WHERE obj_id=50",
                "not aligned",
            ),
            (
                "UPDATE tsk_files SET size=4096 WHERE obj_id=50",
                "does not match",
            ),
            (
                "INSERT INTO tsk_files VALUES(51,7,1,4,1,5,1,2,2,4096,'Unalloc_49_77824_81920');
                 INSERT INTO tsk_file_layout VALUES(51,77824,4096,0);",
                "overlap",
            ),
            (
                "UPDATE tsk_files SET size=12288 WHERE obj_id=50;
                 INSERT INTO tsk_file_layout VALUES(50,81920,4096,0);",
                "duplicated",
            ),
        ] {
            let temp = tempdir().unwrap();
            let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
            std::fs::create_dir_all(&workspace).unwrap();
            let catalog = workspace.join("tsk.sqlite");
            create_unallocated_catalog(&catalog);
            Connection::open(&catalog)
                .unwrap()
                .execute_batch(sql)
                .unwrap();
            let image = temp.path().join("evidence.img");
            std::fs::write(&image, b"image").unwrap();
            let reader = TskImageContentReader::with_runner(
                temp.path().to_owned(),
                Arc::new(MockRunner::default()),
            );
            let error = reader
                .contiguous_unallocated_ranges(
                    "CASE1",
                    &source("CASE1", "SOURCE1", &image.canonicalize().unwrap()),
                )
                .unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    #[test]
    fn unallocated_staging_rejects_forged_or_oversized_ranges_before_blkcat() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        std::fs::create_dir_all(workspace.join("techniques/run/input-000000")).unwrap();
        create_unallocated_catalog(&workspace.join("tsk.sqlite"));
        let image = temp.path().join("evidence.img");
        std::fs::write(&image, b"image").unwrap();
        let runner = Arc::new(MockRunner::default());
        let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
        let source = source("CASE1", "SOURCE1", &image.canonicalize().unwrap());
        let range = reader
            .contiguous_unallocated_ranges("CASE1", &source)
            .unwrap()
            .remove(0);
        let target = workspace.join("techniques/run/input-000000/range.bin");

        let mut forged = range.clone();
        forged.source_offset += 4096;
        let error = reader
            .extract_unallocated_range("CASE1", &source, &forged, 8192, &target)
            .unwrap_err();
        assert!(error.to_string().contains("no longer matches"));
        let error = reader
            .extract_unallocated_range("CASE1", &source, &range, 4096, &target)
            .unwrap_err();
        assert!(error.to_string().contains("staging limit"));
        assert!(runner.block_extractions.lock().unwrap().is_empty());
        assert!(!target.exists());
    }

    #[test]
    fn discovers_catalogs_and_stages_exact_allocated_ntfs_usn_stream() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        std::fs::create_dir_all(workspace.join("techniques/run/input-000000")).unwrap();
        let catalog = workspace.join("tsk.sqlite");
        create_catalog(&catalog, 1, 0);
        let connection = Connection::open(&catalog).unwrap();
        connection
            .execute(
                "INSERT INTO tsk_files(
                    obj_id,fs_obj_id,data_source_obj_id,attr_type,attr_id,meta_addr,type,
                    has_layout,dir_type,meta_type,dir_flags,meta_flags,size,name,parent_path
                 ) VALUES(43,7,1,144,4,11,0,0,3,2,1,1,448,'$Extend','/')",
                [],
            )
            .unwrap();
        drop(connection);
        let image = temp.path().join("evidence.img");
        std::fs::write(&image, b"image").unwrap();
        let runner = Arc::new(MockRunner {
            calls: Mutex::new(Vec::new()),
            extractions: Mutex::new(Vec::new()),
            directory_calls: Mutex::new(Vec::new()),
            block_extractions: Mutex::new(Vec::new()),
            result: vec![0x5a; 4096],
            directory_result: b"r/r 35-128-3:\t$UsnJrnl:$J\t2020-01-01 00:00:00 (UTC)\t2020-01-01 00:00:00 (UTC)\t2020-01-01 00:00:00 (UTC)\t2020-01-01 00:00:00 (UTC)\t4096\t0\t0\n".to_vec(),
            extract_error: None,
        });
        let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
        let source = source("CASE1", "SOURCE1", &image.canonicalize().unwrap());

        let streams = reader.ntfs_usn_journal_streams("CASE1", &source).unwrap();
        assert_eq!(
            streams,
            vec![ImageNamedStream {
                file_id: "SOURCE1:ntfs-usn:7:35:128:3".into(),
                parent_file_id: Some("SOURCE1:tsk:43".into()),
                name: "$UsnJrnl:$J".into(),
                source_path: "$Extend/$UsnJrnl:$J".into(),
                size: 4096,
            }]
        );
        let directory_calls = runner.directory_calls.lock().unwrap();
        assert_eq!(directory_calls.len(), 1);
        assert_eq!(directory_calls[0].filesystem_offset_sectors, 2048);
        assert_eq!(directory_calls[0].sector_size, 512);
        assert_eq!(directory_calls[0].metadata_address, 11);
        assert_eq!(
            directory_calls[0].segments,
            vec![image.canonicalize().unwrap()]
        );
        drop(directory_calls);

        assert_eq!(
            reader.ntfs_usn_journal_streams("CASE1", &source).unwrap(),
            streams
        );
        assert_eq!(runner.directory_calls.lock().unwrap().len(), 1);

        let target = workspace.join("techniques/run/input-000000/UsnJrnl-J.bin");
        reader
            .extract_file(
                "CASE1",
                &source,
                "SOURCE1:ntfs-usn:7:35:128:3",
                4096,
                &target,
            )
            .unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), vec![0x5a; 4096]);
        let extractions = runner.extractions.lock().unwrap();
        assert_eq!(extractions.len(), 1);
        assert_eq!(extractions[0].0.address, "35-128-3");
        assert_eq!(extractions[0].0.filesystem_offset_sectors, 2048);
    }

    #[test]
    fn reuses_an_exact_allocated_usn_stream_already_present_in_tsk_catalog() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        std::fs::create_dir_all(&workspace).unwrap();
        let catalog = workspace.join("tsk.sqlite");
        create_catalog(&catalog, 1, 0);
        let connection = Connection::open(&catalog).unwrap();
        connection
            .execute_batch(
                "INSERT INTO tsk_files VALUES(43,7,1,144,4,11,0,0,3,2,1,1,448,'$Extend','/');
                 INSERT INTO tsk_files VALUES(44,7,1,128,3,35,0,0,5,1,1,1,4096,'$UsnJrnl:$J','/$Extend/');",
            )
            .unwrap();
        drop(connection);
        let image = temp.path().join("evidence.img");
        std::fs::write(&image, b"image").unwrap();
        let runner = Arc::new(MockRunner::default());
        let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
        let streams = reader
            .ntfs_usn_journal_streams(
                "CASE1",
                &source("CASE1", "SOURCE1", &image.canonicalize().unwrap()),
            )
            .unwrap();
        assert_eq!(
            streams,
            vec![ImageNamedStream {
                file_id: "SOURCE1:tsk:44".into(),
                parent_file_id: Some("SOURCE1:tsk:43".into()),
                name: "$UsnJrnl:$J".into(),
                source_path: "$Extend/$UsnJrnl:$J".into(),
                size: 4096,
            }]
        );
        assert!(runner.directory_calls.lock().unwrap().is_empty());
    }

    #[test]
    fn usn_stream_parser_rejects_substitutes_and_malformed_exact_entries() {
        assert_eq!(
            parse_fls_usn_stream(b"r/r 2-128-1:\t$LogFile\t0\t0\t0\t0\t65536\t0\t0\n").unwrap(),
            None
        );
        let error = parse_fls_usn_stream(b"d/d 35-128-3:\t$UsnJrnl:$J\t0\t0\t0\t0\t4096\t0\t0\n")
            .unwrap_err();
        assert!(error.to_string().contains("non-regular"));
    }

    #[test]
    fn rejects_unallocated_and_virtual_catalog_objects_before_running_icat() {
        for (flags, database_type, expected) in [
            (2, 0, "unallocated or deleted"),
            (1, 6, "virtual, carved, layout, or derived"),
        ] {
            let temp = tempdir().unwrap();
            let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
            std::fs::create_dir_all(&workspace).unwrap();
            create_catalog(&workspace.join("tsk.sqlite"), flags, database_type);
            let image = temp.path().join("evidence.img");
            std::fs::write(&image, b"image").unwrap();
            let runner = Arc::new(MockRunner::default());
            let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
            let error = reader
                .read_range(
                    "CASE1",
                    &source("CASE1", "SOURCE1", &image.canonicalize().unwrap()),
                    "SOURCE1:tsk:42",
                    4096,
                    0,
                    8,
                )
                .unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
            assert!(runner.calls.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn slack_pseudo_file_uses_icat_slack_and_skips_logical_file_bytes() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        std::fs::create_dir_all(&workspace).unwrap();
        create_catalog(&workspace.join("tsk.sqlite"), 1, 7);
        let image = temp.path().join("evidence.img");
        std::fs::write(&image, b"image").unwrap();
        let runner = Arc::new(MockRunner {
            calls: Mutex::new(Vec::new()),
            extractions: Mutex::new(Vec::new()),
            directory_calls: Mutex::new(Vec::new()),
            block_extractions: Mutex::new(Vec::new()),
            result: b"slack".to_vec(),
            directory_result: Vec::new(),
            extract_error: None,
        });
        let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());

        let bytes = reader
            .read_range(
                "CASE1",
                &source("CASE1", "SOURCE1", &image.canonicalize().unwrap()),
                "SOURCE1:tsk:42",
                3054,
                12,
                5,
            )
            .unwrap();
        assert_eq!(bytes, b"slack");
        let calls = runner.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].0.slack);
        assert_eq!(calls[0].0.output_prefix_bytes, 1042);
        assert_eq!((calls[0].1, calls[0].2), (12, 5));
    }

    #[test]
    fn slack_catalog_still_requires_matching_base_file() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("tsk.sqlite");
        create_catalog(&catalog, 1, 7);
        let original = load_invocation(&catalog, 42, 3054).unwrap();
        assert_eq!(original.output_prefix_bytes, 1042);
        Connection::open(&catalog)
            .unwrap()
            .execute("DELETE FROM tsk_files WHERE obj_id=41", [])
            .unwrap();
        let error = load_invocation(&catalog, 42, 3054).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("slack pseudo-file has no matching allocated base file"),
            "{error}"
        );
    }

    #[test]
    fn streams_exact_file_to_controlled_staging_path() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        std::fs::create_dir_all(workspace.join("techniques/run/input-000000")).unwrap();
        create_catalog(&workspace.join("tsk.sqlite"), 1, 0);
        let image = temp.path().join("evidence.img");
        std::fs::write(&image, b"image").unwrap();
        let runner = Arc::new(MockRunner {
            calls: Mutex::new(Vec::new()),
            extractions: Mutex::new(Vec::new()),
            directory_calls: Mutex::new(Vec::new()),
            block_extractions: Mutex::new(Vec::new()),
            result: vec![0x5a; 4096],
            directory_result: Vec::new(),
            extract_error: None,
        });
        let reader = TskImageContentReader::with_runner(temp.path().to_owned(), runner.clone());
        let target = workspace.join("techniques/run/input-000000/History");

        reader
            .extract_file(
                "CASE1",
                &source("CASE1", "SOURCE1", &image.canonicalize().unwrap()),
                "SOURCE1:tsk:42",
                4096,
                &target,
            )
            .unwrap();
        assert_eq!(std::fs::metadata(&target).unwrap().len(), 4096);
        assert_eq!(std::fs::read(&target).unwrap(), vec![0x5a; 4096]);
        let extractions = runner.extractions.lock().unwrap();
        assert_eq!(extractions.len(), 1);
        assert_eq!(extractions[0].2, 4096);
        drop(extractions);

        let failing_runner = Arc::new(MockRunner {
            calls: Mutex::new(Vec::new()),
            extractions: Mutex::new(Vec::new()),
            directory_calls: Mutex::new(Vec::new()),
            block_extractions: Mutex::new(Vec::new()),
            result: Vec::new(),
            directory_result: Vec::new(),
            extract_error: Some("synthetic extraction failure".into()),
        });
        let failing_reader =
            TskImageContentReader::with_runner(temp.path().to_owned(), failing_runner);
        let failed_target = workspace.join("techniques/run/input-000000/failed-History");
        assert!(
            failing_reader
                .extract_file(
                    "CASE1",
                    &source("CASE1", "SOURCE1", &image.canonicalize().unwrap()),
                    "SOURCE1:tsk:42",
                    4096,
                    &failed_target,
                )
                .is_err()
        );
        assert!(
            !failed_target.exists(),
            "partial staged file must be removed"
        );

        let escaped = temp.path().join("escaped");
        let error = reader
            .extract_file(
                "CASE1",
                &source("CASE1", "SOURCE1", &image.canonicalize().unwrap()),
                "SOURCE1:tsk:42",
                4096,
                &escaped,
            )
            .unwrap_err();
        assert!(error.to_string().contains("controlled staging root"));
        assert_eq!(runner.extractions.lock().unwrap().len(), 1);
    }

    #[test]
    fn finds_allocated_same_directory_sqlite_companions() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        std::fs::create_dir_all(&workspace).unwrap();
        let catalog = workspace.join("tsk.sqlite");
        create_catalog(&catalog, 1, 0);
        let connection = Connection::open(&catalog).unwrap();
        connection.execute_batch(
            "UPDATE tsk_files SET name='Extension Cookies' WHERE obj_id=42;
             INSERT INTO tsk_files(obj_id,fs_obj_id,data_source_obj_id,attr_type,attr_id,meta_addr,type,has_layout,dir_type,meta_type,dir_flags,meta_flags,size,name,parent_path)
             VALUES(43,7,1,128,4,100,0,0,5,1,1,5,200,'Extension Cookies-wal','/profile/');
             INSERT INTO tsk_files(obj_id,fs_obj_id,data_source_obj_id,attr_type,attr_id,meta_addr,type,has_layout,dir_type,meta_type,dir_flags,meta_flags,size,name,parent_path)
             VALUES(44,7,1,128,4,101,0,0,5,1,1,5,32,'Extension Cookies-shm','/profile/');
             INSERT INTO tsk_files(obj_id,fs_obj_id,data_source_obj_id,attr_type,attr_id,meta_addr,type,has_layout,dir_type,meta_type,dir_flags,meta_flags,size,name,parent_path)
             VALUES(45,7,1,128,4,102,0,0,5,1,2,2,99,'Extension Cookies-journal','/profile/');",
        ).unwrap();
        drop(connection);
        let image = temp.path().join("evidence.img");
        std::fs::write(&image, b"image").unwrap();
        let reader = TskImageContentReader::with_runner(
            temp.path().to_owned(),
            Arc::new(MockRunner::default()),
        );

        let image_source = source("CASE1", "SOURCE1", &image.canonicalize().unwrap());
        let companions_before = reader
            .sqlite_companions("CASE1", &image_source, "SOURCE1:tsk:42")
            .unwrap();
        reader
            .ensure_companion_index("CASE1", &image_source)
            .unwrap();
        reader
            .ensure_companion_index("CASE1", &image_source)
            .unwrap();
        let plan: String = Connection::open(&catalog)
            .unwrap()
            .query_row(
                "EXPLAIN QUERY PLAN SELECT obj_id FROM tsk_files \
                 WHERE fs_obj_id=? AND COALESCE(parent_path,'')=? AND name IN (?,?,?) ORDER BY obj_id",
                params![
                    7,
                    "/profile/",
                    "Extension Cookies-wal",
                    "Extension Cookies-shm",
                    "Extension Cookies-journal"
                ],
                |row| row.get(3),
            )
            .unwrap();
        assert!(
            plan.contains("martyrdom_companions_by_parent_name"),
            "{plan}"
        );
        let companions = reader
            .sqlite_companions("CASE1", &image_source, "SOURCE1:tsk:42")
            .unwrap();
        assert_eq!(companions, companions_before);
        assert_eq!(
            companions,
            vec![
                ImageCompanion {
                    file_id: "SOURCE1:tsk:43".into(),
                    name: "Extension Cookies-wal".into(),
                    source_path: "profile/Extension Cookies-wal".into(),
                    size: 200,
                },
                ImageCompanion {
                    file_id: "SOURCE1:tsk:44".into(),
                    name: "Extension Cookies-shm".into(),
                    source_path: "profile/Extension Cookies-shm".into(),
                    size: 32,
                },
            ]
        );
    }

    #[test]
    fn finds_allocated_registry_logs_case_insensitively_in_the_same_directory() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        std::fs::create_dir_all(&workspace).unwrap();
        let catalog = workspace.join("tsk.sqlite");
        create_catalog(&catalog, 1, 0);
        let connection = Connection::open(&catalog).unwrap();
        connection.execute(
            "UPDATE tsk_files SET name='SOFTWARE',parent_path='/Windows/System32/config/' WHERE obj_id=42",
            [],
        ).unwrap();
        connection.execute_batch(
            "INSERT INTO tsk_files VALUES(43,7,1,128,4,100,0,0,5,1,1,1,200,'SOFTWARE.LOG1','/Windows/System32/config/');
             INSERT INTO tsk_files VALUES(44,7,1,128,4,101,0,0,5,1,1,1,32,'software.log2','/Windows/System32/config/');
             INSERT INTO tsk_files VALUES(45,7,1,128,4,102,0,0,5,1,1,1,99,'SOFTWARE.LOG1','/Windows/System32/config/RegBack/');
             INSERT INTO tsk_files VALUES(46,7,1,128,4,103,0,0,5,1,2,2,20,'SOFTWARE.LOG2','/Windows/System32/config/');",
        ).unwrap();
        drop(connection);
        let image = temp.path().join("evidence.img");
        std::fs::write(&image, b"image").unwrap();
        let reader = TskImageContentReader::with_runner(
            temp.path().to_owned(),
            Arc::new(MockRunner::default()),
        );

        let companions = reader
            .registry_transaction_log_companions(
                "CASE1",
                &source("CASE1", "SOURCE1", &image.canonicalize().unwrap()),
                "SOURCE1:tsk:42",
            )
            .unwrap();
        assert_eq!(
            companions,
            vec![
                ImageCompanion {
                    file_id: "SOURCE1:tsk:43".into(),
                    name: "SOFTWARE.LOG1".into(),
                    source_path: "Windows/System32/config/SOFTWARE.LOG1".into(),
                    size: 200,
                },
                ImageCompanion {
                    file_id: "SOURCE1:tsk:44".into(),
                    name: "software.log2".into(),
                    source_path: "Windows/System32/config/software.log2".into(),
                    size: 32,
                },
            ]
        );
    }

    #[test]
    fn resolves_complete_same_directory_windows_account_secret_hive_sets() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        std::fs::create_dir_all(&workspace).unwrap();
        let catalog = workspace.join("tsk.sqlite");
        create_catalog(&catalog, 1, 0);
        let connection = Connection::open(&catalog).unwrap();
        connection
            .execute(
                "UPDATE tsk_files SET name='SAM',parent_path='/Windows/System32/config/' WHERE obj_id=42",
                [],
            )
            .unwrap();
        connection.execute_batch(
            "INSERT INTO tsk_files VALUES(43,7,1,128,4,100,0,0,5,1,1,1,200,'SYSTEM','/Windows/System32/config/');
             INSERT INTO tsk_files VALUES(44,7,1,128,4,101,0,0,5,1,1,1,32,'SECURITY','/Windows/System32/config/');
             INSERT INTO tsk_files VALUES(45,7,1,128,4,102,0,0,5,1,1,1,11,'SAM.LOG1','/Windows/System32/config/');
             INSERT INTO tsk_files VALUES(46,7,1,128,4,103,0,0,5,1,1,1,12,'system.log2','/Windows/System32/config/');
             INSERT INTO tsk_files VALUES(47,7,1,128,4,104,0,0,5,1,1,1,13,'SECURITY.LOG1','/Windows/System32/config/');
             INSERT INTO tsk_files VALUES(48,7,1,128,4,105,0,0,5,1,1,1,99,'SYSTEM','/Windows/System32/config/RegBack/');
             INSERT INTO tsk_files VALUES(49,7,1,128,4,106,0,0,5,1,2,2,99,'SYSTEM.LOG1','/Windows/System32/config/');
             INSERT INTO tsk_files VALUES(50,7,1,128,4,107,0,0,5,1,1,1,20,'sam.bak','/Windows/System32/config/');
             INSERT INTO tsk_files VALUES(51,7,1,128,4,108,0,0,5,1,1,1,21,'SYSTEM.bak','/Windows/System32/config/');
             INSERT INTO tsk_files VALUES(52,7,1,128,4,109,0,0,5,1,1,1,22,'SECURITY.bak','/Windows/System32/config/');
             INSERT INTO tsk_files VALUES(53,7,1,128,4,110,0,0,5,1,1,1,23,'sam.bak.LOG1','/Windows/System32/config/');
             INSERT INTO tsk_files VALUES(54,7,1,128,4,111,0,0,5,1,1,1,24,'SYSTEM.bak.LOG2','/Windows/System32/config/');",
        ).unwrap();
        drop(connection);
        let image = temp.path().join("evidence.img");
        std::fs::write(&image, b"image").unwrap();
        let reader = TskImageContentReader::with_runner(
            temp.path().to_owned(),
            Arc::new(MockRunner::default()),
        );
        let image_source = source("CASE1", "SOURCE1", &image.canonicalize().unwrap());

        let companions = reader
            .windows_account_secret_companions("CASE1", &image_source, "SOURCE1:tsk:42")
            .unwrap();
        assert_eq!(
            companions
                .iter()
                .map(|item| item.name.as_str())
                .collect::<Vec<_>>(),
            vec![
                "SYSTEM",
                "SECURITY",
                "SAM.LOG1",
                "system.log2",
                "SECURITY.LOG1"
            ]
        );
        assert!(companions.iter().all(|item| {
            item.source_path.starts_with("Windows/System32/config/")
                && !item.source_path.contains("RegBack")
                && !item.name.to_ascii_lowercase().contains(".bak")
        }));
        let backup_companions = reader
            .windows_account_secret_companions("CASE1", &image_source, "SOURCE1:tsk:50")
            .unwrap();
        assert_eq!(
            backup_companions
                .iter()
                .map(|item| item.name.as_str())
                .collect::<Vec<_>>(),
            vec![
                "SYSTEM.bak",
                "SECURITY.bak",
                "sam.bak.LOG1",
                "SYSTEM.bak.LOG2"
            ]
        );
        assert!(
            backup_companions
                .iter()
                .all(|item| item.name.to_ascii_lowercase().contains(".bak"))
        );

        let connection = Connection::open(&catalog).unwrap();
        connection.execute(
            "INSERT INTO tsk_files VALUES(60,7,1,128,4,117,0,0,5,1,1,1,201,'system','/Windows/System32/config/')",
            [],
        ).unwrap();
        drop(connection);
        let error = reader
            .windows_account_secret_companions("CASE1", &image_source, "SOURCE1:tsk:42")
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("exactly one allocated same-directory SYSTEM")
        );
    }

    #[test]
    fn windows_account_secret_image_pairing_requires_system_and_rejects_ambiguous_sam() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        std::fs::create_dir_all(&workspace).unwrap();
        let catalog = workspace.join("tsk.sqlite");
        create_catalog(&catalog, 1, 0);
        let connection = Connection::open(&catalog).unwrap();
        connection
            .execute(
                "UPDATE tsk_files SET name='SAM',parent_path='/Windows/System32/config/' WHERE obj_id=42",
                [],
            )
            .unwrap();
        drop(connection);
        let image = temp.path().join("evidence.img");
        std::fs::write(&image, b"image").unwrap();
        let reader = TskImageContentReader::with_runner(
            temp.path().to_owned(),
            Arc::new(MockRunner::default()),
        );
        let image_source = source("CASE1", "SOURCE1", &image.canonicalize().unwrap());
        let error = reader
            .windows_account_secret_companions("CASE1", &image_source, "SOURCE1:tsk:42")
            .unwrap_err();
        assert!(error.to_string().contains("requires exactly one"));

        let connection = Connection::open(&catalog).unwrap();
        connection.execute_batch(
            "INSERT INTO tsk_files VALUES(43,7,1,128,4,100,0,0,5,1,1,1,200,'SYSTEM','/Windows/System32/config/');
             INSERT INTO tsk_files VALUES(44,7,1,128,4,101,0,0,5,1,1,1,32,'sam','/Windows/System32/config/');",
        ).unwrap();
        drop(connection);
        let error = reader
            .windows_account_secret_companions("CASE1", &image_source, "SOURCE1:tsk:42")
            .unwrap_err();
        assert!(error.to_string().contains("SAM input is ambiguous"));
    }

    #[test]
    fn resolves_image_firefox_login_key_material_from_the_same_profile() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        std::fs::create_dir_all(&workspace).unwrap();
        let catalog = workspace.join("tsk.sqlite");
        create_catalog(&catalog, 1, 0);
        let connection = Connection::open(&catalog).unwrap();
        connection.execute(
            "UPDATE tsk_files SET name='logins.json',parent_path='/Users/a/Profiles/p/' WHERE obj_id=42",
            [],
        ).unwrap();
        connection.execute_batch(
            "INSERT INTO tsk_files VALUES(43,7,1,128,4,100,0,0,5,1,1,1,200,'key4.db','/Users/a/Profiles/p/');
             INSERT INTO tsk_files VALUES(44,7,1,128,4,101,0,0,5,1,1,1,32,'key4.db-wal','/Users/a/Profiles/p/');
             INSERT INTO tsk_files VALUES(45,7,1,128,4,102,0,0,5,1,1,1,99,'key3.db','/Users/a/Profiles/p/');
             INSERT INTO tsk_files VALUES(46,7,1,128,4,103,0,0,5,1,2,2,20,'key4.db-shm','/Users/a/Profiles/p/');
             INSERT INTO tsk_files VALUES(47,7,1,128,4,104,0,0,5,1,1,1,200,'key4.db','/Users/a/Profiles/other/');
             INSERT INTO tsk_files VALUES(48,7,1,128,4,105,0,0,5,1,1,1,200,'KEY4.DB','/Users/a/Profiles/other/');",
        ).unwrap();
        drop(connection);
        let image = temp.path().join("evidence.img");
        std::fs::write(&image, b"image").unwrap();
        let reader = TskImageContentReader::with_runner(
            temp.path().to_owned(),
            Arc::new(MockRunner::default()),
        );
        let companions = reader
            .firefox_login_companions(
                "CASE1",
                &source("CASE1", "SOURCE1", &image.canonicalize().unwrap()),
                "SOURCE1:tsk:42",
            )
            .unwrap();
        assert_eq!(
            companions
                .iter()
                .map(|item| item.name.as_str())
                .collect::<Vec<_>>(),
            vec!["key4.db", "key4.db-wal"]
        );
        assert_eq!(companions[0].source_path, "Users/a/Profiles/p/key4.db");

        let connection = Connection::open(&catalog).unwrap();
        connection
            .execute(
                "UPDATE tsk_files SET name='logins-backup.json' WHERE obj_id=42",
                [],
            )
            .unwrap();
        drop(connection);
        let backup_companions = reader
            .firefox_login_companions(
                "CASE1",
                &source("CASE1", "SOURCE1", &image.canonicalize().unwrap()),
                "SOURCE1:tsk:42",
            )
            .unwrap();
        assert_eq!(
            backup_companions
                .iter()
                .map(|item| item.name.as_str())
                .collect::<Vec<_>>(),
            vec!["key4.db", "key4.db-wal"]
        );
    }

    #[test]
    fn rejects_ambiguous_image_firefox_login_key_material() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        std::fs::create_dir_all(&workspace).unwrap();
        let catalog = workspace.join("tsk.sqlite");
        create_catalog(&catalog, 1, 0);
        let connection = Connection::open(&catalog).unwrap();
        connection
            .execute(
                "UPDATE tsk_files SET name='logins.json',parent_path='/Users/a/Profiles/p/' WHERE obj_id=42",
                [],
            )
            .unwrap();
        connection
            .execute_batch(
                "INSERT INTO tsk_files VALUES(43,7,1,128,4,100,0,0,5,1,1,1,200,'key4.db','/Users/a/Profiles/p/');
                 INSERT INTO tsk_files VALUES(44,7,1,128,4,101,0,0,5,1,1,1,200,'key4.db','/Users/a/Profiles/p/');",
            )
            .unwrap();
        drop(connection);
        let image = temp.path().join("evidence.img");
        std::fs::write(&image, b"image").unwrap();
        let reader = TskImageContentReader::with_runner(
            temp.path().to_owned(),
            Arc::new(MockRunner::default()),
        );
        let image_source = source("CASE1", "SOURCE1", &image.canonicalize().unwrap());
        let resolve = || reader.firefox_login_companions("CASE1", &image_source, "SOURCE1:tsk:42");

        let error = resolve().unwrap_err();
        assert!(error.to_string().contains("key4.db"));

        let connection = Connection::open(&catalog).unwrap();
        connection
            .execute("UPDATE tsk_files SET name='KEY4.DB' WHERE obj_id=44", [])
            .unwrap();
        drop(connection);
        let error = resolve().unwrap_err();
        assert!(error.to_string().contains("key4.db"));

        let connection = Connection::open(&catalog).unwrap();
        connection
            .execute("DELETE FROM tsk_files WHERE obj_id=44", [])
            .unwrap();
        connection
            .execute_batch(
                "INSERT INTO tsk_files VALUES(45,7,1,128,4,102,0,0,5,1,1,1,99,'key3.db','/Users/a/Profiles/p/');
                 INSERT INTO tsk_files VALUES(46,7,1,128,4,103,0,0,5,1,1,1,99,'KEY3.DB','/Users/a/Profiles/p/');",
            )
            .unwrap();
        drop(connection);
        let error = resolve().unwrap_err();
        assert!(error.to_string().contains("key3.db"));

        let connection = Connection::open(&catalog).unwrap();
        connection
            .execute("DELETE FROM tsk_files WHERE obj_id=46", [])
            .unwrap();
        connection
            .execute_batch(
                "INSERT INTO tsk_files VALUES(47,7,1,128,4,104,0,0,5,1,1,1,32,'key4.db-wal','/Users/a/Profiles/p/');
                 INSERT INTO tsk_files VALUES(48,7,1,128,4,105,0,0,5,1,1,1,32,'key4.db-wal','/Users/a/Profiles/p/');",
            )
            .unwrap();
        drop(connection);
        let error = resolve().unwrap_err();
        assert!(error.to_string().contains("key4.db-wal"));

        let connection = Connection::open(&catalog).unwrap();
        connection
            .execute("DELETE FROM tsk_files WHERE obj_id IN (47,48)", [])
            .unwrap();
        connection
            .execute_batch(
                "INSERT INTO tsk_files VALUES(49,7,1,128,4,106,0,0,5,1,1,1,20,'key4.db-shm','/Users/a/Profiles/p/');
                 INSERT INTO tsk_files VALUES(50,7,1,128,4,107,0,0,5,1,1,1,20,'KEY4.DB-SHM','/Users/a/Profiles/p/');",
            )
            .unwrap();
        drop(connection);
        let error = resolve().unwrap_err();
        assert!(error.to_string().contains("key4.db-shm"));
    }

    #[test]
    fn resolves_allocated_image_cache2_and_legacy_cache_groups() {
        let temp = tempdir().unwrap();
        let workspace = temp.path().join("cases/CASE1/sources/SOURCE1");
        std::fs::create_dir_all(&workspace).unwrap();
        let catalog = workspace.join("tsk.sqlite");
        create_catalog(&catalog, 1, 0);
        let connection = Connection::open(&catalog).unwrap();
        connection.execute(
            "UPDATE tsk_files SET name='index',parent_path='/Users/a/Profiles/p/cache2/' WHERE obj_id=42",
            [],
        ).unwrap();
        let cache2_name = "0123456789ABCDEF0123456789ABCDEF01234567";
        connection.execute(
            "INSERT INTO tsk_files VALUES(43,7,1,128,4,100,0,0,5,1,1,1,200,?,'/Users/a/Profiles/p/cache2/entries/')",
            params![cache2_name],
        ).unwrap();
        connection.execute_batch(
            "INSERT INTO tsk_files VALUES(50,7,1,128,4,110,0,0,5,1,1,1,64,'_CACHE_MAP_','/Users/a/Profiles/p/Cache/');
             INSERT INTO tsk_files VALUES(51,7,1,128,4,111,0,0,5,1,1,1,128,'_CACHE_001_','/Users/a/Profiles/p/Cache/');
             INSERT INTO tsk_files VALUES(52,7,1,128,4,112,0,0,5,1,1,1,128,'_CACHE_002_','/Users/a/Profiles/p/Cache/');
             INSERT INTO tsk_files VALUES(53,7,1,128,4,113,0,0,5,1,1,1,128,'_CACHE_003_','/Users/a/Profiles/p/Cache/');
             INSERT INTO tsk_files VALUES(54,7,1,128,4,114,0,0,5,1,1,1,256,'ABCDEd01','/Users/a/Profiles/p/Cache/0/0A/');
             INSERT INTO tsk_files VALUES(55,7,1,128,4,115,0,0,5,1,2,2,256,'ABCDEm01','/Users/a/Profiles/p/Cache/0/0A/');",
        ).unwrap();
        drop(connection);
        let image = temp.path().join("evidence.img");
        std::fs::write(&image, b"image").unwrap();
        let reader = TskImageContentReader::with_runner(
            temp.path().to_owned(),
            Arc::new(MockRunner::default()),
        );
        let source = source("CASE1", "SOURCE1", &image.canonicalize().unwrap());
        let cache2 = reader
            .firefox_cache2_members("CASE1", &source, "SOURCE1:tsk:42", 10)
            .unwrap();
        assert_eq!(cache2.len(), 1);
        assert_eq!(cache2[0].name, cache2_name);
        let legacy = reader
            .firefox_cache_v1_members("CASE1", &source, "SOURCE1:tsk:50", 10)
            .unwrap();
        assert_eq!(
            legacy
                .iter()
                .map(|item| item.name.as_str())
                .collect::<Vec<_>>(),
            vec!["_CACHE_001_", "_CACHE_002_", "_CACHE_003_", "0/0A/ABCDEd01"]
        );
        assert!(legacy.iter().all(|item| !item.name.contains("m01")));
    }

    #[test]
    fn bounded_reader_discards_prefix_without_buffering_the_whole_file() {
        let bytes = read_bounded_range(&b"0123456789abcdef"[..], 6, 5).unwrap();
        assert_eq!(bytes, b"6789a");
        assert!(read_bounded_range(&b"short"[..], 4, 2).is_err());
    }

    #[test]
    fn batch5_image_companions_and_dpapi_extractors() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("batch5.sqlite");
        create_catalog(&catalog, 1, 0);
        let connection = Connection::open(&catalog).unwrap();
        // OneDrive ODL + same-directory general.keystore
        connection
            .execute_batch(
                "INSERT INTO tsk_files VALUES(100,7,1,128,4,200,0,0,5,1,1,1,512,'SyncEngine.odl','/Users/alice/AppData/Local/Microsoft/OneDrive/logs/Business1/');
                 INSERT INTO tsk_files VALUES(101,7,1,128,4,201,0,0,5,1,1,1,128,'general.keystore','/Users/alice/AppData/Local/Microsoft/OneDrive/logs/Business1/');
                 INSERT INTO tsk_files VALUES(102,7,1,128,4,202,0,0,5,1,1,1,128,'general.keystore','/Users/alice/AppData/Local/Microsoft/OneDrive/logs/Personal/');
                 INSERT INTO tsk_files VALUES(110,7,1,128,4,210,0,0,5,1,1,1,4096,'queue.sqlite3','/Users/alice/AppData/Roaming/FileZilla/');
                 INSERT INTO tsk_files VALUES(111,7,1,128,4,211,0,0,5,1,1,1,2048,'queue.sqlite3-wal','/Users/alice/AppData/Roaming/FileZilla/');
                 INSERT INTO tsk_files VALUES(112,7,1,128,4,212,0,0,5,1,1,1,1024,'queue.sqlite3-shm','/Users/alice/AppData/Roaming/FileZilla/');
                 INSERT INTO tsk_files VALUES(120,7,1,128,4,220,0,0,5,1,1,1,256,'5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6','/Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-1001/');
                 INSERT INTO tsk_files VALUES(121,7,1,128,4,221,0,0,5,1,1,1,256,'5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6','/Users/bob/AppData/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-1002/');",
            )
            .unwrap();

        let ks = load_same_dir_named_companion_with_connection(
            &connection,
            "SOURCE1",
            100,
            "general.keystore",
            1024 * 1024,
            "OneDrive ODL general.keystore",
        )
        .unwrap()
        .unwrap();
        assert_eq!(ks.file_id, "SOURCE1:tsk:101");
        assert_eq!(ks.name, "general.keystore");
        assert_eq!(
            ks.source_path,
            "Users/alice/AppData/Local/Microsoft/OneDrive/logs/Business1/general.keystore"
        );

        // FileZilla queue.sqlite3 gets ONLY queue.sqlite3-wal, never -shm.
        let wal = load_same_dir_named_companion_with_connection(
            &connection,
            "SOURCE1",
            110,
            "queue.sqlite3-wal",
            128 * 1024 * 1024,
            "FileZilla queue.sqlite3-wal",
        )
        .unwrap()
        .unwrap();
        assert_eq!(wal.file_id, "SOURCE1:tsk:111");
        assert_eq!(wal.name, "queue.sqlite3-wal");
        drop(connection);

        // Same-user DPAPI lookup isolates alice from bob.
        let mk = find_optional_user_dpapi_masterkey(
            &catalog,
            "SOURCE1",
            7,
            "/Users/alice/AppData/Roaming/Microsoft/Protect/",
            "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6",
        )
        .unwrap()
        .unwrap();
        assert_eq!(mk.file_id, "SOURCE1:tsk:120");
        assert!(mk.source_path.contains("/alice/"));

        // Synthetic DPAPI blob (same known-answer structure used in ingest tests).
        let dpapi_envelope = base64::engine::general_purpose::STANDARD
            .decode("RFBBUEkBAAAA0Iyd3wEV0RGMegDAT8KX6wEAAAAz8Z9e40C+SoouK05ivQzGAAAAAAIAAAAAABBmAAAAAQAAIAAAAAARIjNEVWZ3iJmqu8zd7v8AESIzRFVmd4iZqrvM3e7/AAAAAA6AAAAAAgAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwAAAA+t/5261X1EPXoNd8+fv91ognzpGyym/1M78vdGfOMphl2Zzre4QfJx4U0fUIzjosQAAAAP5yd3Yln699MQCEn7TqSfxp/Ba+vR7Ji1pSJ7TPr7zimD/5Slev0vK6H5r6Mq46ohSMEPLzAWzKvD5xxvJt1sA=")
            .unwrap();
        let raw_dpapi = dpapi_envelope.strip_prefix(b"DPAPI").unwrap();
        let dpapi_b64 = base64::engine::general_purpose::STANDARD.encode(raw_dpapi);
        let rdg = format!(
            "<RDCMan><file><server><logonCredentials><password storeAsClearText=\"False\">{dpapi_b64}</password></logonCredentials></server><server><logonCredentials><password storeAsClearText=\"True\">cleartext</password></logonCredentials></server></file></RDCMan>"
        );
        let guids = rdcman_dpapi_masterkey_guids(rdg.as_bytes());
        assert_eq!(guids, vec!["5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6"]);

        // Plaintext MSAL JSON returns None; DPAPI MSAL blob returns GUID.
        assert_eq!(msal_dpapi_masterkey_guid(b"{\"Account\":{}}"), None);
        assert_eq!(
            msal_dpapi_masterkey_guid(raw_dpapi).as_deref(),
            Some("5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6")
        );
    }

    fn build_synthetic_mft_record(stdinfo_flags: u32, extra_attr_type: Option<u32>, bad_usa: bool) -> Vec<u8> {
        let mut rec = vec![0_u8; 1024];
        rec[0..4].copy_from_slice(b"FILE");
        // USA at offset 48, count = 3 (USN + 2 sectors)
        rec[4..6].copy_from_slice(&48_u16.to_le_bytes());
        rec[6..8].copy_from_slice(&3_u16.to_le_bytes());
        // First attribute at offset 56
        rec[20..22].copy_from_slice(&56_u16.to_le_bytes());
        // Allocated record size = 1024
        rec[28..32].copy_from_slice(&1024_u32.to_le_bytes());
        // USA values
        let usn = [0xAA, 0xBB];
        rec[48..50].copy_from_slice(&usn);
        rec[50..52].copy_from_slice(&[0x00, 0x00]);
        rec[52..54].copy_from_slice(&[0x00, 0x00]);
        rec[510..512].copy_from_slice(&usn);
        rec[1022..1024].copy_from_slice(if bad_usa { &[0xCC, 0xDD] } else { &usn });

        // $STANDARD_INFORMATION (0x10), resident, header 24 bytes + 48 bytes content = 72 bytes
        let mut pos = 56;
        rec[pos..pos + 4].copy_from_slice(&0x10_u32.to_le_bytes());
        rec[pos + 4..pos + 8].copy_from_slice(&72_u32.to_le_bytes());
        rec[pos + 8] = 0; // resident
        rec[pos + 16..pos + 20].copy_from_slice(&48_u32.to_le_bytes());
        rec[pos + 20..pos + 22].copy_from_slice(&24_u16.to_le_bytes());
        rec[pos + 24 + 32..pos + 24 + 36].copy_from_slice(&stdinfo_flags.to_le_bytes());
        pos += 72;

        if let Some(extra) = extra_attr_type {
            rec[pos..pos + 4].copy_from_slice(&extra.to_le_bytes());
            rec[pos + 4..pos + 8].copy_from_slice(&24_u32.to_le_bytes());
            pos += 24;
        }
        rec[pos..pos + 4].copy_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
        rec
    }

    #[test]
    fn mft_efs_prefilter_skips_plain_records_and_keeps_encrypted_or_malformed() {
        let mut plain = build_synthetic_mft_record(0x20, None, false);
        assert!(!mft_record_may_have_efs(&mut plain));

        let mut encrypted = build_synthetic_mft_record(0x4020, None, false);
        assert!(mft_record_may_have_efs(&mut encrypted));

        let mut logged_stream = build_synthetic_mft_record(0x20, Some(0x100), false);
        assert!(mft_record_may_have_efs(&mut logged_stream));

        let mut attr_list = build_synthetic_mft_record(0x20, Some(0x20), false);
        assert!(mft_record_may_have_efs(&mut attr_list));

        let mut corrupt_usa = build_synthetic_mft_record(0x20, None, true);
        assert!(mft_record_may_have_efs(&mut corrupt_usa));

        let mut stream = Vec::new();
        stream.extend_from_slice(&build_synthetic_mft_record(0x20, None, false));
        stream.extend_from_slice(&build_synthetic_mft_record(0x4000, None, false));
        stream.extend_from_slice(&build_synthetic_mft_record(0x20, Some(0x100), false));
        stream.extend_from_slice(&build_synthetic_mft_record(0x20, None, false));
        let (suspect, total) =
            scan_mft_stream_for_efs(stream.as_slice(), stream.len() as u64)
                .unwrap()
                .unwrap();
        assert_eq!(total, 4);
        assert!(suspect.contains(&1));
        assert!(suspect.contains(&2));
        assert!(!suspect.contains(&0));
        assert!(!suspect.contains(&3));
    }

    #[test]
    fn batch7_cryptnet_content_companion_lookup() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("batch7.sqlite");
        create_catalog(&catalog, 1, 0);
        let connection = Connection::open(&catalog).unwrap();
        connection
            .execute_batch(
                "INSERT INTO tsk_files VALUES(200,7,1,128,4,300,0,0,5,1,1,1,256,'A1B2C3D4E5F60718293A4B5C6D7E8F90','/Users/alice/AppData/LocalLow/Microsoft/CryptnetUrlCache/MetaData/');
                 INSERT INTO tsk_files VALUES(201,7,1,128,4,301,0,0,5,1,1,1,4096,'a1b2c3d4e5f60718293a4b5c6d7e8f90','/Users/alice/AppData/LocalLow/Microsoft/CryptnetUrlCache/Content/');
                 INSERT INTO tsk_files VALUES(202,7,1,128,4,302,0,0,5,1,1,1,4096,'a1b2c3d4e5f60718293a4b5c6d7e8f90','/Users/bob/AppData/LocalLow/Microsoft/CryptnetUrlCache/Content/');
                 INSERT INTO tsk_files VALUES(210,7,1,128,4,310,0,0,5,1,1,1,256,'11111111111111111111111111111111','/Users/alice/AppData/LocalLow/Microsoft/CryptnetUrlCache/MetaData/');
                 INSERT INTO tsk_files VALUES(211,7,1,128,4,311,0,0,5,1,1,1,70000000,'11111111111111111111111111111111','/Users/alice/AppData/LocalLow/Microsoft/CryptnetUrlCache/Content/');
                 INSERT INTO tsk_files VALUES(220,7,1,128,4,320,0,0,5,1,1,1,256,'22222222222222222222222222222222','/Users/alice/AppData/LocalLow/Microsoft/CryptnetUrlCache/MetaData/');
                 INSERT INTO tsk_files VALUES(221,7,1,128,4,321,0,0,3,1,1,1,128,'22222222222222222222222222222222','/Users/alice/AppData/LocalLow/Microsoft/CryptnetUrlCache/Content/');
                 INSERT INTO tsk_files VALUES(230,7,1,128,4,330,0,0,5,1,1,1,256,'33333333333333333333333333333333','/Users/alice/AppData/LocalLow/Microsoft/CryptnetUrlCache/Other/');",
            )
            .unwrap();

        // Exact sibling Content/<MD5> lookup (case-insensitive, same user directory).
        let matched = load_cryptnet_content_companion_with_connection(&connection, "SOURCE1", 200)
            .unwrap()
            .unwrap();
        assert_eq!(matched.file_id, "SOURCE1:tsk:201");
        assert_eq!(matched.size, 4096);
        assert_eq!(
            matched.source_path,
            "Users/alice/AppData/LocalLow/Microsoft/CryptnetUrlCache/Content/a1b2c3d4e5f60718293a4b5c6d7e8f90"
        );

        // Oversized (> 64 MiB) Content companion is rejected.
        assert!(load_cryptnet_content_companion_with_connection(&connection, "SOURCE1", 210).is_err());

        // Symlink (dir_type=3) Content companion is ignored.
        assert!(
            load_cryptnet_content_companion_with_connection(&connection, "SOURCE1", 220)
                .unwrap()
                .is_none()
        );

        // Non-MetaData parent returns None.
        assert!(
            load_cryptnet_content_companion_with_connection(&connection, "SOURCE1", 230)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn batch10_web_container_and_macos_timesync_companion_lookup() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("batch10.sqlite");
        create_catalog(&catalog, 1, 0);
        let connection = Connection::open(&catalog).unwrap();
        connection
            .execute_batch(
                "INSERT INTO tsk_files VALUES(300,7,1,128,4,400,0,0,5,1,1,1,512,'config.v2.json','/var/lib/docker/containers/abc123/');
                 INSERT INTO tsk_files VALUES(301,7,1,128,4,401,0,0,5,1,1,1,1024,'hostconfig.json','/var/lib/docker/containers/abc123/');
                 INSERT INTO tsk_files VALUES(310,7,1,128,4,410,0,0,5,1,1,1,512,'config.v2.json','/var/lib/docker/containers/oversized/');
                 INSERT INTO tsk_files VALUES(311,7,1,128,4,411,0,0,5,1,1,1,20000000,'hostconfig.json','/var/lib/docker/containers/oversized/');
                 INSERT INTO tsk_files VALUES(320,7,1,128,4,420,0,0,5,1,1,1,4096,'0000000000000001.tracev3','/private/var/db/diagnostics/Persist/');
                 INSERT INTO tsk_files VALUES(321,7,1,128,4,421,0,0,5,1,1,1,128,'0000000000000002.timesync','/private/var/db/diagnostics/timesync/');
                 INSERT INTO tsk_files VALUES(322,7,1,128,4,422,0,0,5,1,1,1,256,'0000000000000001.timesync','/private/var/db/diagnostics/timesync/');
                 INSERT INTO tsk_files VALUES(323,7,1,128,4,423,0,0,3,1,1,1,64,'0000000000000003.timesync','/private/var/db/diagnostics/timesync/');
                 INSERT INTO tsk_files VALUES(324,7,1,128,4,424,0,0,5,1,1,1,5000000,'0000000000000004.timesync','/private/var/db/diagnostics/timesync/');",
            )
            .unwrap();

        // Docker sibling hostconfig.json next to config.v2.json (bounded <= 16 MiB).
        let hostconfig = load_same_dir_named_companion_with_connection(
            &connection,
            "SOURCE1",
            300,
            "hostconfig.json",
            16 * 1024 * 1024,
            "Docker hostconfig.json",
        )
        .unwrap()
        .unwrap();
        assert_eq!(hostconfig.file_id, "SOURCE1:tsk:301");
        assert_eq!(hostconfig.name, "hostconfig.json");
        assert_eq!(hostconfig.size, 1024);

        // Oversized (> 16 MiB) hostconfig.json is rejected.
        assert!(
            load_same_dir_named_companion_with_connection(
                &connection,
                "SOURCE1",
                310,
                "hostconfig.json",
                16 * 1024 * 1024,
                "Docker hostconfig.json",
            )
            .is_err()
        );

        // macOS Unified Logs sibling ../timesync/*.timesync skips symlinks and > 4 MiB files, sorted deterministically.
        let timesync =
            load_macos_timesync_companions_with_connection(&connection, "SOURCE1", 320).unwrap();
        assert_eq!(timesync.len(), 2);
        assert_eq!(timesync[0].name, "0000000000000001.timesync");
        assert_eq!(timesync[1].name, "0000000000000002.timesync");
    }

    #[test]
    fn batch12_cloud_vault_companion_lookup() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("batch12.sqlite");
        create_catalog(&catalog, 1, 0);
        let connection = Connection::open(&catalog).unwrap();
        connection
            .execute_batch(
                "INSERT INTO tsk_files VALUES(400,7,1,128,4,500,0,0,5,1,1,1,512,'vault.cryptomator','/Users/alice/Vault/');
                 INSERT INTO tsk_files VALUES(401,7,1,128,4,501,0,0,5,1,1,1,1024,'masterkey.cryptomator','/Users/alice/Vault/');
                 INSERT INTO tsk_files VALUES(402,7,1,128,4,502,0,0,5,1,1,1,2048,'AAAA.c9r','/Users/alice/Vault/d/AB/CDEF01234567890123456789012345/');
                 INSERT INTO tsk_files VALUES(403,7,1,128,4,503,0,0,3,1,1,1,128,'LINK.c9r','/Users/alice/Vault/d/AB/CDEF01234567890123456789012345/');",
            )
            .unwrap();

        let from_vault =
            load_cloud_vault_companions_with_connection(&connection, "SOURCE1", 400).unwrap();
        assert_eq!(from_vault.len(), 2);
        assert_eq!(from_vault[0].0, "masterkey.cryptomator");
        assert_eq!(from_vault[0].1.file_id, "SOURCE1:tsk:401");
        assert_eq!(
            from_vault[1].0,
            "d/AB/CDEF01234567890123456789012345/AAAA.c9r"
        );
        assert_eq!(from_vault[1].1.file_id, "SOURCE1:tsk:402");

        let from_mk =
            load_cloud_vault_companions_with_connection(&connection, "SOURCE1", 401).unwrap();
        assert_eq!(from_mk.len(), 2);
        assert_eq!(from_mk[0].0, "vault.cryptomator");
        assert_eq!(
            from_mk[1].0,
            "d/AB/CDEF01234567890123456789012345/AAAA.c9r"
        );

        let from_c9r =
            load_cloud_vault_companions_with_connection(&connection, "SOURCE1", 402).unwrap();
        assert_eq!(from_c9r.len(), 2);
        assert_eq!(from_c9r[0].0, "masterkey.cryptomator");
        assert_eq!(from_c9r[1].0, "vault.cryptomator");
    }

    #[test]
    fn batch13_session_jenkins_and_user_dpapi_companion_lookup() {
        let temp = tempdir().unwrap();
        let catalog = temp.path().join("batch13.sqlite");
        create_catalog(&catalog, 1, 0);
        let connection = Connection::open(&catalog).unwrap();
        connection
            .execute_batch(
                "INSERT INTO tsk_files VALUES(500,7,1,128,4,600,0,0,5,1,1,1,4096,'db.sqlite','/Users/alice/AppData/Roaming/Session/sql/');
                 INSERT INTO tsk_files VALUES(501,7,1,128,4,601,0,0,5,1,1,1,512,'config.json','/Users/alice/AppData/Roaming/Session/');
                 INSERT INTO tsk_files VALUES(510,7,1,128,4,610,0,0,5,1,1,1,2048,'credentials.xml','/var/lib/jenkins/');
                 INSERT INTO tsk_files VALUES(511,7,1,128,4,611,0,0,5,1,1,1,256,'master.key','/var/lib/jenkins/secrets/');
                 INSERT INTO tsk_files VALUES(512,7,1,128,4,612,0,0,5,1,1,1,256,'hudson.util.Secret','/var/lib/jenkins/secrets/');
                 INSERT INTO tsk_files VALUES(520,7,1,128,4,620,0,0,5,1,1,1,4096,'SqlStudio.bin','/Users/alice/AppData/Roaming/Microsoft/SQL Server Management Studio/18.0/');
                 INSERT INTO tsk_files VALUES(521,7,1,128,4,621,0,0,5,1,1,1,512,'11111111-2222-3333-4444-555555555555','/Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-1001/');
                 INSERT INTO tsk_files VALUES(522,7,1,128,4,622,0,0,5,1,1,1,512,'22222222-3333-4444-5555-666666666666','/Users/bob/AppData/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-1002/');
                 INSERT INTO tsk_files VALUES(523,7,1,128,4,623,0,0,5,1,1,1,64,'Preferred','/Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1-2-3-1001/');",
            )
            .unwrap();

        // Session Desktop db.sqlite <-> config.json
        let from_db =
            load_session_desktop_companions_with_connection(&connection, "SOURCE1", 500).unwrap();
        assert_eq!(from_db.len(), 1);
        assert_eq!(from_db[0].file_id, "SOURCE1:tsk:501");
        assert_eq!(from_db[0].name, "config.json");

        let from_cfg =
            load_session_desktop_companions_with_connection(&connection, "SOURCE1", 501).unwrap();
        assert_eq!(from_cfg.len(), 1);
        assert_eq!(from_cfg[0].file_id, "SOURCE1:tsk:500");
        assert_eq!(from_cfg[0].name, "db.sqlite");

        // Jenkins credentials.xml -> secrets/master.key + secrets/hudson.util.Secret
        let jenkins = load_devops_secrets_companions(&catalog, "SOURCE1", 510).unwrap();
        assert_eq!(jenkins.len(), 2);
        assert_eq!(jenkins[0].name, "master.key");
        assert_eq!(jenkins[1].name, "hudson.util.Secret");

        // Jenkins hudson.util.Secret -> sibling master.key + parent credentials.xml
        let jenkins_rev = load_devops_secrets_companions(&catalog, "SOURCE1", 512).unwrap();
        assert_eq!(jenkins_rev.len(), 2);
        assert_eq!(jenkins_rev[0].name, "master.key");
        assert_eq!(jenkins_rev[1].name, "credentials.xml");

        // SSMS SqlStudio.bin -> same-user DPAPI master key only (skips Preferred and bob's key).
        let ssms = load_devops_secrets_companions(&catalog, "SOURCE1", 520).unwrap();
        assert_eq!(ssms.len(), 1);
        assert_eq!(ssms[0].file_id, "SOURCE1:tsk:521");
        assert_eq!(ssms[0].name, "11111111-2222-3333-4444-555555555555");
    }

    #[test]
    fn single_item_verifiers_use_indexed_lookups_instead_of_full_table_scans() {
        let dir = tempdir().unwrap();
        let catalog = dir.path().join("tsk.sqlite");
        let conn = Connection::open(&catalog).unwrap();
        conn.execute_batch(
            "CREATE TABLE tsk_image_info (obj_id INTEGER PRIMARY KEY, size INTEGER, ssize INTEGER);
             CREATE TABLE tsk_fs_info (obj_id INTEGER PRIMARY KEY, img_offset INTEGER, block_size INTEGER, block_count INTEGER);
             CREATE TABLE tsk_files (
                 obj_id INTEGER PRIMARY KEY, fs_obj_id INTEGER, data_source_obj_id INTEGER,
                 attr_type INTEGER, attr_id INTEGER, name TEXT, parent_path TEXT,
                 type INTEGER, has_layout INTEGER, dir_type INTEGER, meta_type INTEGER,
                 dir_flags INTEGER, meta_flags INTEGER, size INTEGER, meta_addr INTEGER, meta_seq INTEGER
             );
             CREATE TABLE tsk_file_layout (obj_id INTEGER, byte_start INTEGER, byte_len INTEGER, sequence INTEGER);
             CREATE INDEX martyrdom_slack_base_by_stream
               ON tsk_files(fs_obj_id,meta_addr,COALESCE(attr_type,-1),COALESCE(attr_id,-1),obj_id)
               WHERE type=0;
             CREATE INDEX martyrdom_file_layout_by_obj ON tsk_file_layout(obj_id, sequence);",
        )
        .unwrap();

        let explain = |sql: &str| -> Vec<String> {
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            stmt.query_map([], |row| row.get::<_, String>(3))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };

        let del_pk = explain(
            "SELECT f.obj_id FROM tsk_files f JOIN tsk_fs_info fs ON fs.obj_id=f.fs_obj_id \
             JOIN tsk_image_info img ON img.obj_id=f.data_source_obj_id WHERE f.obj_id=1",
        );
        assert!(
            del_pk.iter().all(|line| !line.contains("SCAN tsk_files")),
            "deleted primary-key lookup must not full-scan tsk_files: {del_pk:?}"
        );

        let del_siblings = explain(
            "SELECT attr_type, attr_id FROM tsk_files WHERE type=0 AND fs_obj_id=1 AND meta_addr=2",
        );
        assert!(
            del_siblings.iter().any(|line| line.contains("martyrdom_slack_base_by_stream")),
            "deleted/EFS sibling verification must use stream index: {del_siblings:?}"
        );

        let unalloc = explain(
            "SELECT f.obj_id, l.sequence FROM tsk_files f JOIN tsk_file_layout l ON l.obj_id=f.obj_id \
             WHERE f.obj_id=1 AND f.type=4",
        );
        assert!(
            unalloc
                .iter()
                .all(|line| !line.contains("SCAN tsk_files") && !line.contains("SCAN tsk_file_layout")),
            "unallocated verification must use indexed lookups: {unalloc:?}"
        );
    }
}
