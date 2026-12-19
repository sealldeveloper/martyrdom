//! Mach continuous time conversion and macOS `timesync` companion parsing.

use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
};

use crate::model::{
    PluginError, Warning, is_safe_non_symlink_dir, read_regular_file_bounded,
};

const MAX_RFC3339_UNIX_SECONDS: i128 = 253_402_300_799; // 9999-12-31T23:59:59Z
const MIN_RFC3339_UNIX_SECONDS: i128 = -62_135_596_800; // 0001-01-01T00:00:00Z
const NANOS_PER_SECOND: i128 = 1_000_000_000;

pub const TIMESYNC_BOOT_SIG: u16 = 0xbbb0;
pub const TIMESYNC_SYNC_SIG: u16 = 0x20bb;

const MAX_TIMESYNC_FILES: usize = 64;
const MAX_TIMESYNC_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachTimebase {
    pub numer: u32,
    pub denom: u32,
}

impl Default for MachTimebase {
    fn default() -> Self {
        Self { numer: 1, denom: 1 }
    }
}

impl MachTimebase {
    pub fn normalized(numer: u32, denom: u32) -> Self {
        if numer == 0 || denom == 0 {
            Self::default()
        } else {
            Self { numer, denom }
        }
    }

    pub fn ticks_delta_to_nanos(&self, delta_ticks: i128) -> i128 {
        let numer = i128::from(self.numer.max(1));
        let denom = i128::from(self.denom.max(1));
        delta_ticks.saturating_mul(numer) / denom
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderClock {
    pub continuous_time: u64,
    pub unix_nanos: i128,
    pub timebase: MachTimebase,
}

impl HeaderClock {
    pub fn from_header(
        continuous_time: u64,
        wall_secs: i64,
        wall_usecs: u32,
        timebase: MachTimebase,
    ) -> Option<Self> {
        let usecs = u64::from(wall_usecs.min(999_999));
        let unix_nanos = i128::from(wall_secs)
            .checked_mul(NANOS_PER_SECOND)?
            .checked_add(i128::from(usecs) * 1_000)?;
        Some(Self {
            continuous_time,
            unix_nanos,
            timebase,
        })
    }

    pub fn resolve_unix_nanos(&self, continuous_time: u64) -> i128 {
        let delta = i128::from(continuous_time) - i128::from(self.continuous_time);
        self.unix_nanos
            .saturating_add(self.timebase.ticks_delta_to_nanos(delta))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimesyncPoint {
    pub continuous_time: u64,
    pub wall_time_nanos: i128,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimesyncBoot {
    pub boot_uuid: [u8; 16],
    pub timebase: MachTimebase,
    pub points: Vec<TimesyncPoint>,
}

#[derive(Debug, Default)]
pub struct TimesyncStore {
    boots: BTreeMap<[u8; 16], TimesyncBoot>,
    files_loaded: u64,
}

impl TimesyncStore {
    pub fn files_loaded(&self) -> u64 {
        self.files_loaded
    }

    pub fn is_empty(&self) -> bool {
        self.boots.is_empty()
    }

    /// Loads explicit `.timesync` companions plus safe sibling `../timesync` and
    /// `../../timesync` directories relative to `staged_path`.
    pub fn load_for_input(
        staged_path: &Path,
        companions: &[PathBuf],
        warnings: &mut Vec<Warning>,
    ) -> Self {
        let mut store = Self::default();
        let mut seen = HashSet::new();

        for companion in companions {
            if store.files_loaded as usize >= MAX_TIMESYNC_FILES {
                break;
            }
            if is_timesync_filename(companion) && seen.insert(companion.clone()) {
                store.load_single_file(companion, warnings);
            }
        }

        // Check sibling `../timesync` and `../../timesync` (e.g. Persist/*.tracev3 -> ../timesync).
        if let Some(parent) = staged_path.parent() {
            let mut candidate_dirs = Vec::new();
            if let Some(grandparent) = parent.parent() {
                candidate_dirs.push(grandparent.join("timesync"));
                if let Some(great_grandparent) = grandparent.parent() {
                    candidate_dirs.push(great_grandparent.join("timesync"));
                }
            }
            candidate_dirs.push(parent.join("timesync"));

            for dir in candidate_dirs {
                if store.files_loaded as usize >= MAX_TIMESYNC_FILES {
                    break;
                }
                if !is_safe_non_symlink_dir(&dir) {
                    continue;
                }
                let Ok(entries) = std::fs::read_dir(&dir) else {
                    continue;
                };
                let mut paths: Vec<PathBuf> = entries
                    .filter_map(|entry| entry.ok().map(|e| e.path()))
                    .filter(|p| is_timesync_filename(p))
                    .collect();
                paths.sort();

                for path in paths {
                    if store.files_loaded as usize >= MAX_TIMESYNC_FILES {
                        break;
                    }
                    if seen.insert(path.clone()) {
                        store.load_single_file(&path, warnings);
                    }
                }
            }
        }

        for boot in store.boots.values_mut() {
            boot.points.sort_by_key(|p| p.continuous_time);
            boot.points.dedup_by_key(|p| p.continuous_time);
        }

        store
    }

    fn load_single_file(&mut self, path: &Path, warnings: &mut Vec<Warning>) {
        match read_regular_file_bounded(path, MAX_TIMESYNC_FILE_BYTES) {
            Ok(bytes) => {
                if self.parse_bytes(&bytes) > 0 {
                    self.files_loaded += 1;
                }
            }
            Err(PluginError::UnsupportedInput(reason)) => {
                warnings.push(Warning {
                    code: "COMPANION_REJECTED".into(),
                    message: format!("skipped timesync companion {}: {reason}", path.display()),
                });
            }
            Err(PluginError::InputTooLarge { actual, limit }) => {
                warnings.push(Warning {
                    code: "COMPANION_TOO_LARGE".into(),
                    message: format!(
                        "skipped oversized timesync companion {} ({actual} > {limit} bytes)",
                        path.display()
                    ),
                });
            }
            Err(_) => {}
        }
    }

    /// Parses binary `.timesync` boot (`0xbbb0`) and sync (`0x20bb`) records.
    /// Returns the number of valid records parsed.
    pub fn parse_bytes(&mut self, bytes: &[u8]) -> usize {
        let mut pos = 0usize;
        let mut count = 0usize;
        let mut active_boot_uuid: Option<[u8; 16]> = None;

        while pos + 4 <= bytes.len() {
            let sig = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
            let record_size = u16::from_le_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;

            match sig {
                TIMESYNC_BOOT_SIG => {
                    let size = if record_size >= 0x30 { record_size } else { 0x30 };
                    if pos + size > bytes.len() {
                        break;
                    }
                    let rec = &bytes[pos..pos + size];
                    let mut boot_uuid = [0u8; 16];
                    boot_uuid.copy_from_slice(&rec[0x08..0x18]);
                    let numer = u32::from_le_bytes([rec[0x18], rec[0x19], rec[0x1A], rec[0x1B]]);
                    let denom = u32::from_le_bytes([rec[0x1C], rec[0x1D], rec[0x1E], rec[0x1F]]);
                    let wall_time_nanos = i64::from_le_bytes([
                        rec[0x20], rec[0x21], rec[0x22], rec[0x23], rec[0x24], rec[0x25],
                        rec[0x26], rec[0x27],
                    ]);
                    let timebase = MachTimebase::normalized(numer, denom);
                    let entry = self
                        .boots
                        .entry(boot_uuid)
                        .or_insert_with(|| TimesyncBoot {
                            boot_uuid,
                            timebase,
                            points: Vec::new(),
                        });
                    entry.timebase = timebase;
                    entry.points.push(TimesyncPoint {
                        continuous_time: 0,
                        wall_time_nanos: i128::from(wall_time_nanos),
                    });
                    active_boot_uuid = Some(boot_uuid);
                    count += 1;
                    pos += size;
                }
                TIMESYNC_SYNC_SIG => {
                    let size = if record_size >= 0x20 { record_size } else { 0x28 };
                    if pos + size > bytes.len() {
                        break;
                    }
                    let rec = &bytes[pos..pos + size];
                    let continuous_time = u64::from_le_bytes([
                        rec[0x08], rec[0x09], rec[0x0A], rec[0x0B], rec[0x0C], rec[0x0D],
                        rec[0x0E], rec[0x0F],
                    ]);
                    let wall_time_nanos = i64::from_le_bytes([
                        rec[0x10], rec[0x11], rec[0x12], rec[0x13], rec[0x14], rec[0x15],
                        rec[0x16], rec[0x17],
                    ]);
                    if let Some(boot_uuid) = active_boot_uuid
                        && let Some(boot) = self.boots.get_mut(&boot_uuid)
                    {
                        boot.points.push(TimesyncPoint {
                            continuous_time,
                            wall_time_nanos: i128::from(wall_time_nanos),
                        });
                    }
                    count += 1;
                    pos += size;
                }
                _ => {
                    // Stop cleanly on unknown/padding bytes.
                    break;
                }
            }
        }

        for boot in self.boots.values_mut() {
            boot.points.sort_by_key(|p| p.continuous_time);
            boot.points.dedup_by_key(|p| p.continuous_time);
        }

        count
    }

    /// Resolves `continuous_time` to an RFC 3339 UTC timestamp string, preferring
    /// matching `timesync` boot records and falling back to `header_clock`.
    pub fn resolve_timestamp(
        &self,
        boot_uuid: Option<&[u8; 16]>,
        continuous_time: u64,
        header_clock: Option<&HeaderClock>,
    ) -> (Option<String>, bool) {
        if let Some(uuid) = boot_uuid
            && let Some(boot) = self.boots.get(uuid)
            && !boot.points.is_empty()
        {
            let idx = match boot
                .points
                .binary_search_by_key(&continuous_time, |p| p.continuous_time)
            {
                Ok(i) => i,
                Err(0) => 0,
                Err(i) => i - 1,
            };
            let anchor = boot.points[idx];
            let delta = i128::from(continuous_time) - i128::from(anchor.continuous_time);
            let unix_nanos = anchor
                .wall_time_nanos
                .saturating_add(boot.timebase.ticks_delta_to_nanos(delta));
            if let Some(ts) = unix_nanos_to_rfc3339(unix_nanos) {
                return (Some(ts), true);
            }
        }

        if let Some(clock) = header_clock {
            let unix_nanos = clock.resolve_unix_nanos(continuous_time);
            return (unix_nanos_to_rfc3339(unix_nanos), false);
        }

        (None, false)
    }
}

fn is_timesync_filename(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("timesync"))
}

/// Converts Unix epoch nanoseconds to an RFC 3339 UTC timestamp string.
pub fn unix_nanos_to_rfc3339(unix_nanos: i128) -> Option<String> {
    let unix_seconds = unix_nanos.div_euclid(NANOS_PER_SECOND);
    let nanos = unix_nanos.rem_euclid(NANOS_PER_SECOND) as u32;

    if !(MIN_RFC3339_UNIX_SECONDS..=MAX_RFC3339_UNIX_SECONDS).contains(&unix_seconds) {
        return None;
    }

    let days = unix_seconds.div_euclid(86_400);
    let secs_of_day = unix_seconds.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    if !(1..=9999).contains(&year) {
        return None;
    }

    if nanos == 0 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    } else if nanos.is_multiple_of(1_000_000) {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:03}Z",
            nanos / 1_000_000
        ))
    } else if nanos.is_multiple_of(1_000) {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:06}Z",
            nanos / 1_000
        ))
    } else {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z"
        ))
    }
}

/// Howard Hinnant's civil-from-days algorithm converting days since 1970-01-01 to `(year, month, day)`.
fn civil_from_days(days: i128) -> (i128, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    (y, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_unix_nanos_rfc3339() {
        assert_eq!(
            unix_nanos_to_rfc3339(0).as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
        // 2024-02-29T12:34:56.123456Z
        let ns = 1_709_210_096_i128 * NANOS_PER_SECOND + 123_456_000;
        assert_eq!(
            unix_nanos_to_rfc3339(ns).as_deref(),
            Some("2024-02-29T12:34:56.123456Z")
        );
    }

    #[test]
    fn parses_timesync_boot_and_sync_and_prefers_nearest_anchor() {
        let boot_uuid = [0x11u8; 16];
        let mut buf = Vec::new();
        // Boot record (0x30 bytes): Apple Silicon 125/3 timebase, wall = 1700000000s
        let mut boot = vec![0u8; 0x30];
        boot[0..2].copy_from_slice(&TIMESYNC_BOOT_SIG.to_le_bytes());
        boot[2..4].copy_from_slice(&0x30u16.to_le_bytes());
        boot[0x08..0x18].copy_from_slice(&boot_uuid);
        boot[0x18..0x1C].copy_from_slice(&125u32.to_le_bytes());
        boot[0x1C..0x20].copy_from_slice(&3u32.to_le_bytes());
        boot[0x20..0x28].copy_from_slice(&(1_700_000_000i64 * 1_000_000_000).to_le_bytes());
        buf.extend_from_slice(&boot);

        // Sync record (0x28 bytes): ct = 24_000_000 ticks (= 1s at 24MHz), wall shifted by +5s (NTP adjustment)
        let mut sync = vec![0u8; 0x28];
        sync[0..2].copy_from_slice(&TIMESYNC_SYNC_SIG.to_le_bytes());
        sync[2..4].copy_from_slice(&0x28u16.to_le_bytes());
        sync[0x08..0x10].copy_from_slice(&24_000_000u64.to_le_bytes());
        sync[0x10..0x18].copy_from_slice(&(1_700_000_005i64 * 1_000_000_000).to_le_bytes());
        buf.extend_from_slice(&sync);

        let mut store = TimesyncStore::default();
        assert_eq!(store.parse_bytes(&buf), 2);

        // Query at ct = 48_000_000 (1s after sync -> 1700000006s)
        let (ts, used_ts) = store.resolve_timestamp(Some(&boot_uuid), 48_000_000, None);
        assert!(used_ts);
        assert_eq!(
            ts.as_deref(),
            unix_nanos_to_rfc3339(1_700_000_006_i128 * NANOS_PER_SECOND).as_deref()
        );
    }
}
