//! Only change admission of new batches. Never cancel work to meet a lower target.
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(super) const MAX_SLOTS: usize = 12;
const GIB: u64 = 1 << 30;

struct Resources {
    available: u64,
    idle: u64,
    total: u64,
}

struct Sample {
    at: Instant,
    resources: Option<Resources>,
    limit: usize,
}

fn utilization(old: &Resources, new: &Resources) -> Option<u64> {
    let elapsed = new.total.checked_sub(old.total)?;
    let idle = new.idle.checked_sub(old.idle)?;
    elapsed
        .checked_sub(idle)?
        .checked_mul(100)?
        .checked_div(elapsed)
}

fn target(cpus: usize, available: u64, busy: Option<u64>, previous: usize) -> usize {
    // Reserve one logical CPU on small systems and two on larger ones. Budget
    // 1 GiB per batch, leaving 4 GiB for other work. Not a hard process limit.
    let cpu_limit = cpus.saturating_sub(if cpus <= 4 { 1 } else { 2 });
    let memory_limit = (available.saturating_sub(4 * GIB) / GIB) as usize;
    let ceiling = cpu_limit.min(memory_limit).clamp(1, MAX_SLOTS);
    // Start at half the host ceiling (min 2) instead of 2 + 1/sec cold ramp so
    // multi-technique runs utilize modern multi-core CPUs immediately while still
    // backing off cleanly under high CPU/IO utilization.
    let initial = ceiling.div_ceil(2).max(2);
    let next = match busy {
        None => initial,
        Some(95..) => previous.div_ceil(2),
        Some(85..) => previous.saturating_sub(1),
        Some(70..) => previous,
        Some(_) => previous + 2,
    };
    next.clamp(1, ceiling)
}

pub(super) fn slots() -> usize {
    static CACHE: Mutex<Option<Sample>> = Mutex::new(None);
    let Ok(mut cache) = CACHE.lock() else {
        return 1;
    };
    let now = Instant::now();
    if let Some(last) = cache
        .as_ref()
        .filter(|s| now.duration_since(s.at) < Duration::from_secs(1))
    {
        return last.limit;
    }
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    let resources = sample();
    let previous = cache
        .as_ref()
        .filter(|s| now.duration_since(s.at) < Duration::from_secs(60));
    let limit = match &resources {
        Some(current) => {
            let busy = previous
                .and_then(|s| s.resources.as_ref())
                .and_then(|old| utilization(old, current));
            target(
                cpus,
                current.available,
                busy,
                previous.map_or(2, |s| s.limit),
            )
        }
        None => cpus.min(2),
    };
    *cache = Some(Sample {
        at: now,
        resources,
        limit,
    });
    limit
}

#[cfg(target_os = "linux")]
fn sample() -> Option<Resources> {
    use std::fs::read_to_string;
    let memory = read_to_string("/proc/meminfo").ok()?;
    let kb = memory
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?;
    let mut available = kb.checked_mul(1024)?;
    // A cgroup may have much less memory than /proc/meminfo reports.
    if let Ok(groups) = read_to_string("/proc/self/cgroup") {
        if let Some(path) = groups.lines().find_map(|line| line.strip_prefix("0::/")) {
            let root = std::path::Path::new("/sys/fs/cgroup");
            let mut dir = root.to_owned();
            for part in std::iter::once("").chain(path.split('/')) {
                if matches!(part, ".." | ".") {
                    break;
                }
                dir.push(part);
                let bytes = |name: &str| {
                    read_to_string(dir.join(name))
                        .ok()?
                        .trim()
                        .parse::<u64>()
                        .ok()
                };
                if let (Some(max), Some(used)) = (bytes("memory.max"), bytes("memory.current")) {
                    available = available.min(max.saturating_sub(used));
                }
            }
        }
    }
    let stat = read_to_string("/proc/stat").ok()?;
    let mut fields = stat
        .lines()
        .next()?
        .strip_prefix("cpu ")?
        .split_whitespace();
    // Guest time is already included in user/nice. Count I/O wait as busy so
    // saturated storage doesn't trigger more concurrent readers.
    let mut ticks = [0u64; 8];
    for tick in &mut ticks {
        *tick = fields.next()?.parse().ok()?;
    }
    Some(Resources {
        available,
        idle: ticks[3],
        total: ticks.iter().sum(),
    })
}

#[cfg(target_os = "macos")]
fn sample() -> Option<Resources> {
    use std::sync::OnceLock;
    static HOST: OnceLock<libc::mach_port_t> = OnceLock::new();
    // SAFETY: retain one host send right for the process lifetime. Both Mach
    // calls use matching libc structs, flavors and counts in integer units.
    unsafe {
        let host = *HOST.get_or_init(|| libc::mach_host_self());
        let mut vm: libc::vm_statistics64 = std::mem::zeroed();
        let mut cpu: libc::host_cpu_load_info = std::mem::zeroed();
        let mut nv = libc::HOST_VM_INFO64_COUNT;
        let mut nc = libc::HOST_CPU_LOAD_INFO_COUNT;
        if libc::host_statistics64(host, libc::HOST_VM_INFO64, (&raw mut vm).cast(), &mut nv) != 0
            || libc::host_statistics(
                host,
                libc::HOST_CPU_LOAD_INFO,
                (&raw mut cpu).cast(),
                &mut nc,
            ) != 0
        {
            return None;
        }
        let page = u64::try_from(libc::sysconf(libc::_SC_PAGESIZE)).ok()?;
        // Free plus reclaimable inactive pages is an estimate on macOS.
        let pages = u64::from(vm.free_count) + u64::from(vm.inactive_count);
        Some(Resources {
            available: pages.checked_mul(page)?,
            idle: u64::from(cpu.cpu_ticks[libc::CPU_STATE_IDLE as usize]),
            total: cpu.cpu_ticks.into_iter().map(u64::from).sum(),
        })
    }
}

#[cfg(windows)]
fn sample() -> Option<Resources> {
    #[repr(C)]
    #[derive(Default)]
    struct MemoryStatus {
        length: u32,
        load: u32,
        total_phys: u64,
        available_phys: u64,
        total_page: u64,
        available_page: u64,
        total_virtual: u64,
        available_virtual: u64,
        available_extended: u64,
    }
    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    impl FileTime {
        fn ticks(self) -> u64 {
            (u64::from(self.high) << 32) | u64::from(self.low)
        }
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalMemoryStatusEx(status: *mut MemoryStatus) -> i32;
        fn GetSystemTimes(idle: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
    }
    let mut memory = MemoryStatus {
        length: std::mem::size_of::<MemoryStatus>() as u32,
        ..Default::default()
    };
    let (mut idle, mut kernel, mut user) = (
        FileTime::default(),
        FileTime::default(),
        FileTime::default(),
    );
    // SAFETY: ABI-compatible, writable output structs live through both calls.
    let ok = unsafe {
        GlobalMemoryStatusEx(&mut memory) != 0
            && GetSystemTimes(&mut idle, &mut kernel, &mut user) != 0
    };
    ok.then(|| Resources {
        available: memory.available_phys.min(memory.available_page),
        idle: idle.ticks(),
        total: kernel.ticks() + user.ticks(), // Kernel time includes idle.
    })
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
fn sample() -> Option<Resources> {
    None
}

#[test]
fn adaptive_admission_ramps_up_and_backs_off() {
    let mut limit = target(20, 32 * GIB, None, 12);
    assert_eq!(limit, 6);
    for _ in 0..8 {
        limit = target(20, 32 * GIB, Some(25), limit);
    }
    assert_eq!(limit, MAX_SLOTS);
    assert_eq!(target(20, 32 * GIB, Some(76), 8), 8);
    assert_eq!(target(20, 32 * GIB, Some(90), 8), 7);
    assert_eq!(target(20, 32 * GIB, Some(96), 8), 4);
    assert_eq!(target(20, 7 * GIB, Some(29), 8), 3);
    assert_eq!(target(20, 2 * GIB, None, 8), 1);
    assert_eq!(target(1, 32 * GIB, None, 2), 1);
}

#[test]
fn ignores_reset_or_stale_counters() {
    let r = |idle, total| Resources {
        idle,
        total,
        available: 0,
    };
    assert_eq!(utilization(&r(10, 20), &r(35, 120)), Some(75));
    assert_eq!(utilization(&r(10, 20), &r(10, 20)), None);
    assert_eq!(utilization(&r(10, 20), &r(1, 2)), None);
}
