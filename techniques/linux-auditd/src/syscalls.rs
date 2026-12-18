//! Linux auditd architecture and syscall number resolution tables.

/// Resolve a Linux audit `arch=<hex>` value (or canonical name) to an architecture name.
pub fn resolve_arch(raw: &str) -> Option<&'static str> {
    let trimmed = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim());

    match trimmed.to_ascii_lowercase().as_str() {
        "c000003e" | "x86_64" => Some("x86_64"),
        "c00000b7" | "aarch64" => Some("aarch64"),
        "40000003" | "i386" | "i686" => Some("i386"),
        "40000028" | "arm" => Some("arm"),
        "c0000015" | "ppc64le" => Some("ppc64le"),
        "80000015" | "ppc64" => Some("ppc64"),
        "80000016" | "s390x" => Some("s390x"),
        "c00000f3" | "riscv64" => Some("riscv64"),
        _ => None,
    }
}

/// Resolve a Linux syscall number to its canonical name for `x86_64`, `aarch64`, or `i386`.
pub fn resolve_syscall(arch: &str, number: u64) -> Option<&'static str> {
    match arch {
        "x86_64" => resolve_x86_64(number),
        "aarch64" => resolve_aarch64(number),
        "i386" => resolve_i386(number),
        _ => None,
    }
}

fn resolve_x86_64(number: u64) -> Option<&'static str> {
    match number {
        2 => Some("open"),
        10 => Some("mprotect"),
        41 => Some("socket"),
        42 => Some("connect"),
        43 => Some("accept"),
        49 => Some("bind"),
        56 => Some("clone"),
        57 => Some("fork"),
        58 => Some("vfork"),
        59 => Some("execve"),
        62 => Some("kill"),
        82 => Some("rename"),
        87 => Some("unlink"),
        90 => Some("chmod"),
        91 => Some("fchmod"),
        92 => Some("chown"),
        93 => Some("fchown"),
        101 => Some("ptrace"),
        105 => Some("setuid"),
        106 => Some("setgid"),
        113 => Some("setreuid"),
        114 => Some("setregid"),
        117 => Some("setresuid"),
        119 => Some("setresgid"),
        155 => Some("pivot_root"),
        157 => Some("prctl"),
        161 => Some("chroot"),
        165 => Some("mount"),
        166 => Some("umount2"),
        175 => Some("init_module"),
        176 => Some("delete_module"),
        200 => Some("tkill"),
        234 => Some("tgkill"),
        257 => Some("openat"),
        260 => Some("fchownat"),
        263 => Some("unlinkat"),
        264 => Some("renameat"),
        268 => Some("fchmodat"),
        288 => Some("accept4"),
        313 => Some("finit_module"),
        316 => Some("renameat2"),
        317 => Some("seccomp"),
        319 => Some("memfd_create"),
        321 => Some("bpf"),
        322 => Some("execveat"),
        323 => Some("userfaultfd"),
        _ => None,
    }
}

fn resolve_aarch64(number: u64) -> Option<&'static str> {
    match number {
        35 => Some("unlinkat"),
        38 => Some("renameat"),
        39 => Some("umount2"),
        40 => Some("mount"),
        41 => Some("pivot_root"),
        51 => Some("chroot"),
        52 => Some("fchmod"),
        53 => Some("fchmodat"),
        54 => Some("fchownat"),
        55 => Some("fchown"),
        56 => Some("openat"),
        105 => Some("init_module"),
        106 => Some("delete_module"),
        117 => Some("ptrace"),
        129 => Some("kill"),
        130 => Some("tkill"),
        131 => Some("tgkill"),
        143 => Some("setregid"),
        144 => Some("setgid"),
        145 => Some("setreuid"),
        146 => Some("setuid"),
        147 => Some("setresuid"),
        149 => Some("setresgid"),
        167 => Some("prctl"),
        198 => Some("socket"),
        200 => Some("bind"),
        202 => Some("accept"),
        203 => Some("connect"),
        220 => Some("clone"),
        221 => Some("execve"),
        226 => Some("mprotect"),
        242 => Some("accept4"),
        273 => Some("finit_module"),
        276 => Some("renameat2"),
        277 => Some("seccomp"),
        279 => Some("memfd_create"),
        280 => Some("bpf"),
        281 => Some("execveat"),
        282 => Some("userfaultfd"),
        _ => None,
    }
}

fn resolve_i386(number: u64) -> Option<&'static str> {
    match number {
        2 => Some("fork"),
        5 => Some("open"),
        10 => Some("unlink"),
        11 => Some("execve"),
        15 => Some("chmod"),
        21 => Some("mount"),
        23 => Some("setuid"),
        26 => Some("ptrace"),
        37 => Some("kill"),
        38 => Some("rename"),
        46 => Some("setgid"),
        52 => Some("umount2"),
        61 => Some("chroot"),
        70 => Some("setreuid"),
        71 => Some("setregid"),
        94 => Some("fchmod"),
        95 => Some("fchown"),
        120 => Some("clone"),
        125 => Some("mprotect"),
        128 => Some("init_module"),
        129 => Some("delete_module"),
        164 => Some("setresuid"),
        170 => Some("setresgid"),
        172 => Some("prctl"),
        182 => Some("chown"),
        190 => Some("vfork"),
        217 => Some("pivot_root"),
        238 => Some("tkill"),
        270 => Some("tgkill"),
        295 => Some("openat"),
        298 => Some("fchownat"),
        301 => Some("unlinkat"),
        302 => Some("renameat"),
        306 => Some("fchmodat"),
        350 => Some("finit_module"),
        353 => Some("renameat2"),
        354 => Some("seccomp"),
        356 => Some("memfd_create"),
        357 => Some("bpf"),
        358 => Some("execveat"),
        359 => Some("socket"),
        361 => Some("bind"),
        362 => Some("connect"),
        364 => Some("accept4"),
        374 => Some("userfaultfd"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_common_arches_and_syscalls() {
        assert_eq!(resolve_arch("c000003e"), Some("x86_64"));
        assert_eq!(resolve_arch("C00000B7"), Some("aarch64"));
        assert_eq!(resolve_arch("40000003"), Some("i386"));

        assert_eq!(resolve_syscall("x86_64", 59), Some("execve"));
        assert_eq!(resolve_syscall("x86_64", 322), Some("execveat"));
        assert_eq!(resolve_syscall("x86_64", 42), Some("connect"));
        assert_eq!(resolve_syscall("x86_64", 321), Some("bpf"));
        assert_eq!(resolve_syscall("x86_64", 319), Some("memfd_create"));

        assert_eq!(resolve_syscall("aarch64", 221), Some("execve"));
        assert_eq!(resolve_syscall("aarch64", 281), Some("execveat"));
        assert_eq!(resolve_syscall("aarch64", 203), Some("connect"));
        assert_eq!(resolve_syscall("aarch64", 280), Some("bpf"));
        assert_eq!(resolve_syscall("aarch64", 279), Some("memfd_create"));

        assert_eq!(resolve_syscall("i386", 11), Some("execve"));
        assert_eq!(resolve_syscall("x86_64", 99999), None);
    }
}
