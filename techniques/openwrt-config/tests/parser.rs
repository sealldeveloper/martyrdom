use martyrdom_openwrt_config::{MAX_BYTES, audit_file_limited, parse_opkg, parse_uci};
use std::{path::PathBuf, sync::atomic::AtomicBool};
#[test]
fn typed_interface_route_and_source_spans_are_preserved_without_passwords() {
    let text = include_str!("../fixtures/network");
    let a = parse_uci(
        text,
        "network",
        "etc/config/network",
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(a.len(), 2);
    assert_eq!(a[0]["type"], "network.openwrt_interface");
    assert_eq!(a[1]["type"], "network.openwrt_route");
    assert_eq!(
        a[0]["attributes"]["options"]["dns"],
        serde_json::json!(["192.0.2.53", "2001:db8::53"])
    );
    assert_eq!(a[1]["attributes"]["options"]["target"], "198.51.100.0");
    assert_eq!(
        a[0]["attributes"]["redacted_option_names"],
        serde_json::json!(["password"])
    );
    assert!(
        !serde_json::to_string(&a)
            .unwrap()
            .contains("PRIVATE_NETWORK_SENTINEL")
    );
    let offset = a[1]["provenance"]["byteOffset"].as_u64().unwrap() as usize;
    assert!(text[offset..].starts_with("config route"));
}
#[test]
fn wlan_keys_rpcd_passwords_and_embedded_url_secrets_are_not_emitted() {
    let wireless = parse_uci(
        include_str!("../fixtures/wireless"),
        "wireless",
        "etc/config/wireless",
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(
        wireless[1]["attributes"]["options"]["ssid"],
        "Synthetic Lab"
    );
    assert!(
        !serde_json::to_string(&wireless)
            .unwrap()
            .contains("PRIVATE_WLAN_SENTINEL")
    );
    let rpcd = parse_uci(
        "config login\noption username root\noption password PRIVATE_RPC_SENTINEL\n",
        "rpcd",
        "etc/config/rpcd",
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(rpcd[0]["attributes"]["options"]["username"], "root");
    assert!(
        !serde_json::to_string(&rpcd)
            .unwrap()
            .contains("PRIVATE_RPC_SENTINEL")
    );
    let dhcp = parse_uci(
        "config dnsmasq\nlist server 'https://user:PRIVATE_URI_SENTINEL@host/'\n",
        "dhcp",
        "etc/config/dhcp",
        &AtomicBool::new(false),
    )
    .unwrap();
    assert!(
        !serde_json::to_string(&dhcp)
            .unwrap()
            .contains("PRIVATE_URI_SENTINEL")
    );
}
#[test]
fn opkg_installed_state_and_missing_paths_are_honest() {
    let result = parse_opkg(
        include_str!("../fixtures/status"),
        "usr/lib/opkg/status",
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(result.len(), 2);
    assert_eq!(result[0]["type"], "os.installed_application");
    assert_eq!(result[0]["attributes"]["depends"], "libc, libubox");
    assert_eq!(
        result[0]["attributes"]["installation_paths"],
        serde_json::json!([])
    );
    assert_eq!(result[1]["type"], "os.package_state");
    assert_eq!(result[1]["attributes"]["installed"], false);
    assert!(
        !serde_json::to_string(&result)
            .unwrap()
            .contains("PRIVATE_DESCRIPTION_SENTINEL")
    );
    for status in [
        "install user installed",
        "install hold installed",
        "install ok installed",
    ] {
        let a = parse_opkg(
            &format!("Package: p\nStatus: {status}\n"),
            "status",
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(a[0]["attributes"]["installed"], true);
    }
    for status in [
        "installed",
        "garbage installed",
        "install ok not-installed",
        "install ok unpacked",
        "install ok half-installed",
    ] {
        let a = parse_opkg(
            &format!("Package: p\nStatus: {status}\n"),
            "status",
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(a[0]["attributes"]["installed"], false);
    }
}
#[test]
fn malformed_inputs_duplicates_and_bounds_fail_closed() {
    for text in [
        "Package missing-colon\n",
        "Version: 1\n",
        "Package: p\nPackage: p\n",
    ] {
        assert!(parse_opkg(text, "status", &AtomicBool::new(false)).is_err());
    }
    assert!(
        parse_uci(
            "config x\noption a 'unfinished",
            "system",
            "system",
            &AtomicBool::new(false)
        )
        .is_err()
    );
    assert!(parse_uci("config system", "system", "system", &AtomicBool::new(true)).is_err());
    assert!(
        parse_opkg(
            &format!("Package: p\nVersion: {}\n", "x".repeat(4097)),
            "status",
            &AtomicBool::new(false)
        )
        .is_err()
    );
}
#[test]
fn firmware_identity_is_literal_and_path_scoped() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("staged");
    let parse = |source| audit_file_limited(&path, source, None, &AtomicBool::new(false), MAX_BYTES, &[]);
    let text = include_str!("../fixtures/openwrt_release");
    std::fs::write(&path, text).unwrap();
    let rows = parse("etc/openwrt_release").unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["type"], "os.firmware_release");
    assert_eq!(rows[0]["attributes"]["version"], "23.05.0");
    assert_eq!(rows[0]["attributes"]["architecture"], "mips_24kc");
    assert_eq!(rows[0]["provenance"]["byteLength"], text.len());
    assert!(!rows[0].to_string().contains("not-for-output"));
    assert!(parse("tmp/openwrt_release").is_err());
    for extra in ["DISTRIB_RELEASE=duplicate", "DISTRIB_ID=$(invalid)", "\0"] {
        std::fs::write(&path, format!("{text}{extra}")).unwrap();
        assert!(parse("etc/openwrt_release").is_err());
    }
}

#[test]
fn bounded_regular_file_boundary_rejects_symlinks() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("network");
    std::fs::write(&path, include_str!("../fixtures/network")).unwrap();
    assert_eq!(
        audit_file_limited(
            &path,
            "etc/config/network",
            None,
            &AtomicBool::new(false),
            MAX_BYTES,
            &[]
        )
        .unwrap()
        .len(),
        2
    );
    assert!(
        audit_file_limited(
            &path,
            "etc/config/network",
            None,
            &AtomicBool::new(false),
            1,
            &[]
        )
        .is_err()
    );
    assert!(
        audit_file_limited(
            &path,
            "tmp/network",
            None,
            &AtomicBool::new(false),
            MAX_BYTES,
            &[]
        )
        .is_err()
    );
    assert!(
        audit_file_limited(
            &path,
            "var/lib/dpkg/status",
            None,
            &AtomicBool::new(false),
            MAX_BYTES,
            &[]
        )
        .is_err()
    );
    #[cfg(unix)]
    {
        let link = temp.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(
            audit_file_limited(
                &link,
                "etc/config/network",
                None,
                &AtomicBool::new(false),
                MAX_BYTES,
                &[]
            )
            .is_err()
        );
    }
    assert!(
        audit_file_limited(
            &path,
            "etc/config/network",
            None,
            &AtomicBool::new(false),
            MAX_BYTES,
            &[PathBuf::from("unrelated")]
        )
        .is_err()
    );
}
