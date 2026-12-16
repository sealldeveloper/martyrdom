use martyrdom_windows_wifi::audit_file;
use std::{path::PathBuf, sync::atomic::AtomicBool};

#[test]
fn validates_explicit_wifight_wlan_profiles_without_disclosing_keys() {
    let Some(root) = std::env::var_os("MARTYRDOM_WIFI_PROFILE_ROOT") else {
        eprintln!("not run: set MARTYRDOM_WIFI_PROFILE_ROOT to an original Interfaces directory");
        return;
    };
    let root = PathBuf::from(root);
    let mut count = 0;
    for interface in std::fs::read_dir(root).unwrap().take(128) {
        let interface = interface.unwrap();
        if !interface.file_type().unwrap().is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(interface.path()).unwrap().take(128) {
            let entry = entry.unwrap();
            if !entry.file_type().unwrap().is_file()
                || entry.path().extension().and_then(|s| s.to_str()) != Some("xml")
            {
                continue;
            }
            let artifact = audit_file(
                &entry.path(),
                "original/Wlansvc/profile.xml",
                None,
                &AtomicBool::new(false),
            )
            .unwrap();
            assert_eq!(artifact["type"], "network.wifi_profile");
            assert_eq!(artifact["attributes"]["secretMaterialEmitted"], false);
            assert!(artifact["attributes"].get("keyMaterial").is_none());
            assert!(artifact["attributes"]["profileName"].is_string());
            count += 1;
        }
    }
    assert_eq!(
        count, 2,
        "this explicit fixture expects WiFight's two original profiles"
    );
    eprintln!("validated {count} original WLAN profiles; no key material emitted");
}
