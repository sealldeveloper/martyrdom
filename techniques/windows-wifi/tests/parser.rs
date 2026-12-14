use martyrdom_windows_wifi::{MAX_BYTES, audit_bytes, audit_file};
use std::sync::atomic::AtomicBool;

const NS: &str = "http://www.microsoft.com/networking/WLAN/profile/v1";
fn profile() -> String {
    format!(
        r#"<WLANProfile xmlns="{NS}"><name>Lab WiFi</name><SSIDConfig><SSID><hex>4C6162</hex><name>Lab</name></SSID></SSIDConfig><connectionType>ESS</connectionType><connectionMode>auto</connectionMode><MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase</keyType><protected>true</protected><keyMaterial>DO_NOT_EMIT_PRIVATE_KEY_OR_PASSWORD</keyMaterial></sharedKey></security></MSM></WLANProfile>"#
    )
}
fn audit(text: &str) -> Result<serde_json::Value, &'static str> {
    audit_bytes(
        text.as_bytes(),
        "C/ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/profile.xml",
        None,
        &AtomicBool::new(false),
    )
}

#[test]
fn emits_only_allowlisted_metadata_and_exact_provenance() {
    let text = profile();
    let artifact = audit(&text).unwrap();
    assert_eq!(artifact["attributes"]["ssidName"], "Lab");
    assert_eq!(artifact["attributes"]["authentication"], "WPA2PSK");
    assert_eq!(artifact["attributes"]["keyMaterialPresent"], true);
    assert_eq!(artifact["attributes"]["keyProtected"], "true");
    assert_eq!(
        artifact["attributes"]["profileAppliedOrConnected"],
        serde_json::Value::Null
    );
    assert_eq!(artifact["provenance"]["byteLength"], text.len());
    assert!(!artifact.to_string().contains("DO_NOT_EMIT"));
}

#[test]
fn rejects_dtd_foreign_namespace_duplicate_and_nested_scalars() {
    assert!(
        audit(&format!(
            "<!DOCTYPE WLANProfile [<!ENTITY a 'b'>]>{}",
            profile()
        ))
        .is_err()
    );
    assert!(audit(&profile().replace(NS, "urn:unrelated")).is_err());
    assert!(
        audit(&profile().replace("<name>Lab WiFi</name>", "<name>A</name><name>B</name>")).is_err()
    );
    assert!(
        audit(&profile().replace("<name>Lab WiFi</name>", "<name><b>nested</b></name>")).is_err()
    );
    assert!(audit("<html/>").is_err());
}

#[test]
fn supports_bom_marked_utf16_and_rejects_invalid_encodings() {
    for little in [false, true] {
        let mut bytes = if little {
            vec![0xff, 0xfe]
        } else {
            vec![0xfe, 0xff]
        };
        for unit in profile().encode_utf16() {
            bytes.extend(if little {
                unit.to_le_bytes()
            } else {
                unit.to_be_bytes()
            });
        }
        assert_eq!(
            audit_bytes(&bytes, "profile.xml", None, &AtomicBool::new(false)).unwrap()["attributes"]
                ["ssidName"],
            "Lab"
        );
    }
    assert!(audit_bytes(&[0xff, 0xfe, 0xff], "p", None, &AtomicBool::new(false)).is_err());
    assert!(audit_bytes(&[0xff], "p", None, &AtomicBool::new(false)).is_err());
}

#[test]
fn enforces_byte_scalar_node_depth_and_cancellation_bounds() {
    assert!(audit_bytes(&vec![0; MAX_BYTES + 1], "p", None, &AtomicBool::new(false)).is_err());
    assert!(audit(&profile().replace("Lab WiFi", &"a".repeat(1025))).is_err());
    assert!(
        audit(&profile().replace("</WLANProfile>", &("<x/>".repeat(9000) + "</WLANProfile>")))
            .is_err()
    );
    let deep = "<x>".repeat(40) + &"</x>".repeat(40);
    assert!(audit(&profile().replace("</WLANProfile>", &(deep + "</WLANProfile>"))).is_err());
    assert!(audit_bytes(profile().as_bytes(), "p", None, &AtomicBool::new(true)).is_err());
}

#[test]
fn empty_profile_does_not_invent_connection_or_credentials() {
    let artifact = audit(&format!("<WLANProfile xmlns=\"{NS}\"/>")).unwrap();
    assert_eq!(artifact["attributes"]["keyMaterialPresent"], false);
    assert_eq!(artifact["attributes"]["ssidName"], serde_json::Value::Null);
}

#[test]
fn regular_file_only() {
    let dir = tempfile::tempdir().unwrap();
    assert!(audit_file(dir.path(), "p", None, &AtomicBool::new(false)).is_err());
    let file = dir.path().join("profile.xml");
    std::fs::write(&file, profile()).unwrap();
    assert!(audit_file(&file, "p", None, &AtomicBool::new(false)).is_ok());
    #[cfg(unix)]
    {
        let link = dir.path().join("link.xml");
        std::os::unix::fs::symlink(file, &link).unwrap();
        assert!(audit_file(&link, "p", None, &AtomicBool::new(false)).is_err());
    }
}
