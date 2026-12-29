//! Guard the on-disk selector manifests, not just parser-side browser labels.
use serde_json::Value;
use std::path::Path;

fn manifest(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join(name)
        .join("technique.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn matches_selector(selector: &Value, source: &str, basename: &str) -> bool {
    if selector["sourceRootOnly"].as_bool() == Some(true) {
        return false;
    }
    if let Some(name) = selector["basename"].as_str() {
        if !name.eq_ignore_ascii_case(basename) { return false; }
    } else if let Some(prefix) = selector["basenamePrefix"].as_str() {
        if !basename.to_ascii_lowercase().starts_with(&prefix.to_ascii_lowercase()) { return false; }
    } else if let Some(ext) = selector["extension"].as_str() {
        if !basename.to_ascii_lowercase().ends_with(&format!(".{}", ext.to_ascii_lowercase())) { return false; }
    } else { return false; }
    let path = source.replace('\\', "/").to_ascii_lowercase();
    let has = |needle: &str| path.contains(&needle.to_ascii_lowercase());
    selector["pathContains"].as_str().is_none_or(&has)
        && selector["pathContainsAny"].as_array().is_none_or(|list| list.iter().filter_map(Value::as_str).any(has))
}

fn staged(name: &str, source: &str, basename: &str) -> bool {
    manifest(name)["selectors"].as_array().unwrap().iter().any(|s| matches_selector(s, source, basename))
}

#[test]
fn exact_browser_fork_paths_are_selected_without_other_packages() {
    let gx_win = "C:/Users/u/AppData/Roaming/Opera Software/Opera GX Stable/History";
    let gx_mac = "/Users/u/Library/Application Support/com.operasoftware.OperaGX/History";
    let arc_win = "C:/Users/u/AppData/Local/Packages/TheBrowserCompany.Arc_ttt1ap7aakyb4/LocalCache/Local/Arc/User Data/Default/History";
    let arc_mac = "/Users/u/Library/Application Support/Arc/User Data/Default/History";
    let brave = "/Users/u/Library/Application Support/BraveSoftware/Brave-Browser/Default/History";
    let vivaldi = "C:/Users/u/AppData/Local/Vivaldi/User Data/Default/History";
    for path in [gx_win,gx_mac,arc_win,arc_mac,brave,vivaldi] {
        assert!(staged("browser-chromium", path, "History"), "{path}");
    }
    for path in [
        "C:/Users/u/AppData/Local/Packages/TheBrowserCompany.Arc_wrong/LocalCache/Local/Arc/User Data/Default/History",
        "/Users/u/Downloads/Arc/User Data/Default/History",
        "/Users/u/Library/Application Support/com.operasoftware.OperaGX-lookalike/History",
        "C:/Users/u/AppData/Roaming/Opera Software/Opera GX Stablex/History",
    ] {
        assert!(!staged("browser-chromium", path, "History"), "{path}");
    }
    for stem in [gx_win, gx_mac, arc_win, arc_mac].map(|path| path.trim_end_matches("History")) {
        let preference = format!("{stem}Preferences");
        for crate_name in ["browser-chromium", "browser-state", "browser-extensions"] {
            assert!(staged(crate_name, &preference, "Preferences"), "{crate_name}: {preference}");
        }
        let cache = format!("{stem}Cache/data_0");
        assert!(staged("browser-cache", &cache, "data_0"), "{cache}");
        let storage = format!("{stem}Local Storage/a.localstorage");
        assert!(staged("browser-storage", &storage, "a.localstorage"), "{storage}");
    }
    let wrong = "C:/Users/u/AppData/Local/Packages/TheBrowserCompany.Arc_wrong/LocalCache/Local/Arc/User Data/Default/";
    for (crate_name, basename) in [("browser-state", "Preferences"), ("browser-extensions", "Preferences"), ("browser-cache", "data_0"), ("browser-storage", "a.localstorage")] {
        let path = format!("{wrong}Cache/{basename}");
        assert!(!staged(crate_name, &path, basename), "{crate_name}: {path}");
    }

    // Snap / Flatpak & Epic / Android parity checks
    for stem in [
        "/home/u/snap/chromium/common/chromium/Default/",
        "/home/u/.var/app/com.google.Chrome/config/google-chrome/Default/",
        "/home/u/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser/Default/",
        "/home/u/.var/app/org.chromium.Chromium/config/chromium/Default/",
    ] {
        assert!(staged("browser-chromium", &format!("{stem}History"), "History"), "{stem}");
        assert!(staged("browser-state", &format!("{stem}Preferences"), "Preferences"), "{stem}");
        assert!(staged("browser-extensions", &format!("{stem}Preferences"), "Preferences"), "{stem}");
        assert!(staged("browser-cache", &format!("{stem}Cache/data_0"), "data_0"), "{stem}");
        assert!(staged("browser-storage", &format!("{stem}Local Storage/leveldb/000005.ldb"), "000005.ldb"), "{stem}");
    }
    for stem in [
        "C:/Users/u/AppData/Local/Epic Privacy Browser/User Data/Default/",
        "/Users/u/Library/Application Support/HiddenReflex/Epic/Default/",
        "/data/data/com.android.chrome/app_chrome/Default/",
        "/data/data/com.opera.browser/app_opera/",
        "/data/data/com.brave.browser/app_chrome/Default/",
        "/data/data/com.microsoft.emmx/app_chrome/Default/",
    ] {
        assert!(staged("browser-chromium", &format!("{stem}History"), "History"), "{stem}");
        assert!(staged("browser-state", &format!("{stem}Preferences"), "Preferences"), "{stem}");
        assert!(staged("browser-extensions", &format!("{stem}Preferences"), "Preferences"), "{stem}");
        assert!(staged("browser-storage", &format!("{stem}Local Storage/leveldb/000003.log"), "000003.log"), "{stem}");
    }
    for ff in [
        "/home/u/snap/firefox/common/.mozilla/firefox/abc.default/places.sqlite",
        "/home/u/.var/app/org.mozilla.firefox/.mozilla/firefox/abc.default/places.sqlite",
    ] {
        assert!(staged("browser-firefox", ff, "places.sqlite"), "{ff}");
    }
}
