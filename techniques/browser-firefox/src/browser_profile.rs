//! Conservative, path-based Firefox-family attribution. A compatible SQLite schema alone
//! does not identify a browser, and an unrelated `Profiles` directory is not evidence.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserProfile {
    pub browser: &'static str,
    pub name: String,
    pub path: String,
}

pub fn infer(source_path: &str) -> Option<BrowserProfile> {
    let normalized = source_path.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    // These roots are deliberately vendor-specific. The suffix must identify a
    // *single* profile directory, not just contain a browser name elsewhere.
    let roots: &[(&str, &str)] = &[
        ("/browser/torbrowser/data/browser/", "Tor Browser"),
        ("/appdata/roaming/mullvad/mullvadbrowser/profiles/", "Mullvad Browser"),
        ("/appdata/roaming/mozilla/firefox/profiles/", "Mozilla Firefox"),
        ("/appdata/local/mozilla/firefox/profiles/", "Mozilla Firefox"),
        ("/.mozilla/firefox/", "Mozilla Firefox"),
        ("/library/application support/firefox/profiles/", "Mozilla Firefox"),
        ("/appdata/roaming/librewolf/profiles/", "LibreWolf"),
        ("/.librewolf/", "LibreWolf"),
        ("/.config/librewolf/librewolf/", "LibreWolf"),
        ("/library/application support/librewolf/profiles/", "LibreWolf"),
        ("/appdata/roaming/waterfox/profiles/", "Waterfox"),
        ("/.waterfox/", "Waterfox"),
        ("/library/application support/waterfox/profiles/", "Waterfox"),
        ("/appdata/roaming/floorp/profiles/", "Floorp"),
        ("/.floorp/", "Floorp"),
        ("/library/application support/floorp/profiles/", "Floorp"),
        ("/appdata/roaming/zen/profiles/", "Zen Browser"),
        ("/.zen/", "Zen Browser"),
        ("/library/application support/zen/profiles/", "Zen Browser"),
    ];
    for (root, browser) in roots {
        let Some(start) = lower.find(root) else { continue };
        let profile_start = start + root.len();
        let tail = &normalized[profile_start..];
        let Some((name, _)) = tail.split_once('/') else { continue };
        if name.is_empty() || name == "." || name == ".." { continue }
        if *browser == "Tor Browser" {
            if !name.eq_ignore_ascii_case("profile.default") { continue }
        }
        return Some(BrowserProfile {
            browser,
            name: name.to_owned(),
            path: normalized[..profile_start + name.len()].to_owned(),
        });
    }
    None
}

pub fn installed_xpi_path(source_path: &str) -> bool {
    let normalized = source_path.replace('\\', "/");
    let Some(profile) = infer(&normalized) else { return false };
    let remainder = &normalized[profile.path.len()..];
    let Some(package) = remainder.strip_prefix('/').and_then(|tail| tail.split_once('/')) else { return false };
    if !package.0.eq_ignore_ascii_case("extensions") { return false }
    let filename = package.1;
    filename.len() > 4 && filename.to_ascii_lowercase().ends_with(".xpi") && !filename.contains('/')
}

#[cfg(test)]
mod tests {
    use super::{infer, installed_xpi_path};

    #[test]
    fn identifies_vendor_profiles_without_trusting_arbitrary_profiles() {
        for (path, browser) in [
            ("C:/Tor Browser/Browser/TorBrowser/Data/Browser/profile.default/places.sqlite", "Tor Browser"),
            ("C:/Users/A/AppData/Roaming/Mullvad/MullvadBrowser/Profiles/54czqam8.default-release/places.sqlite", "Mullvad Browser"),
            ("C:/Users/A/AppData/Roaming/LibreWolf/Profiles/abc.default/places.sqlite", "LibreWolf"),
            ("/home/a/.config/librewolf/librewolf/abc.default/places.sqlite", "LibreWolf"),
            ("C:/Users/A/AppData/Roaming/Waterfox/Profiles/abc.default/places.sqlite", "Waterfox"),
            ("/home/a/.floorp/abc.default/places.sqlite", "Floorp"),
            ("C:/Users/A/AppData/Roaming/zen/Profiles/abc.default/places.sqlite", "Zen Browser"),
            ("/home/a/.zen/abc.default/places.sqlite", "Zen Browser"),
            ("/home/a/.mozilla/firefox/abc.default/places.sqlite", "Mozilla Firefox"),
        ] {
            let profile = infer(path).unwrap_or_else(|| panic!("{path}"));
            assert_eq!(profile.browser, browser, "{path}");
            assert!(profile.path.ends_with(&profile.name));
        }
        for path in [
            "/home/a/Downloads/places.sqlite",
            "/home/a/Downloads/TorBrowser/Data/Browser/places.sqlite",
            "/home/a/Browser/TorBrowser/Data/Browser/profile.other/places.sqlite",
            "/home/a/Profiles/abc/places.sqlite",
            "C:/Users/A/AppData/Roaming/Mullvad/OtherBrowser/Profiles/54czqam8.default-release/places.sqlite",
            "C:/Users/A/AppData/Roaming/Mullvad/MullvadBrowser/Profiles/places.sqlite",
            "/home/a/.zen/places.sqlite",
            "/home/a/.zen/../places.sqlite",
            "/opt/Browser/MullvadBrowser/Data/Browser/profile.default/places.sqlite",
        ] { assert!(infer(path).is_none(), "{path}"); }
    }

    #[test]
    fn xpi_requires_immediate_profile_extensions_child() {
        for path in [
            "/home/a/.mozilla/firefox/abc.default/extensions/a@b.xpi",
            "/home/a/.zen/abc.default/extensions/a@b.xpi",
            "C:/Users/A/AppData/Roaming/Mullvad/MullvadBrowser/Profiles/54czqam8.default-release/extensions/addon.xpi",
            "/opt/Browser/TorBrowser/Data/Browser/profile.default/extensions/a@b.xpi",
        ] { assert!(installed_xpi_path(path), "{path}"); }
        for path in [
            "/home/a/Downloads/extensions/a@b.xpi",
            "/home/a/.zen/abc.default/Downloads/extensions/a@b.xpi",
            "/home/a/.zen/abc.default/extensions/nested/a@b.xpi",
            "/home/a/.zen/extensions/a@b.xpi",
            "C:/Users/A/AppData/Roaming/Mullvad/MullvadBrowser/Profiles/54czqam8.default-release/Downloads/extensions/addon.xpi",
            "/opt/Browser/MullvadBrowser/Data/Browser/profile.default/extensions/a@b.xpi",
        ] { assert!(!installed_xpi_path(path), "{path}"); }
    }
}
