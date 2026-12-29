//! Conservative, path-based Firefox-family attribution. A compatible SQLite schema alone
//! does not identify a browser, and an unrelated `Profiles` directory is not evidence.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserProfile {
    pub browser: &'static str,
    pub name: String,
    pub path: String,
}

// Restrict the new fork roots to a plausible user home. A vendor path copied
// into Downloads must not silently become evidence of an installed profile.
// An image/mount prefix is allowed before Windows/macOS Users/<user>.
fn credible_fork_home(prefix: &str, root: &str) -> bool {
    let parts: Vec<_> = prefix.split('/').filter(|part| !part.is_empty()).collect();
    if parts.iter().any(|part| part.eq_ignore_ascii_case("downloads")) {
        return false;
    }
    let Some(user) = parts.last() else { return false };
    if user.is_empty() || *user == "." || *user == ".." { return false; }
    let parent = parts.get(parts.len().saturating_sub(2)).copied().unwrap_or_default();
    if root.starts_with("/appdata/") || root.starts_with("/library/") {
        return parent.eq_ignore_ascii_case("users");
    }
    // Linux roots require /home/<user> or /root, not an arbitrary
    // directory whose name happens to include a browser's profile root.
    (prefix.starts_with("/home/") && parent == "home" && parts.len() == 2)
        || (prefix == "/root" && *user == "root")
}

pub fn infer(source_path: &str) -> Option<BrowserProfile> {
    let normalized = source_path.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    // Never attribute a profile after a traversal component in the supplied
    // source path. This is metadata, not a canonicalized filesystem path.
    if normalized.split('/').any(|part| part == "." || part == "..") {
        return None;
    }
    // These roots are deliberately vendor-specific. The suffix must identify a
    // *single* profile directory, not just contain a browser name elsewhere.
    let roots: &[(&str, &str)] = &[
        ("/browser/torbrowser/data/browser/", "Tor Browser"),
        ("/appdata/roaming/mullvad/mullvadbrowser/profiles/", "Mullvad Browser"),
        ("/appdata/roaming/mozilla/seamonkey/profiles/", "SeaMonkey"),
        ("/.mozilla/seamonkey/", "SeaMonkey"),
        ("/library/application support/seamonkey/profiles/", "SeaMonkey"),
        ("/appdata/roaming/moonchild productions/pale moon/profiles/", "Pale Moon"),
        ("/.moonchild productions/pale moon/", "Pale Moon"),
        ("/appdata/roaming/mozilla/firefox/profiles/", "Mozilla Firefox"),
        ("/appdata/local/mozilla/firefox/profiles/", "Mozilla Firefox"),
        ("/snap/firefox/common/.mozilla/firefox/", "Mozilla Firefox"),
        ("/.var/app/org.mozilla.firefox/.mozilla/firefox/", "Mozilla Firefox"),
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
        if matches!(*browser, "SeaMonkey" | "Pale Moon")
            && !credible_fork_home(&lower[..start], root)
        {
            continue;
        }
        let profile_start = start + root.len();
        let tail = &normalized[profile_start..];
        let Some((name, _)) = tail.split_once('/') else { continue };
        if name.is_empty() || name == "." || name == ".." { continue }
        // SeaMonkey and Pale Moon do not necessarily share Firefox's login,
        // session or extension formats. Only a directly contained Places DB
        // is identified automatically, and its parser checks the SQL schema.
        if matches!(*browser, "SeaMonkey" | "Pale Moon")
            && !tail[name.len()..].eq_ignore_ascii_case("/places.sqlite")
        {
            continue;
        }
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
            ("C:/Users/A/AppData/Roaming/Mozilla/SeaMonkey/Profiles/abc.default/places.sqlite", "SeaMonkey"),
            ("/home/a/.mozilla/seamonkey/abc.default/places.sqlite", "SeaMonkey"),
            ("/Users/a/Library/Application Support/SeaMonkey/Profiles/abc.default/places.sqlite", "SeaMonkey"),
            ("C:/Users/A/AppData/Roaming/Moonchild Productions/Pale Moon/Profiles/abc.default/places.sqlite", "Pale Moon"),
            ("/mnt/evidence/Users/A/AppData/Roaming/Moonchild Productions/Pale Moon/Profiles/abc.default/places.sqlite", "Pale Moon"),
            ("/root/.moonchild productions/pale moon/abc.default/places.sqlite", "Pale Moon"),
            ("/home/a/.moonchild productions/pale moon/abc.default/places.sqlite", "Pale Moon"),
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
            "/home/a/.mozilla/seamonkey/places.sqlite",
            "/home/a/.mozilla/seamonkey/abc.default/cookies.sqlite",
            "/home/a/.mozilla/seamonkey/abc.default/cache/places.sqlite",
            "/home/a/.mozilla/seamonkey/../firefox/abc.default/places.sqlite",
            "/home/a/.moonchild productions/pale moon/places.sqlite",
            "/home/a/.moonchild productions/pale moon/abc.default/logins.json",
            "C:/Users/A/AppData/Roaming/Moonchild Productions/Pale Moon/Profiles/abc.default/Downloads/places.sqlite",
            "/Users/a/Library/Application Support/Pale Moon/Profiles/abc.default/places.sqlite",
            "/home/a/Downloads/.mozilla/seamonkey/abc.default/places.sqlite",
            "C:/Users/A/Downloads/AppData/Roaming/Mozilla/SeaMonkey/Profiles/abc.default/places.sqlite",
            "/mnt/image/Downloads/Users/A/AppData/Roaming/Moonchild Productions/Pale Moon/Profiles/abc.default/places.sqlite",
            "/home/a/Downloads/.moonchild productions/pale moon/abc.default/places.sqlite",
            "/tmp/.mozilla/seamonkey/abc.default/places.sqlite",
            "/Users/a/Downloads/Library/Application Support/SeaMonkey/Profiles/abc.default/places.sqlite",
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
            "/home/a/.mozilla/seamonkey/abc.default/extensions/a@b.xpi",
            "/home/a/.moonchild productions/pale moon/abc.default/extensions/a@b.xpi",
        ] { assert!(!installed_xpi_path(path), "{path}"); }
    }
}
