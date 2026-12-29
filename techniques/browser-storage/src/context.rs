use serde_json::{Map, Value};

use crate::model::InputMessage;

pub(crate) fn metadata_string(metadata: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| metadata.get(*key).and_then(Value::as_str))
        .map(ToOwned::to_owned)
}

pub(crate) fn source_name(input: &InputMessage) -> String {
    metadata_string(&input.metadata, &["source_path", "sourcePath"])
        .unwrap_or_else(|| input.staged_path.display().to_string())
}

pub(crate) fn browser_context(input: &InputMessage) -> Map<String, Value> {
    let source_path = source_name(input);
    let lower = source_path.replace('\\', "/").to_ascii_lowercase();
    let family = metadata_string(&input.metadata, &["browser_family", "browserFamily"])
        .unwrap_or_else(|| infer_family(&lower).to_owned());
    let browser = metadata_string(&input.metadata, &["browser", "browser_name", "browserName"])
        .unwrap_or_else(|| infer_browser(&lower, &family).to_owned());
    let inferred = infer_profile(&source_path, &family);
    let profile = metadata_string(&input.metadata, &["profile", "profile_name", "profileName"])
        .or_else(|| inferred.as_ref().map(|(name, _)| name.clone()))
        .unwrap_or_else(|| "unknown".to_owned());
    let profile_path = metadata_string(&input.metadata, &["profile_path", "profilePath"])
        .or_else(|| inferred.map(|(_, path)| path));

    let mut context = Map::new();
    context.insert("browser_family".into(), Value::String(family));
    context.insert("browser".into(), Value::String(browser));
    context.insert("profile".into(), Value::String(profile.clone()));
    context.insert("profile_name".into(), Value::String(profile));
    if let Some(profile_path) = profile_path {
        context.insert("profile_path".into(), Value::String(profile_path));
    }
    context.insert("source_path".into(), Value::String(source_path));
    context.insert(
        "staged_companion_count".into(),
        Value::from(input.companions.len() as u64),
    );
    if let Some(object_id) = &input.object_id {
        context.insert("source_object_id".into(), object_id.clone());
    }
    context
}

pub(crate) fn extend_attributes(target: &mut Map<String, Value>, context: &Map<String, Value>) {
    for (key, value) in context {
        target.entry(key.clone()).or_insert_with(|| value.clone());
    }
}

fn infer_family(lower_path: &str) -> &'static str {
    if lower_path.contains("/mozilla/firefox/")
        || lower_path.contains("/.mozilla/firefox/")
        || lower_path.contains("/firefox/profiles/")
        || lower_path.contains("/librewolf/")
        || lower_path.contains("/.librewolf/")
        || lower_path.contains("/waterfox/")
        || lower_path.contains("/.waterfox/")
        || lower_path.contains("/floorp/")
        || lower_path.contains("/.floorp/")
        || lower_path.contains("/zen/profiles/")
        || lower_path.contains("/.zen/")
        || lower_path.contains("/torbrowser/data/browser/")
        || lower_path.contains("/mullvadbrowser/profiles/")
        || lower_path.ends_with("/webappsstore.sqlite")
        || lower_path.ends_with("/ls/data.sqlite")
    {
        "firefox"
    } else if lower_path.contains("/library/safari/")
        || lower_path.contains("/safari/localstorage/")
        || lower_path.contains("/com.apple.safari/")
        || lower_path.contains("/webkit/websitedata/localstorage/")
    {
        "safari"
    } else {
        "chromium"
    }
}

fn yandex_profile_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    ["/appdata/local/yandex/yandexbrowser/user data/",
     "/library/application support/yandex/yandexbrowser/",
     "/.cache/yandex-browser/"]
        .iter()
        .any(|root| lower.find(root).is_some_and(|index| {
            let prefix = &lower[..index];
            let Some((home, user)) = prefix.rsplit_once('/') else { return false };
            let expected_home = if *root == "/.cache/yandex-browser/" { "/home" } else { "/users" };
            if !home.ends_with(expected_home) || user.is_empty() || matches!(user, "." | "..") { return false; }
            let tail = &lower[index + root.len()..];
            let Some((profile, rest)) = tail.split_once('/') else { return false };
            let valid = profile == "default"
                || profile.strip_prefix("profile ").is_some_and(|number| number.parse::<u32>().is_ok());
            valid && !rest.is_empty() && !rest.split('/').any(|part| part == "." || part == "..")
        }))
}

fn infer_browser(lower_path: &str, family: &str) -> &'static str {
    match family {
        "firefox" if lower_path.contains("librewolf") => "LibreWolf",
        "firefox" if lower_path.contains("waterfox") => "Waterfox",
        "firefox" if lower_path.contains("floorp") => "Floorp",
        "firefox" if lower_path.contains("/zen/profiles/") || lower_path.contains("/.zen/") => {
            "Zen Browser"
        }
        "firefox" if lower_path.contains("/torbrowser/data/browser/") => "Tor Browser",
        "firefox" if lower_path.contains("/mullvadbrowser/profiles/") => "Mullvad Browser",
        "firefox" => "Mozilla Firefox",
        "safari" => "Safari",
        _ if lower_path.contains("microsoft/edge")
            || lower_path.contains("microsoft-edge")
            || lower_path.contains("/microsoft edge/")
            || lower_path.contains("/com.microsoft.emmx/") =>
        {
            "Microsoft Edge"
        }
        _ if lower_path.contains("bravesoftware")
            || lower_path.contains("brave-browser")
            || lower_path.contains("/com.brave.browser/") =>
        {
            "Brave"
        }
        _ if lower_path.contains("vivaldi") => "Vivaldi",
        _ if lower_path.contains("/appdata/local/epic privacy browser/user data/")
            || lower_path.contains("/library/application support/hiddenreflex/epic/") =>
        {
            "Epic Privacy Browser"
        }
        _ if lower_path.contains("/appdata/roaming/opera software/opera gx stable/")
            || lower_path.contains("/library/application support/com.operasoftware.operagx/") =>
        {
            "Opera GX"
        }
        _ if lower_path.contains("/appdata/roaming/opera software/opera stable/")
            || lower_path.contains("/library/application support/com.operasoftware.opera/")
            || lower_path.contains("/.config/opera/")
            || lower_path.contains("/com.opera.browser/") =>
        {
            "Opera"
        }
        _ if lower_path.contains("/library/application support/arc/user data/")
            || lower_path.contains("/appdata/local/packages/thebrowsercompany.arc_ttt1ap7aakyb4/localcache/local/arc/user data/") =>
        {
            "Arc"
        }
        _ if yandex_profile_path(lower_path) => "Yandex Browser",
        _ if lower_path.contains("/com.android.chrome/")
            || lower_path.contains("/com.google.chrome/") =>
        {
            "Google Chrome"
        }
        _ if lower_path.contains("chromium") => "Chromium",
        _ => "Google Chrome",
    }
}

#[cfg(test)]
mod yandex_tests {
    use super::browser_context;
    use crate::model::InputMessage;
    use serde_json::{Map, Value};

    fn browser(path: &str) -> Value {
        let mut metadata = Map::new();
        metadata.insert("source_path".into(), Value::from(path));
        let input = InputMessage {
            input_id: "test".into(), object_id: None,
            staged_path: "/stage/example.localstorage".into(), companions: vec![], metadata,
        };
        browser_context(&input)["browser"].clone()
    }

    #[test]
    fn yandex_requires_documented_root_and_profile() {
        for path in [
            "C:/Users/u/AppData/Local/Yandex/YandexBrowser/User Data/Default/Local Storage/example.localstorage",
            "/Users/u/Library/Application Support/Yandex/YandexBrowser/Profile 2/Local Storage/example.localstorage",
            "/home/u/.cache/yandex-browser/Default/Local Storage/example.localstorage",
        ] {
            assert_eq!(browser(path), "Yandex Browser", "{path}");
        }
        let mut metadata = Map::new();
        metadata.insert("source_path".into(), Value::from("/Users/u/Library/Application Support/Yandex/YandexBrowser/Default/Local Storage/example.localstorage"));
        let input = InputMessage { input_id: "test".into(), object_id: None, staged_path: "/stage/input".into(), companions: vec![], metadata };
        assert_eq!(browser_context(&input)["profile_path"], "/Users/u/Library/Application Support/Yandex/YandexBrowser/Default");
        for path in [
            "/home/u/.config/yandex-browser/Default/example.localstorage",
            "/home/u/.cache/yandex-browser/Profile x/example.localstorage",
            "/home/u/Downloads/yandex/Default/example.localstorage",
            "/home/u/Downloads/.cache/yandex-browser/Default/example.localstorage",
            "C:/Users/u/Downloads/AppData/Local/Yandex/YandexBrowser/User Data/Default/example.localstorage",
        ] {
            assert_ne!(browser(path), "Yandex Browser", "{path}");
        }
    }
}

fn infer_profile(source_path: &str, family: &str) -> Option<(String, String)> {
    let normalized = source_path.replace('\\', "/");
    if family == "chromium" && yandex_profile_path(&normalized) {
        let lower_path = normalized.to_ascii_lowercase();
        for root in ["/appdata/local/yandex/yandexbrowser/user data/", "/library/application support/yandex/yandexbrowser/", "/.cache/yandex-browser/"] {
            if let Some(start) = lower_path.find(root) {
                let profile_start = start + root.len();
                let profile = normalized[profile_start..].split('/').next()?;
                return Some((profile.to_owned(), normalized[..profile_start + profile.len()].to_owned()));
            }
        }
    }
    let components = normalized
        .split('/')
        .filter(|component| !component.is_empty())
        .collect::<Vec<_>>();
    let lower = components
        .iter()
        .map(|component| component.to_ascii_lowercase())
        .collect::<Vec<_>>();

    if family == "firefox" {
        if let Some(index) = lower.iter().position(|component| component == "profiles")
            && let Some(name) = components.get(index + 1)
        {
            return Some(((*name).to_owned(), components[..=index + 1].join("/")));
        }
        if let Some(index) = lower
            .windows(2)
            .position(|window| window == [".mozilla", "firefox"])
            && let Some(name) = components.get(index + 2)
        {
            return Some(((*name).to_owned(), components[..=index + 2].join("/")));
        }
    }

    if family == "safari" {
        if let Some(index) = lower
            .windows(2)
            .position(|window| window == ["library", "safari"])
        {
            return Some(("Default".into(), components[..=index + 1].join("/")));
        }
    }

    for marker in ["opera gx stable", "opera stable", "com.operasoftware.operagx", "com.operasoftware.opera"] {
        if let Some(index) = lower.iter().position(|component| component == marker) {
            return Some((components[index].to_owned(), components[..=index].join("/")));
        }
    }
    if let Some(index) = lower.iter().position(|component| component == "user data")
        && let Some(name) = components.get(index + 1)
    {
        return Some(((*name).to_owned(), components[..=index + 1].join("/")));
    }
    for (index, component) in components.iter().enumerate() {
        if *component == "Default"
            || component.starts_with("Profile ")
            || component.starts_with("Guest Profile")
            || component.starts_with("System Profile")
        {
            return Some(((*component).to_owned(), components[..=index].join("/")));
        }
    }
    None
}
