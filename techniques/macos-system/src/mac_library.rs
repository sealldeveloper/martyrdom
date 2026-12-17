//! Offline preferences, CloudDocs catalogs and path-only evidence. Never open a
//! path from a record, resolve an alias, or inspect the contents of a user item.
use crate::{
    ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    model::source_name,
    parser::{artifact, check_cancelled, emit_artifact, emit_warning, looks_secret},
};
use plist::{Dictionary, Value as P};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde_json::{Map, Value, json};
use std::{
    fs::File,
    io::{Cursor, Read},
    sync::atomic::AtomicBool,
};

type Fields = Map<String, Value>;
type Result<T> = std::result::Result<T, PluginError>;
const NET: &str = "os.mac_network";
const CLOUD: &str = "os.mac_cloud";
const FINDER: &str = "os.finder_history";
const DRIVE: &str = "/library/mobile documents/com~apple~clouddocs/";

pub(crate) fn parse(
    input: &InputMessage,
    source: &str,
    basename: &str,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<Option<ParseStats>> {
    let mut ctx = Context {
        input,
        config,
        cancelled,
        sink,
        stats: ParseStats::default(),
    };
    let volume = source
        .split_once("/.trashes/")
        .and_then(|(_, tail)| tail.split_once('/'))
        .and_then(|(uid, _)| uid.parse::<u32>().ok());
    let trash = source.contains("/.trash/") || volume.is_some();
    if trash || source.contains(DRIVE) {
        ctx.step()?;
        if config.include_recent_targets
            && !matches!(basename, ".ds_store" | ".localized" | "")
            && !basename.starts_with("._")
        {
            let path = source_name(input);
            if !path.split('/').any(|p| p == "..") && clean(&path, config.max_text_bytes).is_some()
            {
                let mut fields = Fields::new();
                fields.insert("path".into(), json!(path));
                fields.insert("name".into(), json!(path.rsplit('/').next()));
                fields.insert(
                    "size_bytes".into(),
                    json!(std::fs::metadata(&input.staged_path)?.len()),
                );
                if let Some(uid) = volume {
                    fields.insert("trash_uid".into(), json!(uid));
                }
                if source.contains(DRIVE) {
                    fields.insert("icloud_drive".into(), json!(true));
                }
                ctx.emit(
                    if trash { "os.trash" } else { CLOUD },
                    if trash {
                        "trash_item"
                    } else {
                        "icloud_drive_item"
                    },
                    fields,
                    None,
                    "source-path",
                    "metadata/source_path",
                )?;
            }
        }
    } else if matches!(basename, "client.db" | "server.db")
        && source.ends_with(&format!(
            "/library/application support/clouddocs/session/db/{basename}"
        ))
    {
        if config.include_recent_targets {
            ctx.catalog()?;
        }
    } else {
        let prefs = source.ends_with(&format!("/library/preferences/{basename}"));
        let airport = source.ends_with(
            "/library/preferences/systemconfiguration/com.apple.airport.preferences.plist",
        );
        if !airport
            && !(prefs
                && matches!(
                    basename,
                    "com.apple.wifi.known-networks.plist"
                        | "com.apple.bluetooth.plist"
                        | "com.apple.finder.plist"
                        | "com.apple.networkbrowser.plist"
                        | "com.apple.sidebarlists.plist"
                        | "mobilemeaccounts.plist"
                ))
        {
            return Ok(None);
        }
        let root = preferences(input, config, cancelled)?;
        let d = root
            .as_dictionary()
            .ok_or_else(|| PluginError::Malformed("expected preferences dictionary".into()))?;
        match basename {
            "com.apple.bluetooth.plist" => ctx.bluetooth(d)?,
            "com.apple.wifi.known-networks.plist" | "com.apple.airport.preferences.plist" => {
                ctx.wifi(d)?
            }
            "mobilemeaccounts.plist" => ctx.accounts(d)?,
            _ if config.include_recent_targets => {
                ctx.history(d, basename == "com.apple.finder.plist")?
            }
            _ => {}
        }
    }
    Ok(Some(ctx.stats))
}

// Preflight the *expanded* serde stream before constructing a Value. A small
// binary plist can reference a large subtree or scalar many times.
fn preferences(input: &InputMessage, c: ParseConfig, cancelled: &AtomicBool) -> Result<P> {
    use serde::de::{self, Deserialize, DeserializeSeed, Visitor};
    use std::cell::Cell;
    struct Budget {
        remaining: Cell<usize>,
        depth: Cell<usize>,
    }
    #[derive(Clone, Copy)]
    struct Node<'a>(&'a Budget, usize);
    impl<'a> Node<'a> {
        fn charge<E: de::Error>(self, n: usize) -> std::result::Result<(), E> {
            let left = self
                .0
                .remaining
                .get()
                .checked_sub(n)
                .ok_or_else(|| E::custom("expanded preferences too large"))?;
            self.0.remaining.set(left);
            Ok(())
        }
    }
    impl<'de> DeserializeSeed<'de> for Node<'_> {
        type Value = ();
        fn deserialize<D: de::Deserializer<'de>>(self, d: D) -> std::result::Result<(), D::Error> {
            if self.1 > 128 {
                return Err(de::Error::custom("depth"));
            }
            self.0.depth.set(self.1.max(self.0.depth.get()));
            self.charge(128)?;
            d.deserialize_any(Node(self.0, self.1 + 1))
        }
    }
    impl<'de> Visitor<'de> for Node<'_> {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("plist")
        }
        fn visit_seq<A: de::SeqAccess<'de>>(self, mut a: A) -> std::result::Result<(), A::Error> {
            while a.next_element_seed(self)?.is_some() {}
            Ok(())
        }
        fn visit_map<A: de::MapAccess<'de>>(self, mut a: A) -> std::result::Result<(), A::Error> {
            while a.next_key_seed(self)?.is_some() {
                a.next_value_seed(self)?;
            }
            Ok(())
        }
        fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<(), E> {
            self.charge(v.len())
        }
        fn visit_bytes<E: de::Error>(self, v: &[u8]) -> std::result::Result<(), E> {
            self.charge(v.len())
        }
        fn visit_bool<E>(self, _: bool) -> std::result::Result<(), E> {
            Ok(())
        }
        fn visit_u64<E>(self, _: u64) -> std::result::Result<(), E> {
            Ok(())
        }
        fn visit_i64<E>(self, _: i64) -> std::result::Result<(), E> {
            Ok(())
        }
        fn visit_f64<E>(self, _: f64) -> std::result::Result<(), E> {
            Ok(())
        }
    }
    struct Checked(usize);
    impl<'de> Deserialize<'de> for Checked {
        fn deserialize<D: de::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            let b = Budget {
                remaining: Cell::new(64 << 20),
                depth: Cell::new(0),
            };
            Node(&b, 0).deserialize(d)?;
            Ok(Checked(b.depth.get()))
        }
    }
    let limit = c.max_input_bytes.min(16 << 20);
    let mut bytes = Vec::new();
    File::open(&input.staged_path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(PluginError::InputTooLarge {
            actual: bytes.len() as u64,
            limit,
        });
    }
    let invalid = || PluginError::Malformed("invalid or oversized preferences".into());
    if plist::from_bytes::<Checked>(&bytes)
        .map_err(|_| invalid())?
        .0
        > c.max_plist_depth
    {
        return Err(PluginError::PlistDepthLimit(c.max_plist_depth));
    }
    check_cancelled(cancelled)?;
    P::from_reader(Cursor::new(bytes)).map_err(|_| invalid())
}

struct Context<'a> {
    input: &'a InputMessage,
    config: ParseConfig,
    cancelled: &'a AtomicBool,
    sink: &'a mut dyn ArtifactSink,
    stats: ParseStats,
}
fn clean(s: &str, max: usize) -> Option<&str> {
    (!s.is_empty()
        && s.len() <= max.min(4096)
        && !s.chars().any(char::is_control)
        && !s.contains("://")
        && !looks_secret(s))
    .then_some(s)
}
fn text<'a>(d: &'a Dictionary, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| d.get(*k)?.as_string())
}
fn date(d: &Dictionary, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| {
        let v = d.get(*k)?;
        v.as_date()
            .or_else(|| plist::Date::from_xml_format(v.as_string()?).ok())
            .map(|t| t.to_xml_format())
    })
}
fn address(s: &str) -> Option<String> {
    (s.len() == 17
        && s.split(['-', ':']).count() == 6
        && s.split(['-', ':'])
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit())))
    .then(|| s.to_ascii_lowercase().replace('-', ":"))
}
fn entries(v: &P) -> impl Iterator<Item = (Option<&str>, &P)> {
    v.as_dictionary()
        .into_iter()
        .flat_map(|d| d.iter().map(|(k, v)| (Some(k.as_str()), v)))
        .chain(v.as_array().into_iter().flatten().map(|v| (None, v)))
}
impl Context<'_> {
    fn step(&mut self) -> Result<()> {
        check_cancelled(self.cancelled)?;
        if self.stats.records_seen >= self.config.max_records {
            return Err(PluginError::RecordLimit(self.config.max_records));
        }
        self.stats.records_seen += 1;
        Ok(())
    }
    fn put(&self, f: &mut Fields, key: &str, s: Option<&str>) {
        if let Some(s) = s.and_then(|s| clean(s, self.config.max_text_bytes)) {
            f.insert(key.into(), json!(s));
        }
    }
    fn emit(
        &mut self,
        ty: &str,
        kind: &str,
        mut f: Fields,
        time: Option<String>,
        format: &str,
        locator: &str,
    ) -> Result<()> {
        if f.is_empty() {
            return Ok(());
        }
        f.insert("platform".into(), json!("macos"));
        f.insert("kind".into(), json!(kind));
        emit_artifact(
            artifact(self.input, ty, time, f, format, locator, "private", None),
            self.config,
            &mut self.stats,
            self.sink,
        )
    }
    fn wifi(&mut self, d: &Dictionary) -> Result<()> {
        let lists = ["KnownNetworks", "RememberedNetworks", "PreferredNetworks"];
        let legacy = lists
            .iter()
            .filter_map(|k| Some((*k, entries(d.get(*k)?))))
            .flat_map(|(k, it)| it.map(move |(_, v)| (k, v)));
        let modern = d
            .iter()
            .filter(|(k, _)| k.starts_with("wifi.network.ssid."))
            .map(|(_, v)| ("wifi.network.ssid", v));
        for (i, (group, v)) in modern.chain(legacy).enumerate() {
            self.step()?;
            let Some(n) = v.as_dictionary() else { continue };
            let mut f = Fields::new();
            let ssid = text(n, &["SSIDString", "SSID"])
                .or_else(|| std::str::from_utf8(n.get("SSID")?.as_data()?).ok());
            self.put(&mut f, "ssid", ssid.filter(|s| s.len() <= 32));
            if let Some(mac) = text(n, &["BSSID"]).and_then(address) {
                f.insert("bssid".into(), json!(mac));
            }
            if f.is_empty() {
                continue;
            }
            self.put(
                &mut f,
                "security_type",
                text(n, &["SecurityType", "SecurityMode", "Security"]),
            );
            for (src, key) in [
                ("Hidden", "hidden"),
                ("AutoJoin", "auto_join"),
                ("Disabled", "disabled"),
            ] {
                if let Some(b) = n.get(src).and_then(P::as_boolean) {
                    f.insert(key.into(), json!(b));
                }
            }
            let joined = date(
                n,
                &[
                    "JoinedBySystemAt",
                    "LastJoined",
                    "LastConnected",
                    "LastAutoJoined",
                ],
            );
            self.put(&mut f, "last_joined", joined.as_deref());
            self.put(
                &mut f,
                "added_at",
                date(n, &["AddedAt", "AddedDate"]).as_deref(),
            );
            self.emit(NET, "wifi", f, joined, "plist", &format!("/{group}[{i}]"))?;
        }
        Ok(())
    }
    fn bluetooth(&mut self, d: &Dictionary) -> Result<()> {
        let mut paired = std::collections::BTreeSet::new();
        if let Some(list) = d.get("PairedDevices") {
            for (k, v) in entries(list) {
                self.step()?;
                if let Some(a) = k.or_else(|| v.as_string()).and_then(address) {
                    paired.insert(a);
                }
            }
        }
        if let Some(cache) = d.get("DeviceCache") {
            for (i, (k, v)) in entries(cache).enumerate() {
                self.step()?;
                let Some(dev) = v.as_dictionary() else {
                    continue;
                };
                let Some(mac) = k.or_else(|| text(dev, &["Address"])).and_then(address) else {
                    continue;
                };
                let mut f = Fields::new();
                if paired.remove(&mac) {
                    f.insert("paired".into(), json!(true));
                }
                f.insert("address".into(), json!(mac));
                self.put(&mut f, "name", text(dev, &["Name", "DisplayName"]));
                for (src, key) in [
                    ("ClassOfDevice", "device_class"),
                    ("VendorID", "vendor_id"),
                    ("ProductID", "product_id"),
                ] {
                    if let Some(n) = dev.get(src).and_then(P::as_unsigned_integer) {
                        f.insert(key.into(), json!(n));
                    }
                }
                let time = date(dev, &["LastSeenTime", "LastSeen", "LastConnectedTime"]);
                self.emit(
                    NET,
                    "bluetooth",
                    f,
                    time,
                    "plist",
                    &format!("/DeviceCache[{i}]"),
                )?;
            }
        }
        for mac in paired {
            let mut f = Fields::new();
            f.insert("address".into(), json!(mac));
            f.insert("paired".into(), json!(true));
            self.emit(NET, "bluetooth", f, None, "plist", "/PairedDevices")?;
        }
        Ok(())
    }
    fn accounts(&mut self, d: &Dictionary) -> Result<()> {
        let Some(accounts) = d.get("Accounts") else {
            return Ok(());
        };
        for (i, (_, a)) in entries(accounts).enumerate() {
            self.step()?;
            let Some(services) = a.as_dictionary().and_then(|d| d.get("Services")) else {
                continue;
            };
            for (j, (_, s)) in entries(services).enumerate() {
                self.step()?;
                let Some(s) = s.as_dictionary() else { continue };
                if let Some(
                    name @ ("CLOUDDOCS" | "MOBILE_DOCUMENTS" | "DOCUMENTS" | "ICLOUD_DRIVE"),
                ) = text(s, &["Name"])
                {
                    let mut f = Fields::new();
                    self.put(&mut f, "service", Some(name));
                    if let Some(b) = s.get("Enabled").and_then(P::as_boolean) {
                        f.insert("enabled".into(), json!(b));
                    }
                    self.emit(
                        CLOUD,
                        "icloud_service",
                        f,
                        None,
                        "plist",
                        &format!("/Accounts[{i}]/Services[{j}]"),
                    )?;
                }
            }
        }
        Ok(())
    }
    fn history(&mut self, d: &Dictionary, finder: bool) -> Result<()> {
        for group in [
            "FXRecentFolders",
            "GoToFieldHistory",
            "GoToField",
            "NewWindowTargetPath",
            "FXDesktopVolumePositions",
            "RecentServers",
            "MountedServers",
            "MountedShares",
            "favoriteservers",
            "FavoriteServers",
            "RecentShares",
            "MountHistory",
            "Volumes",
        ] {
            let Some(list) = d.get(group) else { continue };
            let list = list
                .as_dictionary()
                .and_then(|m| m.get("CustomListItems").or_else(|| m.get("items")))
                .unwrap_or(list);
            let scalar = list.as_string().map(|_| (None, list));
            for (i, (key, v)) in entries(list).chain(scalar).enumerate() {
                self.step()?;
                let loc = format!("/{group}[{i}]");
                let mut f = Fields::new();
                let record = v.as_dictionary();
                let target = v
                    .as_string()
                    .or_else(|| {
                        text(
                            record?,
                            &[
                                "URL",
                                "url",
                                "ServerURL",
                                "MountURL",
                                "file-url",
                                "Path",
                                "path",
                            ],
                        )
                    })
                    .or_else(|| key.filter(|k| k.contains("://")));
                let time = record.and_then(|r| date(r, &["LastUsedDate", "LastMountedDate"]));
                if let Some(url) =
                    target.filter(|t| t.contains("://") && !t.starts_with("file:///"))
                {
                    if url.len() > self.config.max_text_bytes.min(4096) {
                        continue;
                    }
                    let Some((scheme, rest)) = url.split_once("://") else {
                        continue;
                    };
                    let scheme = scheme.to_ascii_lowercase();
                    if !matches!(
                        scheme.as_str(),
                        "smb" | "cifs" | "afp" | "nfs" | "webdav" | "dav" | "davs"
                    ) {
                        continue;
                    }
                    let base = rest.split(['?', '#']).next().unwrap_or_default();
                    let (authority, path) = base.split_once('/').unwrap_or((base, ""));
                    let host = authority.rsplit('@').next().unwrap_or_default();
                    if host.is_empty()
                        || !host
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-._:[]".contains(&b))
                    {
                        continue;
                    }
                    self.put(&mut f, "protocol", Some(&scheme));
                    self.put(&mut f, "host", Some(host));
                    self.put(
                        &mut f,
                        "share",
                        path.split('/')
                            .next()
                            .filter(|p| !p.contains(['@', ';', ':', '%', '='])),
                    );
                    self.put(&mut f, "history_key", Some(group));
                    self.emit(NET, "mounted_share", f, time, "plist", &loc)?;
                } else if finder {
                    if group == "FXDesktopVolumePositions" {
                        self.put(&mut f, "volume", key);
                    }
                    if let Some(path) = target {
                        let path = path.strip_prefix("file://").unwrap_or(path);
                        if path.starts_with('/') || path.starts_with("~/") {
                            self.put(&mut f, "path", path.split(['?', '#']).next());
                        }
                    }
                    if group == "FXRecentFolders" {
                        self.put(
                            &mut f,
                            "name",
                            record.and_then(|r| text(r, &["name", "Name"])),
                        );
                    }
                    if !f.is_empty() {
                        self.put(&mut f, "history_key", Some(group));
                        self.emit(FINDER, "finder_preference", f, time, "plist", &loc)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn catalog(&mut self) -> Result<()> {
        // Isolate SQLite from implicit sidecars next to the staged file. Never
        // execute views, generated columns or identifiers supplied by evidence.
        let limit = self.config.max_input_bytes.min(1 << 30);
        let metadata = std::fs::symlink_metadata(&self.input.staged_path)?;
        if metadata.len() > limit {
            return Err(PluginError::InputTooLarge {
                actual: metadata.len(),
                limit,
            });
        }
        check_cancelled(self.cancelled)?;
        let (_dir, db) = if !metadata.file_type().is_symlink() && metadata.is_file() {
            if let Some(uri) = crate::sqlite_parser::sqlite_immutable_uri(&self.input.staged_path) {
                let db = Connection::open_with_flags(
                    &uri,
                    OpenFlags::SQLITE_OPEN_READ_ONLY
                        | OpenFlags::SQLITE_OPEN_NO_MUTEX
                        | OpenFlags::SQLITE_OPEN_URI,
                )?;
                (None, db)
            } else {
                let dir = tempfile::tempdir()?;
                let path = dir.path().join("catalog.db");
                let n = std::io::copy(
                    &mut File::open(&self.input.staged_path)?.take(limit + 1),
                    &mut File::create(&path)?,
                )?;
                if n > limit {
                    return Err(PluginError::InputTooLarge { actual: n, limit });
                }
                check_cancelled(self.cancelled)?;
                let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
                (Some(dir), db)
            }
        } else {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("catalog.db");
            let n = std::io::copy(
                &mut File::open(&self.input.staged_path)?.take(limit + 1),
                &mut File::create(&path)?,
            )?;
            if n > limit {
                return Err(PluginError::InputTooLarge { actual: n, limit });
            }
            check_cancelled(self.cancelled)?;
            let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            (Some(dir), db)
        };
        db.execute_batch(
            "PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY;",
        )?;
        if !self.input.companions.is_empty() {
            emit_warning(
                "CLOUDDOCS_MAIN_ONLY",
                "Only the staged main catalog was read; uncheckpointed changes may be missing",
                &mut self.stats,
                self.sink,
            )?;
        }
        let mut recognized = false;
        for table in [
            "client_items",
            "server_items",
            "client_state",
            "server_state",
            "items",
        ] {
            let ordinary:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1 COLLATE NOCASE AND upper(substr(sql,1,12))='CREATE TABLE')",[table],|r|r.get(0))?;
            if !ordinary {
                continue;
            }
            let mut schema = db.prepare(&format!("PRAGMA main.table_info({table})"))?;
            let columns = schema
                .query_map([], |r| {
                    r.get::<_, String>(1).map(|s| s.to_ascii_lowercase())
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut projection = Vec::new();
            let mut keys = Vec::new();
            for (key, choices) in [
                (
                    "name",
                    &["item_filename", "item_name", "filename", "name"][..],
                ),
                ("path", &["item_path", "relative_path", "path"]),
                ("item_id", &["item_id", "item_identifier", "id"]),
                ("parent_id", &["item_parent_id", "parent_id"]),
                ("size_bytes", &["item_size", "file_size", "size"]),
                ("mtime_raw", &["item_mtime", "mtime", "modification_date"]),
                ("item_type", &["item_type", "type"]),
            ] {
                if let Some(&col) = choices.iter().find(|&&s| columns.iter().any(|c| c == s)) {
                    projection.push(format!("\"{col}\""));
                    keys.push(key);
                }
            }
            if !keys.contains(&"name") && !keys.contains(&"path") {
                continue;
            }
            recognized = true;
            let mut stmt = db.prepare(&format!(
                "SELECT {} FROM main.{table} LIMIT ?1",
                projection.join(",")
            ))?;
            let remaining = self
                .config
                .max_records
                .saturating_sub(self.stats.records_seen);
            // Read one extra row so the record-limit check can report truncation.
            let limit = i64::try_from(remaining.saturating_add(1)).unwrap_or(i64::MAX);
            let mut rows = stmt.query([limit])?;
            let mut i = 0;
            while let Some(row) = rows.next()? {
                self.step()?;
                i += 1;
                let mut f = Fields::new();
                for (j, &key) in keys.iter().enumerate() {
                    match row.get_ref(j)? {
                        ValueRef::Text(b) if key != "size_bytes" && key != "mtime_raw" => {
                            self.put(&mut f, key, std::str::from_utf8(b).ok())
                        }
                        ValueRef::Integer(n) if !matches!(key, "path" | "name") => {
                            f.insert(key.into(), json!(n));
                        }
                        ValueRef::Real(n) if key == "mtime_raw" && n.is_finite() => {
                            f.insert(key.into(), json!(n));
                        }
                        _ => {}
                    }
                }
                if f.contains_key("name") || f.contains_key("path") {
                    self.put(&mut f, "table", Some(table));
                    self.emit(
                        CLOUD,
                        "clouddocs_item",
                        f,
                        None,
                        "sqlite",
                        &format!("{table}:row[{i}]"),
                    )?;
                }
            }
        }
        if !recognized {
            emit_warning(
                "CLOUDDOCS_SCHEMA_UNSUPPORTED",
                "No supported CloudDocs item table",
                &mut self.stats,
                self.sink,
            )?;
        }
        Ok(())
    }
}
