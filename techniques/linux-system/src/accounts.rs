use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::AtomicBool},
};

use chrono::{DateTime, TimeDelta, Utc};
use serde_json::{Map, Value, json};

use crate::{
    model::{Artifact, InputMessage, ParseConfig, ParseStats, PluginError, provenance},
    parser::{BoundedLineReader, Emitter, base_attributes, line_provenance},
};

#[derive(Debug, Clone, Default)]
pub struct HostContext {
    pub hostname: Option<String>,
    pub machine_id: Option<String>,
}

#[derive(Debug, Clone)]
struct User {
    input: InputMessage,
    line: crate::parser::LineRecord,
    username: String,
    uid: String,
    gid: String,
    gecos: String,
    home: String,
    shell: String,
}

#[derive(Debug, Clone)]
struct Group {
    input: InputMessage,
    line: crate::parser::LineRecord,
    name: String,
    gid: String,
    members: Vec<String>,
}

#[derive(Debug, Clone)]
struct Shadow {
    input: InputMessage,
    line: crate::parser::LineRecord,
    password_state: &'static str,
    last_change_days: Option<String>,
    minimum_days: Option<String>,
    maximum_days: Option<String>,
    warning_days: Option<String>,
    inactive_days: Option<String>,
    expiry_days: Option<String>,
}

pub fn parse_and_emit(
    inputs: &[InputMessage],
    host: &HostContext,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    emitter: &mut Emitter<'_>,
    stats_by_input: &mut BTreeMap<String, ParseStats>,
) -> Result<BTreeSet<String>, PluginError> {
    let mut users = Vec::new();
    let mut groups = Vec::new();
    let mut shadows = BTreeMap::new();
    let mut handled = BTreeSet::new();

    for input in inputs {
        let path = crate::model::source_name(input);
        let basename = crate::model::input_basename(input);
        match basename.as_str() {
            "passwd" if path.ends_with("/etc/passwd") || path == "/passwd" => {
                handled.insert(input.input_id.clone());
                parse_passwd(input, config, cancelled.clone(), &mut users, stats_by_input)?;
            }
            "group" if path.ends_with("/etc/group") || path == "/group" => {
                handled.insert(input.input_id.clone());
                parse_group(
                    input,
                    config,
                    cancelled.clone(),
                    &mut groups,
                    stats_by_input,
                )?;
            }
            "shadow" if path.ends_with("/etc/shadow") || path == "/shadow" => {
                handled.insert(input.input_id.clone());
                parse_shadow(
                    input,
                    config,
                    cancelled.clone(),
                    &mut shadows,
                    stats_by_input,
                )?;
            }
            _ => {}
        }
    }

    if users.is_empty() && groups.is_empty() {
        return Ok(handled);
    }

    let realm_token = host
        .machine_id
        .as_deref()
        .or(host.hostname.as_deref())
        .unwrap_or("unknown-host");
    let realm_id = format!("linux:local-realm:{realm_token}");
    let Some(anchor) = users
        .first()
        .map(|value| &value.input)
        .or_else(|| groups.first().map(|value| &value.input))
    else {
        return Ok(handled);
    };
    let anchor_stats = stats_by_input.entry(anchor.input_id.clone()).or_default();
    let mut realm = base_attributes("os.account_realm", anchor);
    realm.insert("id".into(), json!(realm_id));
    realm.insert("kind".into(), json!("linux_local"));
    realm.insert(
        "name".into(),
        json!(host.hostname.as_deref().unwrap_or("Local Linux accounts")),
    );
    if let Some(hostname) = &host.hostname {
        realm.insert("host_name".into(), json!(hostname));
    }
    if let Some(machine_id) = &host.machine_id {
        realm.insert("machine_id".into(), json!(machine_id));
    }
    emitter.artifact(
        anchor,
        Artifact {
            artifact_type: "os.account_realm".into(),
            category: "data".into(),
            timestamp: None,
            attributes: realm,
            provenance: provenance(anchor, "Linux account database", "realm", None, None),
            sensitivity: "internal".into(),
        },
        anchor_stats,
    )?;

    let groups_by_gid = groups
        .iter()
        .map(|group| (group.gid.clone(), group.name.clone()))
        .collect::<BTreeMap<_, _>>();
    let users_by_name = users
        .iter()
        .map(|user| (user.username.clone(), user.uid.clone()))
        .collect::<BTreeMap<_, _>>();
    let mut membership_keys = BTreeSet::new();

    for user in &users {
        let stats = stats_by_input
            .entry(user.input.input_id.clone())
            .or_default();
        let account_identifier = account_id(&realm_id, &user.uid);
        let mut attributes = base_attributes("os.account", &user.input);
        attributes.insert("id".into(), json!(account_identifier));
        attributes.insert("realm_id".into(), json!(realm_id));
        attributes.insert("account_type".into(), json!("user"));
        attributes.insert("username".into(), json!(user.username));
        attributes.insert("uid".into(), json!(user.uid));
        attributes.insert("primary_gid".into(), json!(user.gid));
        if let Some(group) = groups_by_gid.get(&user.gid) {
            attributes.insert("primary_group".into(), json!(group));
        }
        if !user.gecos.is_empty() {
            attributes.insert(
                "display_name".into(),
                json!(user.gecos.split(',').next().unwrap_or_default()),
            );
            attributes.insert("gecos".into(), json!(user.gecos));
        }
        attributes.insert("home_directory".into(), json!(user.home));
        attributes.insert("login_shell".into(), json!(user.shell));
        attributes.insert(
            "system_account".into(),
            json!(is_system_account(&user.uid, &user.shell)),
        );
        attributes.insert("login_capable".into(), json!(login_capable(&user.shell)));
        if let Some(shadow) = shadows.get(&user.username) {
            attributes.insert("password_state".into(), json!(shadow.password_state));
            put_optional(
                &mut attributes,
                "password_last_change_days_raw",
                &shadow.last_change_days,
            );
            put_optional(
                &mut attributes,
                "password_minimum_days",
                &shadow.minimum_days,
            );
            put_optional(
                &mut attributes,
                "password_maximum_days",
                &shadow.maximum_days,
            );
            put_optional(
                &mut attributes,
                "password_warning_days",
                &shadow.warning_days,
            );
            put_optional(
                &mut attributes,
                "password_inactive_days",
                &shadow.inactive_days,
            );
            put_optional(
                &mut attributes,
                "account_expiry_days_raw",
                &shadow.expiry_days,
            );
            if let Some(value) = shadow
                .last_change_days
                .as_deref()
                .and_then(days_since_epoch)
            {
                attributes.insert("password_last_change_utc".into(), json!(value));
            }
            if let Some(value) = shadow.expiry_days.as_deref().and_then(days_since_epoch) {
                attributes.insert("account_expiry_utc".into(), json!(value));
            }
            attributes.insert(
                "shadow_provenance".into(),
                json!({
                    "source": crate::model::source_name(&shadow.input),
                    "line": shadow.line.number.to_string(),
                    "passwordHashEmitted": false
                }),
            );
        }
        attributes.insert(
            "field_provenance".into(),
            json!({
                "username": colon_field(&user.line, "username", 1),
                "uid": colon_field(&user.line, "uid", 3),
                "gid": colon_field(&user.line, "gid", 4),
                "home_directory": colon_field(&user.line, "home", 6),
                "login_shell": colon_field(&user.line, "shell", 7)
            }),
        );
        emitter.artifact(
            &user.input,
            Artifact {
                artifact_type: "os.account".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: provenance(
                    &user.input,
                    "passwd",
                    format!("line:{};user={}", user.line.number, user.username),
                    Some(user.line.offset),
                    Some(user.line.byte_length),
                ),
                sensitivity: "private".into(),
            },
            stats,
        )?;

        let mut profile = base_attributes("os.user_profile", &user.input);
        profile.insert(
            "id".into(),
            json!(format!("linux:profile:{realm_token}:{}", user.uid)),
        );
        profile.insert("account_id".into(), json!(account_id(&realm_id, &user.uid)));
        profile.insert("realm_id".into(), json!(realm_id));
        profile.insert("username".into(), json!(user.username));
        profile.insert("path".into(), json!(user.home));
        profile.insert("shell".into(), json!(user.shell));
        profile.insert("path_exists_asserted".into(), json!(false));
        profile.insert(
            "field_provenance".into(),
            json!({"path": colon_field(&user.line, "home", 6)}),
        );
        emitter.artifact(
            &user.input,
            Artifact {
                artifact_type: "os.user_profile".into(),
                category: "data".into(),
                timestamp: None,
                attributes: profile,
                provenance: provenance(
                    &user.input,
                    "passwd",
                    format!("line:{};profile={}", user.line.number, user.username),
                    Some(user.line.offset),
                    Some(user.line.byte_length),
                ),
                sensitivity: "private".into(),
            },
            stats,
        )?;

        if groups_by_gid.contains_key(&user.gid) {
            membership_keys.insert((user.gid.clone(), user.username.clone(), "primary"));
        }
    }

    for group in &groups {
        let stats = stats_by_input
            .entry(group.input.input_id.clone())
            .or_default();
        let group_id = group_id(&realm_id, &group.gid);
        let mut attributes = base_attributes("os.account", &group.input);
        attributes.insert("id".into(), json!(group_id));
        attributes.insert("realm_id".into(), json!(realm_id));
        attributes.insert("account_type".into(), json!("group"));
        attributes.insert("name".into(), json!(group.name));
        attributes.insert("username".into(), json!(group.name));
        attributes.insert("gid".into(), json!(group.gid));
        attributes.insert("members".into(), json!(group.members));
        attributes.insert(
            "member_count".into(),
            json!(group.members.len().to_string()),
        );
        attributes.insert("field_provenance".into(), json!({"name": colon_field(&group.line, "name", 1), "gid": colon_field(&group.line, "gid", 3), "members": colon_field(&group.line, "members", 4)}));
        emitter.artifact(
            &group.input,
            Artifact {
                artifact_type: "os.account".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: provenance(
                    &group.input,
                    "group",
                    format!("line:{};group={}", group.line.number, group.name),
                    Some(group.line.offset),
                    Some(group.line.byte_length),
                ),
                sensitivity: "internal".into(),
            },
            stats,
        )?;
        for member in &group.members {
            membership_keys.insert((group.gid.clone(), member.clone(), "explicit"));
        }
    }

    let group_lookup = groups
        .iter()
        .map(|group| (group.gid.clone(), group))
        .collect::<BTreeMap<_, _>>();
    for (gid, username, basis) in membership_keys {
        let Some(group) = group_lookup.get(&gid) else {
            continue;
        };
        let stats = stats_by_input
            .entry(group.input.input_id.clone())
            .or_default();
        let mut attributes = base_attributes("os.account_membership", &group.input);
        attributes.insert("realm_id".into(), json!(realm_id));
        attributes.insert("group_id".into(), json!(group_id(&realm_id, &gid)));
        attributes.insert("group_name".into(), json!(group.name));
        attributes.insert("member_username".into(), json!(username));
        attributes.insert("membership_basis".into(), json!(basis));
        if let Some(uid) = users_by_name.get(&username) {
            attributes.insert("account_id".into(), json!(account_id(&realm_id, uid)));
            attributes.insert("member_uid".into(), json!(uid));
        }
        emitter.artifact(
            &group.input,
            Artifact {
                artifact_type: "os.account_membership".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: provenance(
                    &group.input,
                    "group/passwd correlation",
                    format!("group={};member={username}", group.name),
                    Some(group.line.offset),
                    Some(group.line.byte_length),
                ),
                sensitivity: "internal".into(),
            },
            stats,
        )?;
    }

    Ok(handled)
}

fn parse_passwd(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    users: &mut Vec<User>,
    stats: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    let stat = stats.entry(input.input_id.clone()).or_default();
    while let Some(line) = reader.next_line()? {
        if line.text.is_empty() || line.text.starts_with('#') {
            continue;
        }
        stat.records_seen += 1;
        let mut fields = line.text.split(':');
        let (
            Some(username),
            Some(_password),
            Some(uid),
            Some(gid),
            Some(gecos),
            Some(home),
            Some(shell),
            None,
        ) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        )
        else {
            continue;
        };
        if username.is_empty() || !decimal(uid) || !decimal(gid) {
            continue;
        }
        let username = username.to_owned();
        let uid = uid.to_owned();
        let gid = gid.to_owned();
        let gecos = gecos.to_owned();
        let home = home.to_owned();
        let shell = shell.to_owned();
        users.push(User {
            input: input.clone(),
            line,
            username,
            uid,
            gid,
            gecos,
            home,
            shell,
        });
    }
    stat.bytes_read = reader.bytes_read();
    Ok(())
}

fn parse_group(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    groups: &mut Vec<Group>,
    stats: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    let stat = stats.entry(input.input_id.clone()).or_default();
    while let Some(line) = reader.next_line()? {
        if line.text.is_empty() || line.text.starts_with('#') {
            continue;
        }
        stat.records_seen += 1;
        let mut fields = line.text.split(':');
        let (Some(name), Some(_password), Some(gid), Some(members_raw), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        if name.is_empty() || !decimal(gid) {
            continue;
        }
        let name = name.to_owned();
        let gid = gid.to_owned();
        let members = members_raw
            .split(',')
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        groups.push(Group {
            input: input.clone(),
            line,
            name,
            gid,
            members,
        });
    }
    stat.bytes_read = reader.bytes_read();
    Ok(())
}

fn parse_shadow(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    shadows: &mut BTreeMap<String, Shadow>,
    stats: &mut BTreeMap<String, ParseStats>,
) -> Result<(), PluginError> {
    let mut reader = BoundedLineReader::open(input, config, cancelled)?;
    let stat = stats.entry(input.input_id.clone()).or_default();
    while let Some(line) = reader.next_line()? {
        if line.text.is_empty() || line.text.starts_with('#') {
            continue;
        }
        stat.records_seen += 1;
        let mut fields = line.text.split(':');
        let (
            Some(username),
            Some(password),
            Some(last_change),
            Some(min_days),
            Some(max_days),
            Some(warn_days),
            Some(inactive_days),
            Some(expiry_days),
        ) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        )
        else {
            continue;
        };
        if username.is_empty() {
            continue;
        }
        let password_state = match password {
            "" => "no-password-required",
            value if value.starts_with('!') => "locked",
            value if value.starts_with('*') => "login-disabled",
            _ => "password-set",
        };
        let username = username.to_owned();
        let last_change_days = optional_decimal(Some(last_change));
        let minimum_days = optional_decimal(Some(min_days));
        let maximum_days = optional_decimal(Some(max_days));
        let warning_days = optional_decimal(Some(warn_days));
        let inactive_days = optional_decimal(Some(inactive_days));
        let expiry_days = optional_decimal(Some(expiry_days));
        shadows.insert(
            username,
            Shadow {
                input: input.clone(),
                line,
                password_state,
                last_change_days,
                minimum_days,
                maximum_days,
                warning_days,
                inactive_days,
                expiry_days,
            },
        );
    }
    stat.bytes_read = reader.bytes_read();
    Ok(())
}

fn decimal(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn optional_decimal(value: Option<&str>) -> Option<String> {
    value.filter(|value| decimal(value)).map(ToOwned::to_owned)
}

fn is_system_account(uid: &str, shell: &str) -> bool {
    uid.parse::<u64>().is_ok_and(|uid| uid < 1000) || !login_capable(shell)
}

fn login_capable(shell: &str) -> bool {
    !shell.ends_with("/nologin") && !shell.ends_with("/false") && !shell.is_empty()
}

fn days_since_epoch(raw: &str) -> Option<String> {
    let days = raw.parse::<i64>().ok()?;
    DateTime::<Utc>::UNIX_EPOCH
        .checked_add_signed(TimeDelta::days(days))
        .map(|value| value.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

fn account_id(realm_id: &str, uid: &str) -> String {
    format!("linux:account:{realm_id}:uid:{uid}")
}

fn group_id(realm_id: &str, gid: &str) -> String {
    format!("linux:group:{realm_id}:gid:{gid}")
}

fn put_optional(attributes: &mut Map<String, Value>, key: &str, value: &Option<String>) {
    if let Some(value) = value {
        attributes.insert(key.into(), json!(value));
    }
}

fn colon_field(line: &crate::parser::LineRecord, name: &str, index: u8) -> Value {
    let mut value = line_provenance(line, name);
    if let Some(object) = value.as_object_mut() {
        object.insert("delimiter".into(), json!(":"));
        object.insert("fieldIndex".into(), json!(index.to_string()));
    }
    value
}
