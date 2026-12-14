use std::{collections::HashSet, sync::atomic::AtomicBool};

use plist::{Dictionary, Value as PlistValue};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    model::{InputMessage, ParseConfig, ParseStats, PluginError, normalize_path, source_name},
    parser::{
        ArtifactSink, artifact, check_cancelled, emit_artifact, emit_warning, looks_secret,
        put_string, safe_text,
    },
};

pub fn parse_plist(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    if let Some(stats) = crate::application_trace::parse(input, config, cancelled, sink)? {
        return Ok(stats);
    }
    let root = PlistValue::from_file(&input.staged_path)?;
    let source = source_name(input);
    let lower = source.to_ascii_lowercase();
    let basename = source
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if basename == "com.apple.dock.plist" {
        if !lower.ends_with("/library/preferences/com.apple.dock.plist") {
            return Err(PluginError::UnsupportedInput(
                "Dock plist requires its Library/Preferences source path".into(),
            ));
        }
        crate::dock::parse(input, &root, config, cancelled, sink)
    } else if basename == "systemversion.plist" && lower.contains("/system/library/coreservices/") {
        parse_system_version(input, &root, config, sink)
    } else if lower.contains("/var/db/dslocal/nodes/default/users/") {
        parse_local_user(input, &root, config, sink)
    } else if lower.contains("/var/db/dslocal/nodes/default/groups/") {
        parse_local_group(input, &root, config, sink)
    } else if basename == "info.plist" && lower.contains(".app/contents/") {
        parse_application(input, &root, config, sink)
    } else if lower.contains("/var/db/receipts/") && basename.ends_with(".plist") {
        parse_package_receipt(input, &root, config, sink)
    } else if basename == "preferences.plist"
        && lower.contains("/library/preferences/systemconfiguration/")
    {
        parse_system_configuration(input, &root, config, cancelled, sink)
    } else if lower.contains("/launchdaemons/") || lower.contains("/launchagents/") {
        parse_launch_item(input, &root, config, sink)
    } else if basename == "startupparameters.plist" && lower.contains("/startupitems/") {
        parse_startup_item(input, &root, config, sink)
    } else if lower.contains("loginitem") || lower.contains("backgrounditem") {
        parse_login_items(input, &root, config, cancelled, sink)
    } else if basename.ends_with(".webloc") {
        parse_webloc(input, &root, config, sink)
    } else if config.include_recent_targets
        && (lower.contains("recentitem")
            || lower.contains("sharedfilelist")
            || basename.ends_with(".sfl")
            || basename.ends_with(".sfl2")
            || basename.ends_with(".sfl3"))
    {
        parse_recent_items(input, &root, config, cancelled, sink)
    } else if basename == "com.apple.timezone.auto.plist" {
        parse_timezone_policy(input, &root, config, sink)
    } else if is_direct_root(&source) {
        parse_direct_root(input, &root, &basename, config, cancelled, sink)
    } else {
        Err(PluginError::UnsupportedInput(format!(
            "property list at {source} is not a supported macOS system artifact"
        )))
    }
}

fn parse_direct_root(
    input: &InputMessage,
    root: &PlistValue,
    basename: &str,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let dict = dictionary(root, "direct-root property list")?;
    if basename == "systemversion.plist" && dict.contains_key("ProductVersion") {
        parse_system_version(input, root, config, sink)
    } else if dict.contains_key("Label")
        && (dict.contains_key("Program") || dict.contains_key("ProgramArguments"))
    {
        parse_launch_item(input, root, config, sink)
    } else if dict.contains_key("name") && dict.contains_key("uid") && dict.contains_key("home") {
        parse_local_user(input, root, config, sink)
    } else if dict.contains_key("name")
        && dict.contains_key("gid")
        && (dict.contains_key("users") || dict.contains_key("nestedgroups"))
    {
        parse_local_group(input, root, config, sink)
    } else if dict.contains_key("PackageIdentifier")
        && (dict.contains_key("InstallPrefixPath") || dict.contains_key("InstallLocation"))
    {
        parse_package_receipt(input, root, config, sink)
    } else if dict.contains_key("NetworkServices") || dict.contains_key("System") {
        parse_system_configuration(input, root, config, cancelled, sink)
    } else if dict.contains_key("URL") {
        parse_webloc(input, root, config, sink)
    } else {
        Err(PluginError::UnsupportedInput(
            "direct-root plist did not match a supported structural signature".into(),
        ))
    }
}

fn is_direct_root(source: &str) -> bool {
    normalize_path(source)
        .trim_start_matches('/')
        .split('/')
        .count()
        <= 2
}

fn parse_system_version(
    input: &InputMessage,
    root: &PlistValue,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let dict = dictionary(root, "SystemVersion.plist")?;
    let mut attrs = base_attrs("system_version_plist");
    copy_first(dict, &mut attrs, "product_name", &["ProductName"]);
    copy_first(
        dict,
        &mut attrs,
        "version",
        &["ProductUserVisibleVersion", "ProductVersion"],
    );
    copy_first(dict, &mut attrs, "product_version", &["ProductVersion"]);
    copy_first(dict, &mut attrs, "build", &["ProductBuildVersion"]);
    copy_first(dict, &mut attrs, "server_version", &["ServerVersion"]);
    if attrs.len() <= 2 {
        return Err(PluginError::Malformed(
            "SystemVersion.plist has no recognized version fields".into(),
        ));
    }
    let mut stats = one_record();
    emit_artifact(
        artifact(
            input,
            "os.system_info",
            None,
            attrs,
            "apple-property-list",
            "/",
            "internal",
            None,
        ),
        config,
        &mut stats,
        sink,
    )?;
    Ok(stats)
}

fn parse_local_user(
    input: &InputMessage,
    root: &PlistValue,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let dict = dictionary(root, "dslocal user")?;
    let username = first_string(dict, &["name"])
        .ok_or_else(|| PluginError::Malformed("dslocal user has no name".into()))?;
    let mut attrs = base_attrs("dslocal_user");
    put_string(&mut attrs, "account_kind", "user");
    put_string(&mut attrs, "username", username.clone());
    put_string(
        &mut attrs,
        "account_id",
        stable_id("user", &username, input),
    );
    copy_first(dict, &mut attrs, "uid", &["uid"]);
    copy_first(dict, &mut attrs, "primary_gid", &["gid"]);
    copy_first(dict, &mut attrs, "full_name", &["realname"]);
    copy_first(dict, &mut attrs, "home_directory", &["home"]);
    copy_first(dict, &mut attrs, "shell", &["shell"]);
    copy_first(dict, &mut attrs, "generated_uid", &["generateduid"]);
    copy_first(dict, &mut attrs, "record_name", &["recordname"]);
    let disabled = values(dict, "authentication_authority")
        .iter()
        .any(|v| v.contains("DisabledUser"));
    attrs.insert("disabled".into(), Value::Bool(disabled));
    attrs.insert("field_provenance".into(), json!({"username":"/name/0","uid":"/uid/0","primary_gid":"/gid/0","full_name":"/realname/0","home_directory":"/home/0","shell":"/shell/0"}));
    let mut stats = one_record();
    emit_artifact(
        artifact(
            input,
            "os.account",
            None,
            attrs.clone(),
            "apple-property-list",
            "/",
            "private",
            None,
        ),
        config,
        &mut stats,
        sink,
    )?;
    if let Some(home) = attrs.get("home_directory").and_then(Value::as_str) {
        let mut profile = base_attrs("dslocal_user_profile");
        put_string(
            &mut profile,
            "account_id",
            stable_id("user", &username, input),
        );
        put_string(&mut profile, "username", username);
        put_string(&mut profile, "home_directory", home);
        put_string(
            &mut profile,
            "profile_id",
            stable_id("profile", home, input),
        );
        profile.insert(
            "field_provenance".into(),
            json!({"home_directory":"/home/0","username":"/name/0"}),
        );
        emit_artifact(
            artifact(
                input,
                "os.user_profile",
                None,
                profile,
                "apple-property-list",
                "/home/0",
                "private",
                None,
            ),
            config,
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn parse_local_group(
    input: &InputMessage,
    root: &PlistValue,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let dict = dictionary(root, "dslocal group")?;
    let name = first_string(dict, &["name"])
        .ok_or_else(|| PluginError::Malformed("dslocal group has no name".into()))?;
    let mut attrs = base_attrs("dslocal_group");
    put_string(&mut attrs, "account_kind", "group");
    put_string(&mut attrs, "name", name.clone());
    put_string(&mut attrs, "account_id", stable_id("group", &name, input));
    copy_first(dict, &mut attrs, "gid", &["gid"]);
    copy_first(dict, &mut attrs, "generated_uid", &["generateduid"]);
    let users = values(dict, "users");
    if !users.is_empty() {
        attrs.insert("member_usernames".into(), json!(users));
    }
    let nested = values(dict, "nestedgroups");
    if !nested.is_empty() {
        attrs.insert("nested_group_ids".into(), json!(nested));
    }
    attrs.insert(
        "field_provenance".into(),
        json!({"name":"/name/0","gid":"/gid/0","member_usernames":"/users"}),
    );
    let mut stats = one_record();
    emit_artifact(
        artifact(
            input,
            "os.account",
            None,
            attrs,
            "apple-property-list",
            "/",
            "private",
            None,
        ),
        config,
        &mut stats,
        sink,
    )?;
    Ok(stats)
}

fn parse_application(
    input: &InputMessage,
    root: &PlistValue,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let dict = dictionary(root, "application Info.plist")?;
    let bundle_path = application_bundle_path(&source_name(input)).ok_or_else(|| {
        PluginError::UnsupportedInput(
            "Info.plist source is not within an application bundle".into(),
        )
    })?;
    let name = first_string(dict, &["CFBundleDisplayName", "CFBundleName"])
        .or_else(|| {
            bundle_path
                .rsplit('/')
                .next()
                .map(|v| v.trim_end_matches(".app").to_owned())
        })
        .ok_or_else(|| PluginError::Malformed("application has no name".into()))?;
    let mut attrs = base_attrs("application_bundle");
    put_string(&mut attrs, "name", name);
    put_string(&mut attrs, "install_path", bundle_path.clone());
    put_string(&mut attrs, "bundle_path", bundle_path.clone());
    copy_first(
        dict,
        &mut attrs,
        "bundle_identifier",
        &["CFBundleIdentifier"],
    );
    copy_first(dict, &mut attrs, "version", &["CFBundleShortVersionString"]);
    copy_first(dict, &mut attrs, "build", &["CFBundleVersion"]);
    copy_first(
        dict,
        &mut attrs,
        "minimum_system_version",
        &["LSMinimumSystemVersion"],
    );
    copy_first(dict, &mut attrs, "package_type", &["CFBundlePackageType"]);
    if let Some(executable) = first_string(dict, &["CFBundleExecutable"]) {
        put_string(&mut attrs, "executable_name", executable.clone());
        put_string(
            &mut attrs,
            "executable_path",
            format!("{bundle_path}/Contents/MacOS/{executable}"),
        );
    }
    attrs.insert(
        "path_basis".into(),
        Value::String("Info.plist source path and CFBundleExecutable".into()),
    );
    attrs.insert("field_provenance".into(), json!({"name":"/CFBundleDisplayName|/CFBundleName","version":"/CFBundleShortVersionString","build":"/CFBundleVersion","executable_name":"/CFBundleExecutable","install_path":"evidence source path"}));
    let mut stats = one_record();
    emit_artifact(
        artifact(
            input,
            "os.installed_application",
            None,
            attrs,
            "apple-property-list",
            "/",
            "internal",
            None,
        ),
        config,
        &mut stats,
        sink,
    )?;
    Ok(stats)
}

fn parse_package_receipt(
    input: &InputMessage,
    root: &PlistValue,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let dict = dictionary(root, "package receipt")?;
    let package_id = first_string(dict, &["PackageIdentifier", "CFBundleIdentifier"])
        .or_else(|| {
            source_name(input)
                .rsplit('/')
                .next()
                .map(|v| v.trim_end_matches(".plist").to_owned())
        })
        .ok_or_else(|| PluginError::Malformed("package receipt has no identifier".into()))?;
    let install_prefix =
        first_string(dict, &["InstallPrefixPath", "InstallLocation"]).unwrap_or_else(|| "/".into());
    let bundle_path = first_string(dict, &["BundlePath"]);
    let install_path = bundle_path
        .as_deref()
        .map(|path| join_install_path(&install_prefix, path))
        .unwrap_or_else(|| install_prefix.clone());
    let mut attrs = base_attrs("package_receipt");
    put_string(&mut attrs, "name", package_id.clone());
    put_string(&mut attrs, "package_identifier", package_id);
    put_string(&mut attrs, "install_path", install_path);
    put_string(&mut attrs, "install_prefix", install_prefix);
    if let Some(bundle_path) = bundle_path {
        put_string(&mut attrs, "bundle_path_from_receipt", bundle_path);
    }
    put_string(&mut attrs, "receipt_path", source_name(input));
    copy_first(
        dict,
        &mut attrs,
        "version",
        &["PackageVersion", "CFBundleShortVersionString"],
    );
    copy_first(dict, &mut attrs, "generator_version", &["GeneratorVersion"]);
    copy_first(dict, &mut attrs, "install_process", &["InstallProcessName"]);
    attrs.insert("path_basis".into(), Value::String("receipt BundlePath joined to InstallPrefixPath/InstallLocation; without BundlePath the value is explicitly only the recorded install prefix".into()));
    let timestamp = first_date(dict, &["InstallDate"]);
    if let Some(raw) = timestamp.as_ref() {
        attrs.insert("install_time_raw".into(), Value::String(raw.clone()));
    }
    attrs.insert("field_provenance".into(), json!({"package_identifier":"/PackageIdentifier","version":"/PackageVersion","install_path":"/InstallPrefixPath|/InstallLocation + /BundlePath","install_time_raw":"/InstallDate"}));
    let mut stats = one_record();
    emit_artifact(
        artifact(
            input,
            "os.installed_application",
            timestamp,
            attrs,
            "apple-property-list",
            "/",
            "internal",
            None,
        ),
        config,
        &mut stats,
        sink,
    )?;
    Ok(stats)
}

fn parse_system_configuration(
    input: &InputMessage,
    root: &PlistValue,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let dict = dictionary(root, "SystemConfiguration preferences")?;
    let mut stats = one_record();
    let mut system = base_attrs("system_configuration");
    if let Some(computer) = nested_string(dict, &["System", "System", "ComputerName"]) {
        put_string(&mut system, "computer_name", computer);
    }
    if let Some(local) = nested_string(dict, &["System", "Network", "HostNames", "LocalHostName"]) {
        put_string(&mut system, "local_hostname", local);
    }
    if let Some(host) = nested_string(dict, &["System", "Network", "HostNames", "HostName"]) {
        put_string(&mut system, "hostname", host);
    }
    if system.len() > 2 {
        system.insert("field_provenance".into(), json!({"computer_name":"/System/System/ComputerName","local_hostname":"/System/Network/HostNames/LocalHostName","hostname":"/System/Network/HostNames/HostName"}));
        emit_artifact(
            artifact(
                input,
                "os.system_info",
                None,
                system,
                "apple-property-list",
                "/System",
                "internal",
                None,
            ),
            config,
            &mut stats,
            sink,
        )?;
    }
    if let Some(services) = dict
        .get("NetworkServices")
        .and_then(PlistValue::as_dictionary)
    {
        for (service_id, value) in services {
            check_cancelled(cancelled)?;
            stats.records_seen += 1;
            if stats.records_seen > config.max_records {
                return Err(PluginError::RecordLimit(config.max_records));
            }
            let Some(service) = value.as_dictionary() else {
                continue;
            };
            let interface = service.get("Interface").and_then(PlistValue::as_dictionary);
            let mut attrs = base_attrs("system_configuration_network_service");
            put_string(&mut attrs, "service_id", service_id);
            if let Some(name) = first_string(service, &["UserDefinedName"]) {
                put_string(&mut attrs, "service_name", name);
            }
            if let Some(interface) = interface {
                if let Some(device) = first_string(interface, &["DeviceName"]) {
                    put_string(&mut attrs, "device", device);
                }
                if let Some(kind) = first_string(interface, &["Hardware"]) {
                    put_string(&mut attrs, "hardware", kind);
                }
                if let Some(kind) = first_string(interface, &["Type"]) {
                    put_string(&mut attrs, "interface_type", kind);
                }
                if let Some(subtype) = first_string(interface, &["SubType"]) {
                    put_string(&mut attrs, "interface_subtype", subtype);
                }
            }
            if let Some(ipv4) = service.get("IPv4").and_then(PlistValue::as_dictionary) {
                if let Some(method) = first_string(ipv4, &["ConfigMethod"]) {
                    put_string(&mut attrs, "ipv4_config_method", method);
                }
                let addresses = values(ipv4, "Addresses");
                if !addresses.is_empty() {
                    attrs.insert("ipv4_addresses".into(), json!(addresses));
                }
                let routers = values(ipv4, "Router");
                if !routers.is_empty() {
                    attrs.insert("ipv4_routers".into(), json!(routers));
                }
            }
            attrs.insert("field_provenance".into(), json!({"service_name":format!("/NetworkServices/{service_id}/UserDefinedName"),"device":format!("/NetworkServices/{service_id}/Interface/DeviceName"),"ipv4_addresses":format!("/NetworkServices/{service_id}/IPv4/Addresses")}));
            emit_artifact(
                artifact(
                    input,
                    "network.interface",
                    None,
                    attrs,
                    "apple-property-list",
                    format!("/NetworkServices/{service_id}"),
                    "private",
                    None,
                ),
                config,
                &mut stats,
                sink,
            )?;
        }
    }
    Ok(stats)
}

fn parse_launch_item(
    input: &InputMessage,
    root: &PlistValue,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let dict = dictionary(root, "launchd property list")?;
    let label = first_string(dict, &["Label"])
        .or_else(|| {
            source_name(input)
                .rsplit('/')
                .next()
                .map(|v| v.trim_end_matches(".plist").to_owned())
        })
        .ok_or_else(|| PluginError::Malformed("launch item has no label".into()))?;
    let args = string_array(dict.get("ProgramArguments"));
    let program = first_string(dict, &["Program"]).or_else(|| args.first().cloned());
    let source = source_name(input);
    let daemon = source.to_ascii_lowercase().contains("/launchdaemons/");
    let mut attrs = base_attrs(if daemon {
        "launch_daemon"
    } else {
        "launch_agent"
    });
    put_string(&mut attrs, "label", label);
    if let Some(program) = program.as_ref() {
        put_string(&mut attrs, "program_path", program);
    }
    if !args.is_empty() {
        if args.iter().any(|value| looks_secret(value)) {
            attrs.insert("program_arguments_redacted".into(), Value::Bool(true));
            attrs.insert(
                "redaction_reason".into(),
                Value::String("credential-like launch argument".into()),
            );
        } else {
            attrs.insert("program_arguments".into(), json!(args));
        }
    }
    copy_first(dict, &mut attrs, "working_directory", &["WorkingDirectory"]);
    copy_first(dict, &mut attrs, "user_name", &["UserName"]);
    copy_first(dict, &mut attrs, "group_name", &["GroupName"]);
    copy_bool(dict, &mut attrs, "run_at_load", "RunAtLoad");
    copy_bool(dict, &mut attrs, "disabled", "Disabled");
    if dict.contains_key("KeepAlive") {
        attrs.insert(
            "keep_alive".into(),
            plist_scalar_json(dict.get("KeepAlive").unwrap()),
        );
    }
    if let Some(path) = program.as_deref() {
        if let Some(reason) = unusual_startup_reason(path) {
            attrs.insert("unusual_location".into(), Value::Bool(true));
            put_string(&mut attrs, "location_reason", reason);
            attrs.insert(
                "assessment".into(),
                Value::String("location-review-only; no maliciousness claim".into()),
            );
        }
    }
    attrs.insert("source_definition_path".into(), Value::String(source));
    attrs.insert("field_provenance".into(), json!({"label":"/Label","program_path":"/Program or /ProgramArguments/0","program_arguments":"/ProgramArguments","run_at_load":"/RunAtLoad","keep_alive":"/KeepAlive"}));
    let mut stats = one_record();
    let primary_type = if daemon {
        "os.service"
    } else {
        "os.autorun_entry"
    };
    emit_artifact(
        artifact(
            input,
            primary_type,
            None,
            attrs.clone(),
            "apple-property-list",
            "/",
            "internal",
            None,
        ),
        config,
        &mut stats,
        sink,
    )?;
    if dict.contains_key("StartInterval")
        || dict.contains_key("StartCalendarInterval")
        || dict.contains_key("StartOnMount")
    {
        let mut scheduled = attrs;
        if let Some(v) = dict.get("StartInterval") {
            scheduled.insert("start_interval_seconds".into(), plist_scalar_json(v));
        }
        if let Some(v) = dict.get("StartCalendarInterval") {
            let mut nodes = 0_u64;
            scheduled.insert(
                "calendar_schedule".into(),
                plist_to_json_bounded(v, 0, config.max_plist_depth, &mut nodes, 1_024)?,
            );
        }
        copy_bool(dict, &mut scheduled, "start_on_mount", "StartOnMount");
        emit_artifact(
            artifact(
                input,
                "os.scheduled_task",
                None,
                scheduled,
                "apple-property-list",
                "/StartInterval|/StartCalendarInterval|/StartOnMount",
                "internal",
                None,
            ),
            config,
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn parse_startup_item(
    input: &InputMessage,
    root: &PlistValue,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let dict = dictionary(root, "StartupParameters.plist")?;
    let source = source_name(input);
    let startup_dir = source.rsplit_once('/').map(|v| v.0).unwrap_or("/");
    let executable = startup_dir
        .rsplit('/')
        .next()
        .map(|name| format!("{startup_dir}/{name}"));
    let mut attrs = base_attrs("startup_item");
    copy_first(dict, &mut attrs, "description", &["Description"]);
    copy_first(dict, &mut attrs, "provides", &["Provides"]);
    copy_first(dict, &mut attrs, "order_preference", &["OrderPreference"]);
    if let Some(path) = executable {
        put_string(&mut attrs, "program_path", path);
    }
    put_string(&mut attrs, "source_definition_path", source);
    attrs.insert("field_provenance".into(), json!({"description":"/Description","provides":"/Provides","program_path":"StartupItems directory convention"}));
    let mut stats = one_record();
    emit_artifact(
        artifact(
            input,
            "os.autorun_entry",
            None,
            attrs,
            "apple-property-list",
            "/",
            "internal",
            None,
        ),
        config,
        &mut stats,
        sink,
    )?;
    Ok(stats)
}

fn parse_login_items(
    input: &InputMessage,
    root: &PlistValue,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut candidates = Vec::new();
    let mut visited = 0_u64;
    collect_paths(
        root,
        "$",
        0,
        config.max_plist_depth,
        config.max_records,
        &mut visited,
        cancelled,
        &mut candidates,
    )?;
    let mut seen = HashSet::new();
    let mut stats = ParseStats::default();
    for candidate in candidates {
        stats.records_seen += 1;
        if stats.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        if !seen.insert(candidate.value.clone()) {
            continue;
        }
        let mut attrs = base_attrs("login_item");
        put_target(&mut attrs, "target_path", &candidate.value);
        put_string(&mut attrs, "source_definition_path", source_name(input));
        if let Some(reason) = unusual_startup_reason(&candidate.value) {
            attrs.insert("unusual_location".into(), Value::Bool(true));
            put_string(&mut attrs, "location_reason", reason);
            attrs.insert(
                "assessment".into(),
                Value::String("location-review-only; no maliciousness claim".into()),
            );
        }
        attrs.insert(
            "field_provenance".into(),
            json!({"target_path":candidate.locator}),
        );
        emit_artifact(
            artifact(
                input,
                "os.autorun_entry",
                candidate.timestamp.clone(),
                attrs,
                "apple-property-list",
                candidate.locator,
                "private",
                None,
            ),
            config,
            &mut stats,
            sink,
        )?;
    }
    if stats.artifacts == 0 {
        emit_warning(
            "NO_DECODABLE_LOGIN_ITEMS",
            "login/background item plist contained no explicit path; opaque bookmark data was not guessed",
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn parse_webloc(
    input: &InputMessage,
    root: &PlistValue,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let dict = dictionary(root, "webloc")?;
    let target = first_string(dict, &["URL"])
        .ok_or_else(|| PluginError::Malformed("webloc has no URL".into()))?;
    let mut attrs = base_attrs("internet_location");
    put_target(&mut attrs, "target", &target);
    attrs.insert("field_provenance".into(), json!({"target":"/URL"}));
    let mut stats = one_record();
    emit_artifact(
        artifact(
            input,
            "os.recent_item",
            None,
            attrs,
            "apple-property-list",
            "/URL",
            "private",
            None,
        ),
        config,
        &mut stats,
        sink,
    )?;
    Ok(stats)
}

fn parse_recent_items(
    input: &InputMessage,
    root: &PlistValue,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut candidates = Vec::new();
    let mut visited = 0_u64;
    collect_paths(
        root,
        "$",
        0,
        config.max_plist_depth,
        config.max_records,
        &mut visited,
        cancelled,
        &mut candidates,
    )?;
    let mut seen = HashSet::new();
    let mut stats = ParseStats::default();
    for candidate in candidates {
        stats.records_seen += 1;
        if stats.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        if candidate.value.len() > config.max_text_bytes || !seen.insert(candidate.value.clone()) {
            continue;
        }
        let mut attrs = base_attrs("recent_item");
        put_target(&mut attrs, "target", &candidate.value);
        put_string(&mut attrs, "source_list", source_name(input));
        if let Some(raw) = candidate.timestamp.as_ref() {
            put_string(&mut attrs, "timestamp_raw", raw);
        }
        attrs.insert(
            "field_provenance".into(),
            json!({"target":candidate.locator}),
        );
        emit_artifact(
            artifact(
                input,
                "os.recent_item",
                candidate.timestamp,
                attrs,
                "apple-property-list",
                candidate.locator,
                "private",
                None,
            ),
            config,
            &mut stats,
            sink,
        )?;
    }
    if stats.artifacts == 0 {
        emit_warning(
            "NO_DECODABLE_RECENT_ITEMS",
            "recent-items plist contained no explicit URL or path; opaque bookmark data was not guessed",
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn parse_timezone_policy(
    input: &InputMessage,
    root: &PlistValue,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let dict = dictionary(root, "timezone policy")?;
    let mut attrs = base_attrs("timezone_policy");
    copy_bool(dict, &mut attrs, "automatic_timezone_enabled", "Active");
    copy_bool(
        dict,
        &mut attrs,
        "automatic_timezone_enabled",
        "TMAutomaticTimeZoneEnabled",
    );
    attrs.insert(
        "field_provenance".into(),
        json!({"automatic_timezone_enabled":"/Active|/TMAutomaticTimeZoneEnabled"}),
    );
    let mut stats = one_record();
    emit_artifact(
        artifact(
            input,
            "os.system_info",
            None,
            attrs,
            "apple-property-list",
            "/",
            "internal",
            None,
        ),
        config,
        &mut stats,
        sink,
    )?;
    Ok(stats)
}

#[derive(Clone)]
struct PathCandidate {
    locator: String,
    value: String,
    timestamp: Option<String>,
}

fn collect_paths(
    value: &PlistValue,
    path: &str,
    depth: usize,
    max_depth: usize,
    max_records: u64,
    visited: &mut u64,
    cancelled: &AtomicBool,
    out: &mut Vec<PathCandidate>,
) -> Result<(), PluginError> {
    check_cancelled(cancelled)?;
    *visited = visited.saturating_add(1);
    if *visited > max_records {
        return Err(PluginError::RecordLimit(max_records));
    }
    if depth > max_depth {
        return Err(PluginError::PlistDepthLimit(max_depth));
    }
    match value {
        PlistValue::Dictionary(dict) => {
            let timestamp = dict.values().find_map(|v| {
                if let PlistValue::Date(date) = v {
                    Some(date.to_xml_format())
                } else {
                    None
                }
            });
            for (key, child) in dict {
                let child_path = format!("{path}/{}", escape_pointer(key));
                if let PlistValue::String(text) = child {
                    if is_target(text) {
                        out.push(PathCandidate {
                            locator: child_path.clone(),
                            value: text.clone(),
                            timestamp: timestamp.clone(),
                        });
                    }
                }
                collect_paths(
                    child,
                    &child_path,
                    depth + 1,
                    max_depth,
                    max_records,
                    visited,
                    cancelled,
                    out,
                )?;
            }
        }
        PlistValue::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                collect_paths(
                    child,
                    &format!("{path}/{index}"),
                    depth + 1,
                    max_depth,
                    max_records,
                    visited,
                    cancelled,
                    out,
                )?;
            }
        }
        PlistValue::String(text) if is_target(text) => out.push(PathCandidate {
            locator: path.into(),
            value: text.clone(),
            timestamp: None,
        }),
        _ => {}
    }
    Ok(())
}

fn is_target(value: &str) -> bool {
    let value = value.trim();
    value.starts_with('/')
        || ["file://", "http://", "https://", "smb://", "afp://"]
            .iter()
            .any(|p| value.starts_with(p))
}

fn unusual_startup_reason(path: &str) -> Option<&'static str> {
    let lower = normalize_path(path).to_ascii_lowercase();
    if lower.starts_with("/tmp/")
        || lower.starts_with("/private/tmp/")
        || lower.starts_with("/var/tmp/")
        || lower.starts_with("/private/var/tmp/")
    {
        Some("startup target is in a temporary directory")
    } else if lower.starts_with("/users/shared/") {
        Some("startup target is in the shared user directory")
    } else if lower.contains("/downloads/") {
        Some("startup target is in a Downloads directory")
    } else if lower.contains("/.trash/") || lower.contains("/.cache/") {
        Some("startup target is in a hidden trash or cache directory")
    } else {
        None
    }
}

fn application_bundle_path(source: &str) -> Option<String> {
    let source = normalize_path(source);
    let lower = source.to_ascii_lowercase();
    let marker = ".app/contents/info.plist";
    let end = lower.find(marker)? + 4;
    Some(source[..end].to_owned())
}

fn dictionary<'a>(root: &'a PlistValue, description: &str) -> Result<&'a Dictionary, PluginError> {
    root.as_dictionary()
        .ok_or_else(|| PluginError::Malformed(format!("{description} root is not a dictionary")))
}
fn base_attrs(kind: &str) -> Map<String, Value> {
    let mut attrs = Map::new();
    attrs.insert("platform".into(), Value::String("macos".into()));
    attrs.insert("evidence_kind".into(), Value::String(kind.into()));
    attrs
}
fn one_record() -> ParseStats {
    ParseStats {
        records_seen: 1,
        ..ParseStats::default()
    }
}
fn values(dict: &Dictionary, key: &str) -> Vec<String> {
    match dict.get(key) {
        Some(PlistValue::Array(values)) => values.iter().filter_map(plist_string).collect(),
        Some(value) => plist_string(value).into_iter().collect(),
        None => Vec::new(),
    }
}
fn first_string(dict: &Dictionary, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| values(dict, key).into_iter().next())
}
fn plist_string(value: &PlistValue) -> Option<String> {
    match value {
        PlistValue::String(value) => safe_text(value, 1024 * 1024),
        PlistValue::Integer(value) => Some(value.to_string()),
        PlistValue::Real(value) if value.is_finite() => Some(value.to_string()),
        _ => None,
    }
}
fn string_array(value: Option<&PlistValue>) -> Vec<String> {
    match value {
        Some(PlistValue::Array(items)) => items.iter().filter_map(plist_string).collect(),
        Some(value) => plist_string(value).into_iter().collect(),
        None => Vec::new(),
    }
}
fn first_date(dict: &Dictionary, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| match dict.get(*key) {
        Some(PlistValue::Date(date)) => Some(date.to_xml_format()),
        Some(PlistValue::String(v)) => chrono::DateTime::parse_from_rfc3339(v)
            .ok()
            .map(|d| d.to_rfc3339()),
        _ => None,
    })
}
fn copy_first(dict: &Dictionary, attrs: &mut Map<String, Value>, target: &str, keys: &[&str]) {
    if let Some(value) = first_string(dict, keys) {
        put_string(attrs, target, value);
    }
}
fn copy_bool(dict: &Dictionary, attrs: &mut Map<String, Value>, target: &str, key: &str) {
    if let Some(value) = dict.get(key).and_then(PlistValue::as_boolean) {
        attrs.insert(target.into(), Value::Bool(value));
    }
}
fn nested_string(dict: &Dictionary, keys: &[&str]) -> Option<String> {
    let mut value = dict.get(*keys.first()?)?;
    for key in &keys[1..] {
        value = value.as_dictionary()?.get(*key)?;
    }
    plist_string(value)
}
fn plist_scalar_json(value: &PlistValue) -> Value {
    match value {
        PlistValue::Boolean(v) => Value::Bool(*v),
        PlistValue::Integer(v) => Value::String(v.to_string()),
        PlistValue::Real(v) if v.is_finite() => Value::String(v.to_string()),
        PlistValue::String(v) => Value::String(v.clone()),
        PlistValue::Date(v) => Value::String(v.to_xml_format()),
        _ => Value::String("complex".into()),
    }
}
fn plist_to_json_bounded(
    value: &PlistValue,
    depth: usize,
    max_depth: usize,
    nodes: &mut u64,
    max_nodes: u64,
) -> Result<Value, PluginError> {
    *nodes = nodes.saturating_add(1);
    if *nodes > max_nodes {
        return Err(PluginError::RecordLimit(max_nodes));
    }
    if depth > max_depth {
        return Err(PluginError::PlistDepthLimit(max_depth));
    }
    Ok(match value {
        PlistValue::Array(items) => Value::Array(
            items
                .iter()
                .map(|v| plist_to_json_bounded(v, depth + 1, max_depth, nodes, max_nodes))
                .collect::<Result<_, _>>()?,
        ),
        PlistValue::Dictionary(dict) => Value::Object(
            dict.iter()
                .map(|(k, v)| {
                    Ok((
                        k.clone(),
                        plist_to_json_bounded(v, depth + 1, max_depth, nodes, max_nodes)?,
                    ))
                })
                .collect::<Result<_, PluginError>>()?,
        ),
        PlistValue::Data(data) => json!({"binary_length":data.len().to_string(),"redacted":true}),
        v => plist_scalar_json(v),
    })
}
fn stable_id(kind: &str, value: &str, input: &InputMessage) -> String {
    let mut hash = Sha256::new();
    hash.update(b"martyrdom-macos-system-v1\0");
    hash.update(kind.as_bytes());
    hash.update(b"\0");
    hash.update(value.as_bytes());
    hash.update(b"\0");
    hash.update(source_name(input).as_bytes());
    format!("macos-{kind}-{:x}", hash.finalize())
}
fn join_install_path(prefix: &str, bundle: &str) -> String {
    if bundle.starts_with('/') {
        normalize_path(bundle)
    } else if prefix == "/" {
        format!("/{bundle}")
    } else {
        format!(
            "{}/{}",
            prefix.trim_end_matches('/'),
            bundle.trim_start_matches('/')
        )
    }
}
fn put_target(attrs: &mut Map<String, Value>, key: &str, target: &str) {
    if target_has_credentials(target) {
        attrs.insert(format!("{key}_redacted"), Value::Bool(true));
        attrs.insert(
            "redaction_reason".into(),
            Value::String("credential-like URL content".into()),
        );
    } else {
        put_string(attrs, key, target);
    }
}
fn target_has_credentials(target: &str) -> bool {
    let lower = target.to_ascii_lowercase();
    let authority = lower
        .split_once("://")
        .and_then(|(_, rest)| rest.split('/').next());
    authority.is_some_and(|value| value.contains('@') && value.contains(':'))
        || [
            "token=",
            "access_token=",
            "password=",
            "passwd=",
            "secret=",
            "apikey=",
            "api_key=",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
}
fn escape_pointer(value: &str) -> String {
    value.replace('~', "~0").replace('/', "~1")
}
