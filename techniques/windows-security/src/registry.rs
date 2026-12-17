use std::{collections::BTreeSet, sync::atomic::AtomicBool};

use notatin::{
    cell_key_node::CellKeyNode, cell_value::CellValue, parser::ParserIterator,
    parser_builder::ParserBuilder,
};
use serde_json::{Map, Value, json};

use crate::{
    model::{
        Artifact, InputMessage, ParseConfig, ParseStats, PluginError, provenance, source_name,
    },
    parser::{ArtifactSink, check_cancelled, emit_artifact, emit_warning},
    time::{filetime_to_rfc3339, registry_filetime_json},
};

#[derive(Debug, Clone)]
struct RegValue {
    name: String,
    lower_name: String,
    content: CellValue,
    offset: u64,
    length: u64,
}

#[derive(Debug, Clone)]
struct KeySnapshot {
    path: String,
    lower_path: String,
    offset: u64,
    last_write_raw: u64,
    values: Vec<RegValue>,
}

impl KeySnapshot {
    fn value(&self, name: &str) -> Option<&RegValue> {
        self.values
            .iter()
            .find(|value| value.lower_name.eq_ignore_ascii_case(name))
    }
}

pub fn parse_registry_hive(
    input: &InputMessage,
    hive: &str,
    staged_len: u64,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    if !config.include_backup_hives && is_backup_path(&source_name(input)) {
        let mut stats = ParseStats::default();
        emit_warning(
            "BACKUP_REGISTRY_HIVE_SKIPPED",
            format!("{} is a backup or snapshot hive", source_name(input)),
            &mut stats,
            sink,
        )?;
        return Ok(stats);
    }

    let mut total_bytes = staged_len;
    let mut builder = ParserBuilder::from_path(input.staged_path.clone());
    for (companion, companion_len) in transaction_logs(input).into_iter().take(2) {
        total_bytes = total_bytes
            .checked_add(companion_len)
            .ok_or(PluginError::InputTooLarge {
                actual: u64::MAX,
                limit: config.max_input_bytes,
            })?;
        if total_bytes > config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: total_bytes,
                limit: config.max_input_bytes,
            });
        }
        builder.with_transaction_log(companion.clone());
    }
    builder.recover_deleted(false);
    let registry = builder
        .build()
        .map_err(|error| PluginError::Registry(error.to_string()))?;
    let mut stats = ParseStats {
        bytes_read: total_bytes,
        ..ParseStats::default()
    };
    let mut selected_control_set = None;
    let mut system_keys = Vec::new();

    for key in ParserIterator::new(&registry) {
        check_cancelled(cancelled)?;
        if stats.records_seen >= config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        stats.records_seen += 1;
        let raw_path = key.get_pretty_path();
        let trimmed = raw_path.trim_start_matches('\\');
        let lower = trimmed.to_ascii_lowercase();
        match hive {
            "system" => {
                if is_select_key(&lower) {
                    let snapshot = snapshot_key(&key, trimmed.to_owned(), lower);
                    selected_control_set = snapshot
                        .value("Current")
                        .and_then(cell_u64)
                        .and_then(|value| u32::try_from(value).ok());
                } else if relevant_system_key(&lower) {
                    system_keys.push(snapshot_key(&key, trimmed.to_owned(), lower));
                }
            }
            "software" if relevant_software_key(&lower) => {
                let snapshot = snapshot_key(&key, trimmed.to_owned(), lower);
                parse_software_key(input, &snapshot, config, &mut stats, sink)?;
            }
            "security" if relevant_security_key(&lower) => {
                let snapshot = snapshot_key(&key, trimmed.to_owned(), lower);
                parse_security_key(input, &snapshot, config, &mut stats, sink)?;
            }
            "ntuser.dat" if relevant_ntuser_key(&lower) => {
                let snapshot = snapshot_key(&key, trimmed.to_owned(), lower);
                parse_ntuser_key(input, &snapshot, config, &mut stats, sink)?;
            }
            "software" | "security" | "ntuser.dat" => {}
            _ => return Err(PluginError::UnsupportedInput(hive.into())),
        }
    }

    if hive == "system" {
        parse_system_keys(
            input,
            system_keys,
            selected_control_set,
            config,
            cancelled,
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn parse_system_keys(
    input: &InputMessage,
    keys: Vec<KeySnapshot>,
    selected: Option<u32>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let available = keys
        .iter()
        .filter_map(|key| control_set_number(&key.lower_path))
        .collect::<BTreeSet<_>>();
    let active = selected
        .filter(|number| available.contains(number))
        .or_else(|| available.iter().next().copied());
    if selected.is_none() && active.is_some() {
        emit_warning(
            "CONTROL_SET_FALLBACK",
            format!(
                "SYSTEM\\Select\\Current unavailable; parsing ControlSet{:03}",
                active.unwrap_or_default()
            ),
            stats,
            sink,
        )?;
    }
    let Some(active) = active else {
        return Ok(());
    };
    for key in keys {
        check_cancelled(cancelled)?;
        if control_set_number(&key.lower_path) != Some(active) {
            continue;
        }
        let relative = control_set_relative(&key.lower_path).unwrap_or_default();
        if relative.contains(r"\services\sharedaccess\parameters\firewallpolicy") {
            parse_firewall_key(input, "SYSTEM", &key, config, stats, sink)?;
        } else if relative.ends_with(r"\control\lsa") || relative.contains(r"\control\deviceguard")
        {
            parse_credential_protection_key(input, "SYSTEM", &key, config, stats, sink)?;
        } else if relative.ends_with(r"\control\filesystem") {
            emit_settings_artifact(
                input,
                "SYSTEM",
                &key,
                "os.volume_encryption",
                "ntfs_encryption_configuration",
                &["NtfsDisableEncryption"],
                json!({"scheme":"EFS","scope":"filesystem_configuration","protection_state_claimed":false}),
                "internal",
                config,
                stats,
                sink,
            )?;
        } else if relative.contains(r"\control\fve") || relative.contains(r"\control\bitlocker") {
            parse_volume_encryption_key(input, "SYSTEM", &key, config, stats, sink)?;
        } else if is_defender_service(relative) {
            emit_settings_artifact(
                input,
                "SYSTEM",
                &key,
                "os.security_product",
                "security_service_configuration",
                &[
                    "DisplayName",
                    "ImagePath",
                    "Start",
                    "Type",
                    "ObjectName",
                    "Description",
                ],
                json!({"product_name":"Microsoft Defender","service_name":key.path.rsplit('\\').next().unwrap_or_default()}),
                "internal",
                config,
                stats,
                sink,
            )?;
        }
    }
    Ok(())
}

fn parse_software_key(
    input: &InputMessage,
    key: &KeySnapshot,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if let Some((provider_kind, provider_id)) = security_center_provider(&key.path, &key.lower_path)
    {
        let mut extra = Map::new();
        extra.insert(
            "record_kind".into(),
            Value::String("security_center_provider_registration".into()),
        );
        extra.insert("provider_kind".into(), Value::String(provider_kind));
        extra.insert("provider_id".into(), Value::String(provider_id));
        emit_settings_artifact_map(
            input,
            "SOFTWARE",
            key,
            "os.security_product",
            &[
                "DisplayName",
                "ProductState",
                "PathToSignedProductExe",
                "PathToSignedReportingExe",
                "Timestamp",
            ],
            extra,
            "internal",
            config,
            stats,
            sink,
        )?;
    } else if is_defender_key(&key.lower_path) {
        parse_defender_key(input, key, config, stats, sink)?;
    } else if is_firewall_key(&key.lower_path) {
        parse_firewall_key(input, "SOFTWARE", key, config, stats, sink)?;
    } else if is_uac_key(&key.lower_path) {
        parse_uac_key(input, key, config, stats, sink)?;
    } else if is_fve_key(&key.lower_path) {
        parse_volume_encryption_key(input, "SOFTWARE", key, config, stats, sink)?;
    } else if contains_registry_path(&key.lower_path, r"policies\microsoft\windows\audit") {
        emit_settings_artifact(
            input,
            "SOFTWARE",
            key,
            "os.audit_policy",
            "group_policy_audit_configuration",
            &[
                "AuditBaseObjects",
                "CrashOnAuditFail",
                "FullPrivilegeAuditing",
                "SCENoApplyLegacyAuditPolicy",
            ],
            json!({"policy_scope":"machine"}),
            "internal",
            config,
            stats,
            sink,
        )?;
    }
    Ok(())
}

fn parse_ntuser_key(
    input: &InputMessage,
    key: &KeySnapshot,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if contains_registry_path(&key.lower_path, r"microsoft\windows nt\currentversion\efs") {
        let identifier = key.path.rsplit('\\').next().unwrap_or_default();
        let mut attributes = base_registry_attributes("efs_user_configuration", "NTUSER.DAT", key);
        attributes.insert("scheme".into(), Value::String("EFS".into()));
        attributes.insert(
            "scope".into(),
            Value::String("user_file_encryption_metadata".into()),
        );
        attributes.insert("protection_state_claimed".into(), Value::Bool(false));
        attributes.insert("metadata_id".into(), Value::String(identifier.into()));
        attributes.insert(
            "value_names".into(),
            Value::Array(
                key.values
                    .iter()
                    .map(|value| Value::String(value.name.clone()))
                    .collect(),
            ),
        );
        attributes.insert("secret_material_emitted".into(), Value::Bool(false));
        emit_registry_artifact(
            input,
            "NTUSER.DAT",
            key,
            None,
            "os.volume_encryption",
            attributes,
            "private",
            config,
            stats,
            sink,
        )?;
    } else if contains_registry_path(&key.lower_path, r"software\microsoft\protect")
        || contains_registry_path(&key.lower_path, r"software\microsoft\vault")
        || contains_registry_path(&key.lower_path, r"software\microsoft\credentials")
    {
        let mut attributes =
            base_registry_attributes("credential_protection_registry_metadata", "NTUSER.DAT", key);
        attributes.insert(
            "metadata_id".into(),
            Value::String(key.path.rsplit('\\').next().unwrap_or_default().into()),
        );
        attributes.insert(
            "value_names".into(),
            Value::Array(
                key.values
                    .iter()
                    .map(|value| Value::String(value.name.clone()))
                    .collect(),
            ),
        );
        attributes.insert("secret_material_emitted".into(), Value::Bool(false));
        emit_registry_artifact(
            input,
            "NTUSER.DAT",
            key,
            None,
            "os.credential_protection",
            attributes,
            "restricted",
            config,
            stats,
            sink,
        )?;
    }
    Ok(())
}

fn parse_security_key(
    input: &InputMessage,
    key: &KeySnapshot,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if path_ends(&key.lower_path, r"policy\poladtev") {
        let value = key.values.first();
        let mut attributes =
            base_registry_attributes("legacy_lsa_audit_policy_blob_metadata", "SECURITY", key);
        attributes.insert("settings_decoded".into(), Value::Bool(false));
        attributes.insert("interpretation".into(), Value::String("legacy LSA audit-policy record presence; opaque bytes are deliberately not emitted or guessed".into()));
        if let Some(value) = value {
            attributes.insert(
                "opaque_value_length_raw".into(),
                Value::String(value.length.to_string()),
            );
        }
        emit_registry_artifact(
            input,
            "SECURITY",
            key,
            value,
            "os.audit_policy",
            attributes,
            "internal",
            config,
            stats,
            sink,
        )?;
    } else if path_ends(&key.lower_path, r"policy\polrevision") {
        let value = key.values.first();
        let mut attributes =
            base_registry_attributes("lsa_policy_revision_metadata", "SECURITY", key);
        if let Some(value) = value {
            attributes.insert(
                "opaque_value_length_raw".into(),
                Value::String(value.length.to_string()),
            );
        }
        attributes.insert("secret_material_emitted".into(), Value::Bool(false));
        emit_registry_artifact(
            input,
            "SECURITY",
            key,
            value,
            "os.credential_protection",
            attributes,
            "restricted",
            config,
            stats,
            sink,
        )?;
    } else if path_ends(&key.lower_path, r"policy\poleklist") {
        let value = key.values.first();
        let mut attributes = base_registry_attributes(
            "lsa_policy_encryption_key_container_metadata",
            "SECURITY",
            key,
        );
        if let Some(value) = value {
            attributes.insert(
                "opaque_value_length_raw".into(),
                Value::String(value.length.to_string()),
            );
        }
        attributes.insert("content_read_for_output".into(), Value::Bool(false));
        attributes.insert("secret_material_emitted".into(), Value::Bool(false));
        emit_registry_artifact(
            input,
            "SECURITY",
            key,
            value,
            "os.credential_protection",
            attributes,
            "restricted",
            config,
            stats,
            sink,
        )?;
    } else if let Some(secret_id) = lsa_secret_id(&key.path, &key.lower_path) {
        let mut attributes = base_registry_attributes("lsa_secret_identifier", "SECURITY", key);
        attributes.insert("secret_id".into(), Value::String(secret_id));
        attributes.insert("secret_values_read".into(), Value::Bool(false));
        attributes.insert("secret_material_emitted".into(), Value::Bool(false));
        emit_registry_artifact(
            input,
            "SECURITY",
            key,
            None,
            "os.credential_protection",
            attributes,
            "restricted",
            config,
            stats,
            sink,
        )?;
    }
    Ok(())
}

fn parse_defender_key(
    input: &InputMessage,
    key: &KeySnapshot,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if let Some(group) = defender_exclusion_group(&key.lower_path) {
        for value in &key.values {
            let mut attributes = base_registry_attributes("defender_exclusion", "SOFTWARE", key);
            attributes.insert(
                "product_name".into(),
                Value::String("Microsoft Defender Antivirus".into()),
            );
            attributes.insert("exclusion_kind".into(), Value::String(group.into()));
            attributes.insert(
                "exclusion_target".into(),
                Value::String(truncate(&value.name, config.max_text_bytes)),
            );
            if let Some(raw) = cell_safe_json(value, config.max_text_bytes) {
                attributes.insert("setting_raw".into(), raw);
            }
            attributes.insert(
                "field_provenance".into(),
                json!({"exclusion_target":reg_source("SOFTWARE",key,Some(value))}),
            );
            emit_registry_artifact(
                input,
                "SOFTWARE",
                key,
                Some(value),
                "os.security_product",
                attributes,
                "private",
                config,
                stats,
                sink,
            )?;
        }
        return Ok(());
    }
    let names = [
        "DisableAntiSpyware",
        "DisableAntiVirus",
        "DisableRealtimeMonitoring",
        "DisableBehaviorMonitoring",
        "DisableOnAccessProtection",
        "DisableIOAVProtection",
        "DisableScriptScanning",
        "PUAProtection",
        "SubmitSamplesConsent",
        "SpynetReporting",
        "MAPSReporting",
        "ServiceKeepAlive",
        "TamperProtection",
    ];
    emit_settings_artifact(
        input,
        "SOFTWARE",
        key,
        "os.security_product",
        "defender_configuration",
        &names,
        json!({"product_name":"Microsoft Defender Antivirus"}),
        "internal",
        config,
        stats,
        sink,
    )?;
    if config.emit_security_findings {
        for value in &key.values {
            if is_defender_disable_setting(&value.name) && cell_u64(value) == Some(1) {
                emit_disabled_finding(
                    input,
                    "SOFTWARE",
                    key,
                    value,
                    "Microsoft Defender protection explicitly disabled",
                    "medium",
                    config,
                    stats,
                    sink,
                )?;
            }
        }
    }
    Ok(())
}

fn parse_firewall_key(
    input: &InputMessage,
    hive: &str,
    key: &KeySnapshot,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if key.lower_path.ends_with(r"\firewallrules") {
        for value in &key.values {
            let Some(raw) = cell_string(value, config.max_text_bytes) else {
                continue;
            };
            let parsed = parse_firewall_rule(&raw, config.max_text_bytes);
            if parsed.is_empty() {
                continue;
            }
            let mut attributes = base_registry_attributes("firewall_rule", hive, key);
            attributes.insert(
                "rule_id".into(),
                Value::String(truncate(&value.name, config.max_text_bytes)),
            );
            attributes.insert("rule_fields".into(), Value::Object(parsed));
            attributes.insert(
                "field_provenance".into(),
                json!({"rule_fields":reg_source(hive,key,Some(value))}),
            );
            emit_registry_artifact(
                input,
                hive,
                key,
                Some(value),
                "os.firewall_rule",
                attributes,
                "internal",
                config,
                stats,
                sink,
            )?;
        }
    } else if firewall_profile_name(&key.lower_path).is_some() {
        let profile = firewall_profile_name(&key.lower_path).unwrap_or("unknown");
        emit_settings_artifact(
            input,
            hive,
            key,
            "os.firewall_rule",
            "firewall_profile_policy",
            &[
                "EnableFirewall",
                "DefaultInboundAction",
                "DefaultOutboundAction",
                "DisableNotifications",
                "AllowLocalPolicyMerge",
                "AllowLocalIPsecPolicyMerge",
                "LogDroppedPackets",
                "LogSuccessfulConnections",
                "LogFilePath",
                "LogFileSize",
            ],
            json!({"profile":profile}),
            "internal",
            config,
            stats,
            sink,
        )?;
        if config.emit_security_findings {
            if let Some(value) = key
                .value("EnableFirewall")
                .filter(|value| cell_u64(value) == Some(0))
            {
                emit_disabled_finding(
                    input,
                    hive,
                    key,
                    value,
                    &format!("Windows Firewall explicitly disabled for {profile} profile"),
                    "medium",
                    config,
                    stats,
                    sink,
                )?;
            }
        }
    }
    Ok(())
}

fn parse_uac_key(
    input: &InputMessage,
    key: &KeySnapshot,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    emit_settings_artifact(
        input,
        "SOFTWARE",
        key,
        "os.audit_policy",
        "uac_policy_configuration",
        &[
            "EnableLUA",
            "ConsentPromptBehaviorAdmin",
            "ConsentPromptBehaviorUser",
            "PromptOnSecureDesktop",
            "FilterAdministratorToken",
            "LocalAccountTokenFilterPolicy",
            "EnableInstallerDetection",
            "EnableVirtualization",
            "ValidateAdminCodeSignatures",
            "EnableSecureUIAPaths",
        ],
        json!({"policy_scope":"machine","interpretation":"configuration data; values are not proof that a control was effective at acquisition time"}),
        "internal",
        config,
        stats,
        sink,
    )?;
    if config.emit_security_findings {
        if let Some(value) = key
            .value("EnableLUA")
            .filter(|value| cell_u64(value) == Some(0))
        {
            emit_disabled_finding(
                input,
                "SOFTWARE",
                key,
                value,
                "User Account Control explicitly disabled",
                "medium",
                config,
                stats,
                sink,
            )?;
        }
    }
    Ok(())
}

fn parse_volume_encryption_key(
    input: &InputMessage,
    hive: &str,
    key: &KeySnapshot,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    emit_settings_artifact(
        input,
        hive,
        key,
        "os.volume_encryption",
        "bitlocker_configuration_or_policy",
        &[
            "EnableBDEWithNoTPM",
            "UseAdvancedStartup",
            "UseTPM",
            "UseTPMPIN",
            "UseTPMKey",
            "UseTPMKeyPIN",
            "EncryptionMethod",
            "EncryptionMethodWithXtsOs",
            "EncryptionMethodWithXtsFdv",
            "EncryptionMethodWithXtsRdv",
            "OSRecovery",
            "OSManageDRA",
            "OSRecoveryPassword",
            "OSRecoveryKey",
            "FDVRecovery",
            "FDVManageDRA",
            "RDVConfigureBDE",
            "RDVDisableBDE",
            "DisableExternalDMAUnderLock",
            "PreventDeviceEncryption",
            "UsePartialEncryptionKey",
        ],
        json!({"scheme":"BitLocker","scope":"configuration_or_policy","protection_state_claimed":false,"recovery_material_emitted":false}),
        "internal",
        config,
        stats,
        sink,
    )
}

fn parse_credential_protection_key(
    input: &InputMessage,
    hive: &str,
    key: &KeySnapshot,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    emit_settings_artifact(
        input,
        hive,
        key,
        "os.credential_protection",
        "credential_protection_configuration",
        &[
            "RunAsPPL",
            "RunAsPPLBoot",
            "LsaCfgFlags",
            "DisableRestrictedAdmin",
            "DisableRestrictedAdminOutboundCreds",
            "Enabled",
            "Locked",
            "RequirePlatformSecurityFeatures",
            "HypervisorEnforcedCodeIntegrity",
        ],
        json!({"scope":"machine","secret_material_emitted":false}),
        "restricted",
        config,
        stats,
        sink,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_settings_artifact(
    input: &InputMessage,
    hive: &str,
    key: &KeySnapshot,
    artifact_type: &str,
    record_kind: &str,
    names: &[&str],
    extra: Value,
    sensitivity: &str,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let mut map = match extra {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    map.insert("record_kind".into(), Value::String(record_kind.into()));
    emit_settings_artifact_map(
        input,
        hive,
        key,
        artifact_type,
        names,
        map,
        sensitivity,
        config,
        stats,
        sink,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_settings_artifact_map(
    input: &InputMessage,
    hive: &str,
    key: &KeySnapshot,
    artifact_type: &str,
    names: &[&str],
    mut attributes: Map<String, Value>,
    sensitivity: &str,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let mut settings = Map::new();
    let mut fields = Map::new();
    let mut primary = None;
    for name in names {
        let Some(value) = key.value(name) else {
            continue;
        };
        let Some(json) = cell_safe_json(value, config.max_text_bytes) else {
            continue;
        };
        settings.insert((*name).into(), json);
        fields.insert((*name).into(), reg_source(hive, key, Some(value)));
        primary.get_or_insert(value);
    }
    if settings.is_empty() {
        return Ok(());
    }
    let mut merged = base_registry_attributes("security_configuration", hive, key);
    merged.extend(attributes);
    attributes = merged;
    attributes.insert("settings".into(), Value::Object(settings));
    attributes.insert("field_provenance".into(), Value::Object(fields));
    emit_registry_artifact(
        input,
        hive,
        key,
        primary,
        artifact_type,
        attributes,
        sensitivity,
        config,
        stats,
        sink,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_registry_artifact(
    input: &InputMessage,
    hive: &str,
    key: &KeySnapshot,
    primary: Option<&RegValue>,
    artifact_type: &str,
    mut attributes: Map<String, Value>,
    sensitivity: &str,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    attributes
        .entry("hive")
        .or_insert(Value::String(hive.into()));
    attributes
        .entry("registry_key")
        .or_insert(Value::String(key.path.clone()));
    attributes.entry("timestamps").or_insert_with(|| json!({"registry_key_last_write":registry_filetime_json(key.last_write_raw,hive,&key.path)}));
    let locator = match primary {
        Some(value) => format!("registry:{hive}\\{} value {:?}", key.path, value.name),
        None => format!("registry:{hive}\\{}", key.path),
    };
    emit_artifact(
        Artifact {
            artifact_type: artifact_type.into(),
            category: "data".into(),
            timestamp: filetime_to_rfc3339(key.last_write_raw),
            attributes,
            provenance: provenance(
                input,
                "windows-registry-hive",
                locator,
                "windows-registry/v1",
                primary.map(|value| value.offset).or(Some(key.offset)),
                primary.map(|value| value.length),
            ),
            sensitivity: sensitivity.into(),
        },
        config,
        stats,
        sink,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_disabled_finding(
    input: &InputMessage,
    hive: &str,
    key: &KeySnapshot,
    value: &RegValue,
    title: &str,
    severity: &str,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let mut attributes = Map::new();
    attributes.insert(
        "finding_kind".into(),
        Value::String("security_control_disabled".into()),
    );
    attributes.insert("title".into(), Value::String(title.into()));
    attributes.insert("severity".into(), Value::String(severity.into()));
    attributes.insert("confidence".into(), Value::String("high".into()));
    attributes.insert(
        "basis".into(),
        Value::String("explicit_registry_configuration_value".into()),
    );
    attributes.insert("setting".into(), Value::String(value.name.clone()));
    attributes.insert(
        "observed_value_raw".into(),
        Value::String(cell_u64(value).unwrap_or_default().to_string()),
    );
    attributes.insert(
        "field_provenance".into(),
        json!({"setting":reg_source(hive,key,Some(value))}),
    );
    attributes.insert("timestamps".into(), json!({"registry_key_last_write":registry_filetime_json(key.last_write_raw,hive,&key.path)}));
    emit_artifact(
        Artifact {
            artifact_type: "analysis.security_finding".into(),
            category: "analysis".into(),
            timestamp: filetime_to_rfc3339(key.last_write_raw),
            attributes,
            provenance: provenance(
                input,
                "windows-registry-hive",
                format!("registry:{hive}\\{} value {:?}", key.path, value.name),
                "windows-registry/v1",
                Some(value.offset),
                Some(value.length),
            ),
            sensitivity: "internal".into(),
        },
        config,
        stats,
        sink,
    )
}

fn base_registry_attributes(
    record_kind: &str,
    hive: &str,
    key: &KeySnapshot,
) -> Map<String, Value> {
    let mut attributes = Map::new();
    attributes.insert("record_kind".into(), Value::String(record_kind.into()));
    attributes.insert("hive".into(), Value::String(hive.into()));
    attributes.insert("registry_key".into(), Value::String(key.path.clone()));
    attributes
}

fn parse_firewall_rule(raw: &str, max: usize) -> Map<String, Value> {
    let mut output = Map::new();
    let mut fields = Map::new();
    for (index, component) in raw
        .split('|')
        .filter(|part| !part.is_empty())
        .take(128)
        .enumerate()
    {
        if index == 0
            && component
                .as_bytes()
                .first()
                .is_some_and(|b| b.eq_ignore_ascii_case(&b'v'))
            && !component.contains('=')
        {
            output.insert(
                "format_version".into(),
                Value::String(truncate(component, max)),
            );
            continue;
        }
        let Some((name, value)) = component.split_once('=') else {
            continue;
        };
        let canonical = if name.eq_ignore_ascii_case("name") {
            Some("name")
        } else if name.eq_ignore_ascii_case("desc") {
            Some("description")
        } else if name.eq_ignore_ascii_case("action") {
            Some("action")
        } else if name.eq_ignore_ascii_case("active") {
            Some("active")
        } else if name.eq_ignore_ascii_case("dir") {
            Some("direction")
        } else if name.eq_ignore_ascii_case("protocol") {
            Some("protocol")
        } else if name.eq_ignore_ascii_case("lport") {
            Some("local_port")
        } else if name.eq_ignore_ascii_case("rport") {
            Some("remote_port")
        } else if name.eq_ignore_ascii_case("laddr") {
            Some("local_address")
        } else if name.eq_ignore_ascii_case("raddr") {
            Some("remote_address")
        } else if name.eq_ignore_ascii_case("app") {
            Some("application")
        } else if name.eq_ignore_ascii_case("svc") {
            Some("service")
        } else if name.eq_ignore_ascii_case("profile") {
            Some("profile")
        } else if name.eq_ignore_ascii_case("edge") {
            Some("edge_traversal")
        } else if name.eq_ignore_ascii_case("iftype") {
            Some("interface_type")
        } else if name.eq_ignore_ascii_case("security") {
            Some("security")
        } else if name.eq_ignore_ascii_case("platform") {
            Some("platform")
        } else {
            None
        };
        let field_name = match canonical {
            Some(static_name) => static_name.to_owned(),
            None => truncate(&name.to_ascii_lowercase(), 128),
        };
        fields.insert(field_name, Value::String(truncate(value, max)));
    }
    if !fields.is_empty() {
        output.insert("fields".into(), Value::Object(fields));
    }
    output
}

fn snapshot_key(key: &CellKeyNode, path: String, lower_path: String) -> KeySnapshot {
    let values = key
        .value_iter()
        .map(|value| {
            let name = value.detail.value_name();
            let (content, _) = value.get_content();
            RegValue {
                lower_name: name.to_ascii_lowercase(),
                length: cell_length(&content),
                name,
                content,
                offset: value.file_offset_absolute as u64,
            }
        })
        .collect();
    KeySnapshot {
        path,
        lower_path,
        offset: key.file_offset_absolute as u64,
        last_write_raw: key.detail.last_key_written_date_and_time(),
        values,
    }
}

fn reg_source(hive: &str, key: &KeySnapshot, value: Option<&RegValue>) -> Value {
    let mut out = Map::new();
    out.insert("hive".into(), Value::String(hive.into()));
    out.insert("key".into(), Value::String(key.path.clone()));
    out.insert("keyOffset".into(), Value::String(key.offset.to_string()));
    if let Some(value) = value {
        out.insert("value".into(), Value::String(value.name.clone()));
        out.insert(
            "valueOffset".into(),
            Value::String(value.offset.to_string()),
        );
        out.insert("byteLength".into(), Value::String(value.length.to_string()));
    }
    Value::Object(out)
}

fn cell_safe_json(value: &RegValue, max: usize) -> Option<Value> {
    match &value.content {
        CellValue::String(text) => Some(Value::String(truncate(text.trim_end_matches('\0'), max))),
        CellValue::MultiString(items) => Some(Value::Array(
            items
                .iter()
                .take(1024)
                .map(|item| Value::String(truncate(item.trim_end_matches('\0'), max)))
                .collect(),
        )),
        CellValue::U32(number) => Some(Value::String(number.to_string())),
        CellValue::U64(number) => Some(Value::String(number.to_string())),
        CellValue::I32(number) => Some(Value::String(number.to_string())),
        CellValue::I64(number) => Some(Value::String(number.to_string())),
        _ => None,
    }
}

fn cell_string(value: &RegValue, max: usize) -> Option<String> {
    match &value.content {
        CellValue::String(text) => Some(truncate(text.trim_end_matches('\0'), max)),
        CellValue::MultiString(items) => Some(truncate(&items.join("; "), max)),
        _ => None,
    }
}

fn cell_u64(value: &RegValue) -> Option<u64> {
    match value.content {
        CellValue::U32(number) => Some(number.into()),
        CellValue::U64(number) => Some(number),
        CellValue::I32(number) if number >= 0 => Some(number as u64),
        CellValue::I64(number) if number >= 0 => Some(number as u64),
        _ => None,
    }
}

fn cell_length(value: &CellValue) -> u64 {
    match value {
        CellValue::String(text) => (text.encode_utf16().count() as u64).saturating_mul(2),
        CellValue::MultiString(items) => items
            .iter()
            .map(|item| (item.encode_utf16().count() as u64 + 1) * 2)
            .sum(),
        CellValue::Binary(bytes) => bytes.len() as u64,
        CellValue::U32(_) | CellValue::I32(_) => 4,
        CellValue::U64(_) | CellValue::I64(_) => 8,
        _ => 0,
    }
}

fn path_ends(path: &str, suffix: &str) -> bool {
    path == suffix
        || (path.len() > suffix.len()
            && path.as_bytes()[path.len() - suffix.len() - 1] == b'\\'
            && path.ends_with(suffix))
}
fn truncate(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_owned();
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

fn transaction_logs(input: &InputMessage) -> Vec<(&std::path::PathBuf, u64)> {
    input
        .companions
        .iter()
        .filter_map(|path| {
            let name = path.file_name()?.to_str()?;
            if name.len() < 5
                || !(name[name.len() - 5..].eq_ignore_ascii_case(".log1")
                    || name[name.len() - 5..].eq_ignore_ascii_case(".log2"))
            {
                return None;
            }
            let len = std::fs::metadata(path).ok()?.len();
            (len > 0).then_some((path, len))
        })
        .collect()
}

fn is_backup_path(source: &str) -> bool {
    let path = source.replace('\\', "/").to_ascii_lowercase();
    path.contains("/regback/")
        || path.contains("/repair/")
        || path.contains("/system volume information/")
        || path.contains("/windows.old/")
        || path.contains("/vss/")
}

fn is_select_key(path: &str) -> bool {
    path == "select" || path.ends_with(r"\select")
}
fn control_set_number(path: &str) -> Option<u32> {
    let pos = path.find("controlset")? + "controlset".len();
    path.get(pos..pos + 3)?.parse().ok()
}
fn control_set_relative(path: &str) -> Option<&str> {
    let pos = path.find("controlset")?;
    let after = pos + "controlset".len() + 3;
    path.get(after..)
}

const DEFENDER_SERVICE_SUFFIXES: &[&str] = &[
    r"\services\windefend",
    r"\services\wdnissvc",
    r"\services\securityhealthservice",
    r"\services\sense",
];

fn relevant_system_key(path: &str) -> bool {
    control_set_number(path).is_some()
        && (path.contains(r"\services\sharedaccess\parameters\firewallpolicy")
            || path.ends_with(r"\control\lsa")
            || path.contains(r"\control\deviceguard")
            || path.ends_with(r"\control\filesystem")
            || path.contains(r"\control\fve")
            || path.contains(r"\control\bitlocker")
            || DEFENDER_SERVICE_SUFFIXES
                .iter()
                .any(|suffix| path.ends_with(suffix)))
}

fn relevant_software_key(path: &str) -> bool {
    is_defender_key(path)
        || is_firewall_key(path)
        || is_uac_key(path)
        || is_fve_key(path)
        || contains_registry_path(path, r"microsoft\security center\provider")
        || contains_registry_path(path, r"policies\microsoft\windows\audit")
}

fn relevant_security_key(path: &str) -> bool {
    path_ends(path, r"policy\poladtev")
        || path_ends(path, r"policy\polrevision")
        || path_ends(path, r"policy\poleklist")
        || lsa_secret_id_lower(path).is_some()
}

fn relevant_ntuser_key(path: &str) -> bool {
    contains_registry_path(path, r"microsoft\windows nt\currentversion\efs")
        || contains_registry_path(path, r"software\microsoft\protect")
        || contains_registry_path(path, r"software\microsoft\vault")
        || contains_registry_path(path, r"software\microsoft\credentials")
}

fn is_defender_key(path: &str) -> bool {
    contains_registry_path(path, r"microsoft\windows defender")
        || contains_registry_path(path, r"policies\microsoft\windows defender")
}
fn is_defender_disable_setting(name: &str) -> bool {
    name.eq_ignore_ascii_case("disableantispyware")
        || name.eq_ignore_ascii_case("disableantivirus")
        || name.eq_ignore_ascii_case("disablerealtimemonitoring")
        || name.eq_ignore_ascii_case("disablebehaviormonitoring")
        || name.eq_ignore_ascii_case("disableonaccessprotection")
        || name.eq_ignore_ascii_case("disableioavprotection")
        || name.eq_ignore_ascii_case("disablescriptscanning")
}
fn defender_exclusion_group(path: &str) -> Option<&'static str> {
    if path.ends_with(r"\exclusions\paths") {
        Some("path")
    } else if path.ends_with(r"\exclusions\processes") {
        Some("process")
    } else if path.ends_with(r"\exclusions\extensions") {
        Some("extension")
    } else if path.ends_with(r"\exclusions\ipaddresses") {
        Some("ip_address")
    } else {
        None
    }
}
fn is_firewall_key(path: &str) -> bool {
    path.contains("\\firewallpolicy\\")
        || path.ends_with(r"\firewallpolicy")
        || path.contains("\\windowsfirewall\\")
}
fn firewall_profile_name(path: &str) -> Option<&'static str> {
    if path.ends_with(r"\domainprofile") {
        Some("domain")
    } else if path.ends_with(r"\publicprofile") {
        Some("public")
    } else if path.ends_with(r"\standardprofile") || path.ends_with(r"\privateprofile") {
        Some("private")
    } else {
        None
    }
}
fn is_uac_key(path: &str) -> bool {
    path_ends(path, r"microsoft\windows\currentversion\policies\system")
}
fn is_fve_key(path: &str) -> bool {
    contains_registry_path(path, r"policies\microsoft\fve")
        || contains_registry_path(path, r"microsoft\windows\currentversion\bitlocker")
}
fn is_defender_service(relative: &str) -> bool {
    DEFENDER_SERVICE_SUFFIXES
        .iter()
        .any(|suffix| relative.ends_with(suffix))
}

fn security_center_provider(path: &str, lower: &str) -> Option<(String, String)> {
    let marker = "microsoft\\security center\\provider\\";
    let pos = lower.find(marker)? + marker.len();
    let rest_lower = &lower[pos..];
    let rest = &path[pos..];
    let (lower_provider, lower_id) = rest_lower.split_once('\\')?;
    if lower_id.contains('\\') {
        return None;
    }
    let (_, raw_id) = rest.split_once('\\')?;
    if raw_id.contains('\\') {
        return None;
    }
    let provider = match lower_provider {
        "antivirus" => "antivirus",
        "antispyware" => "antispyware",
        "firewall" => "firewall",
        _ => return None,
    };
    Some((provider.into(), raw_id.into()))
}

fn contains_registry_path(path: &str, needle: &str) -> bool {
    let bytes = path.as_bytes();
    let nlen = needle.len();
    if path == needle {
        return true;
    }
    if path.starts_with(needle) && bytes.get(nlen) == Some(&b'\\') {
        return true;
    }
    let mut start = 0;
    while let Some(pos) = path[start..].find(needle) {
        let abs = start + pos;
        if abs > 0 && bytes[abs - 1] == b'\\' {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn lsa_secret_id(path: &str, lower: &str) -> Option<String> {
    lsa_secret_id_lower(lower)?;
    Some(path.rsplit('\\').next()?.to_owned())
}
fn lsa_secret_id_lower(lower: &str) -> Option<&str> {
    let marker = "policy\\secrets\\";
    let pos = lower.find(marker)? + marker.len();
    let tail = &lower[pos..];
    (!tail.is_empty() && !tail.contains('\\')).then_some(tail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_rule_parser_is_bounded_and_semantic() {
        let parsed = parse_firewall_rule(
            "v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=443|Name=Fixture|",
            1024,
        );
        assert_eq!(parsed["format_version"], "v2.30");
        assert_eq!(parsed["fields"]["action"], "Allow");
        assert_eq!(parsed["fields"]["local_port"], "443");
    }

    #[test]
    fn only_direct_lsa_secret_keys_become_ids() {
        assert_eq!(
            lsa_secret_id_lower(r"policy\secrets\dpapi_system"),
            Some("dpapi_system")
        );
        assert_eq!(
            lsa_secret_id_lower(r"policy\secrets\dpapi_system\currval"),
            None
        );
    }

    #[test]
    fn relevant_paths_are_narrow() {
        assert!(relevant_system_key(
            r"controlset001\services\sharedaccess\parameters\firewallpolicy\firewallrules"
        ));
        assert!(!relevant_system_key(r"controlset001\services\unrelated"));
        assert!(relevant_security_key(r"policy\poleklist"));
        assert!(!relevant_security_key(r"cache"));
    }

    #[test]
    fn findings_require_explicit_opt_in() {
        use crate::parser::CollectingSink;
        let input = InputMessage {
            input_id: "fixture".into(),
            object_id: None,
            staged_path: "fixture".into(),
            companions: vec![],
            metadata: Map::from_iter([(
                "source_path".into(),
                Value::String("/Windows/System32/config/SOFTWARE".into()),
            )]),
        };
        let key = KeySnapshot {
            path: r"Microsoft\Windows\CurrentVersion\Policies\System".into(),
            lower_path: r"microsoft\windows\currentversion\policies\system".into(),
            offset: 4096,
            last_write_raw: 116_444_736_000_000_000,
            values: vec![RegValue {
                name: "EnableLUA".into(),
                lower_name: "enablelua".into(),
                content: CellValue::U32(0),
                offset: 8192,
                length: 4,
            }],
        };
        let mut default_sink = CollectingSink::default();
        let mut default_stats = ParseStats::default();
        parse_uac_key(
            &input,
            &key,
            ParseConfig::default(),
            &mut default_stats,
            &mut default_sink,
        )
        .unwrap();
        assert_eq!(default_sink.artifacts.len(), 1);
        assert_eq!(default_sink.artifacts[0].artifact_type, "os.audit_policy");

        let mut opted_in = ParseConfig::default();
        opted_in.emit_security_findings = true;
        let mut finding_sink = CollectingSink::default();
        let mut finding_stats = ParseStats::default();
        parse_uac_key(
            &input,
            &key,
            opted_in,
            &mut finding_stats,
            &mut finding_sink,
        )
        .unwrap();
        assert_eq!(finding_sink.artifacts.len(), 2);
        assert_eq!(
            finding_sink.artifacts[1].artifact_type,
            "analysis.security_finding"
        );
        assert_eq!(finding_sink.artifacts[1].category, "analysis");
    }

    #[test]
    fn binary_registry_values_are_never_serialized_as_settings() {
        let value = RegValue {
            name: "CurrVal".into(),
            lower_name: "currval".into(),
            content: CellValue::Binary(vec![0xde, 0xad, 0xbe, 0xef]),
            offset: 1,
            length: 4,
        };
        assert!(cell_safe_json(&value, 1024).is_none());
    }
}
