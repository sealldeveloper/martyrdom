use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufReader, Read},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::{Map, Value, json};
use zip::ZipArchive;

use crate::{
    Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Provenance, Warning,
    axml::{Element, parse_binary_xml},
    signing::{CertificateInfo, apk_signing_certificates, scan_der_certificates},
};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}
#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
}
impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }
    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Debug, Default)]
struct Manifest {
    package: Option<String>,
    version_code: Option<String>,
    version_name: Option<String>,
    compile_sdk: Option<String>,
    min_sdk: Option<String>,
    target_sdk: Option<String>,
    application_name: Option<String>,
    label: Option<String>,
    application_permission: Option<String>,
    debuggable: Option<bool>,
    allow_backup: Option<bool>,
    uses_cleartext_traffic: Option<bool>,
    test_only: Option<bool>,
    permissions: Vec<Permission>,
    components: Vec<Component>,
}
#[derive(Debug)]
struct Permission {
    name: String,
    max_sdk: Option<String>,
    flags: Option<String>,
}
#[derive(Debug, Default)]
struct Component {
    kind: String,
    name: String,
    exported: Option<bool>,
    permission: Option<String>,
    process: Option<String>,
    enabled: Option<bool>,
    actions: Vec<String>,
    categories: Vec<String>,
    data: Vec<BTreeMap<String, String>>,
}

fn attr<'a>(element: &'a Element, name: &str) -> Option<&'a str> {
    element.attributes.get(name).map(String::as_str)
}
fn bool_attr(element: &Element, name: &str) -> Option<bool> {
    attr(element, name).and_then(|v| match v {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    })
}
fn qualify(package: Option<&str>, name: &str) -> String {
    if name.starts_with('.') {
        format!("{}{}", package.unwrap_or(""), name)
    } else if !name.contains('.') {
        package
            .map(|p| format!("{p}.{name}"))
            .unwrap_or_else(|| name.to_owned())
    } else {
        name.to_owned()
    }
}
fn parse_manifest(data: &[u8]) -> Result<Manifest, PluginError> {
    let document = parse_binary_xml(data)?;
    let mut manifest = Manifest::default();
    let mut current_component: Option<usize> = None;
    let mut in_intent_filter = false;
    for (start, element) in document.events {
        if start {
            match element.name.as_str() {
                "manifest" => {
                    manifest.package = attr(&element, "package").map(ToOwned::to_owned);
                    manifest.version_code = attr(&element, "versionCode").map(ToOwned::to_owned);
                    manifest.version_name = attr(&element, "versionName").map(ToOwned::to_owned);
                    manifest.compile_sdk =
                        attr(&element, "compileSdkVersion").map(ToOwned::to_owned);
                }
                "uses-sdk" => {
                    manifest.min_sdk = attr(&element, "minSdkVersion").map(ToOwned::to_owned);
                    manifest.target_sdk = attr(&element, "targetSdkVersion").map(ToOwned::to_owned);
                }
                "uses-permission" | "uses-permission-sdk-23" | "uses-permission-sdk-m" => {
                    if let Some(name) = attr(&element, "name") {
                        manifest.permissions.push(Permission {
                            name: name.to_owned(),
                            max_sdk: attr(&element, "maxSdkVersion").map(ToOwned::to_owned),
                            flags: attr(&element, "usesPermissionFlags").map(ToOwned::to_owned),
                        });
                    }
                }
                "application" => {
                    manifest.application_name =
                        attr(&element, "name").map(|n| qualify(manifest.package.as_deref(), n));
                    manifest.label = attr(&element, "label").map(ToOwned::to_owned);
                    manifest.application_permission =
                        attr(&element, "permission").map(ToOwned::to_owned);
                    manifest.debuggable = bool_attr(&element, "debuggable");
                    manifest.allow_backup = bool_attr(&element, "allowBackup");
                    manifest.uses_cleartext_traffic = bool_attr(&element, "usesCleartextTraffic");
                    manifest.test_only = bool_attr(&element, "testOnly");
                }
                "activity" | "activity-alias" | "service" | "receiver" | "provider" => {
                    if let Some(name) = attr(&element, "name") {
                        manifest.components.push(Component {
                            kind: element.name.clone(),
                            name: qualify(manifest.package.as_deref(), name),
                            exported: bool_attr(&element, "exported"),
                            permission: attr(&element, "permission").map(ToOwned::to_owned),
                            process: attr(&element, "process").map(ToOwned::to_owned),
                            enabled: bool_attr(&element, "enabled"),
                            ..Default::default()
                        });
                        current_component = Some(manifest.components.len() - 1);
                    }
                }
                "intent-filter" => in_intent_filter = true,
                "action" if in_intent_filter => {
                    if let (Some(index), Some(name)) = (current_component, attr(&element, "name")) {
                        manifest.components[index].actions.push(name.to_owned());
                    }
                }
                "category" if in_intent_filter => {
                    if let (Some(index), Some(name)) = (current_component, attr(&element, "name")) {
                        manifest.components[index].categories.push(name.to_owned());
                    }
                }
                "data" if in_intent_filter => {
                    if let Some(index) = current_component {
                        manifest.components[index].data.push(element.attributes);
                    }
                }
                _ => {}
            }
        } else {
            match element.name.as_str() {
                "intent-filter" => in_intent_filter = false,
                "activity" | "activity-alias" | "service" | "receiver" | "provider" => {
                    current_component = None
                }
                _ => {}
            }
        }
    }
    if manifest.package.is_none() {
        return Err(PluginError::MalformedManifest(
            "manifest package attribute is absent".into(),
        ));
    }
    Ok(manifest)
}

fn source(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| input.staged_path.display().to_string())
}
fn provenance(input: &InputMessage, locator: &str) -> Provenance {
    Provenance {
        source: source(input),
        table: Some("AndroidManifest.xml".into()),
        rowid: None,
        schema_version: None,
        json_pointer: Some(locator.into()),
        parser: "org.martyrdom.android.apk".into(),
        parser_version: env!("CARGO_PKG_VERSION").into(),
    }
}
fn artifact(
    input: &InputMessage,
    kind: &str,
    mut attrs: Map<String, Value>,
    locator: &str,
) -> Artifact {
    attrs.entry("platform").or_insert_with(|| json!("android"));
    if let Some(object_id) = &input.object_id {
        attrs
            .entry("source_object_id")
            .or_insert_with(|| object_id.clone());
    }
    Artifact {
        artifact_type: kind.into(),
        category: "data".into(),
        timestamp: None,
        attributes: attrs,
        provenance: provenance(input, locator),
        sensitivity: "restricted".into(),
    }
}
fn emit(
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    config: ParseConfig,
    value: Artifact,
) -> Result<(), PluginError> {
    if stats.artifacts >= config.max_artifacts {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }
    let kind = value.artifact_type.clone();
    sink.artifact(value)?;
    stats.record(&kind);
    Ok(())
}
fn warning(
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    code: &str,
    message: String,
) -> Result<(), PluginError> {
    sink.warning(Warning {
        code: code.into(),
        message,
    })?;
    stats.warnings += 1;
    Ok(())
}
fn string_opt(value: &Option<String>) -> Value {
    value.clone().map(Value::String).unwrap_or(Value::Null)
}

const DANGEROUS_PERMISSIONS: &[&str] = &[
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.READ_PHONE_STATE",
    "android.permission.CALL_PHONE",
];

fn finding(
    input: &InputMessage,
    code: &str,
    severity: &str,
    title: &str,
    detail: Value,
    locator: &str,
) -> Artifact {
    let mut a = Map::new();
    a.insert("finding_code".into(), json!(code));
    a.insert("severity".into(), json!(severity));
    a.insert("title".into(), json!(title));
    a.insert("detail".into(), detail);
    artifact(input, "analysis.mobile_finding", a, locator)
}

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        return Err(PluginError::Cancelled);
    }
    let meta = std::fs::symlink_metadata(&input.staged_path)?;
    if !meta.file_type().is_file() {
        return Err(PluginError::UnsupportedInput(
            "APK input must be a regular file".into(),
        ));
    }
    if meta.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: meta.len(),
            limit: config.max_input_bytes,
        });
    }
    let mut file = File::open(&input.staged_path)?;
    let mut archive = ZipArchive::new(BufReader::with_capacity(64 * 1024, file.try_clone()?))?;
    if archive.len() > config.max_entries {
        return Err(PluginError::EntryLimit(archive.len()));
    }
    let entry_count = archive.len();
    let central = archive.central_directory_start();
    let mut certs = apk_signing_certificates(&mut file, central)?;
    let mut names = BTreeSet::new();
    let mut duplicate_names = Vec::new();
    let mut dex_files = Vec::new();
    let mut native_libraries = Vec::new();
    let mut suspicious_entries = Vec::new();
    let mut total_uncompressed = 0u64;
    let mut total_compressed = 0u64;
    let mut encrypted = 0u64;
    let mut manifest_index = None;
    let mut cert_indices = Vec::new();
    for index in 0..archive.len() {
        if cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let entry = archive.by_index_raw(index)?;
        let name = entry.name()?.into_owned();
        let size = entry.size();
        let compressed_size = entry.compressed_size();
        let crc32 = entry.crc32();
        let is_encrypted = entry.encrypted();
        drop(entry);
        if !names.insert(name.clone()) {
            duplicate_names.push(name.clone());
        }
        total_uncompressed = total_uncompressed.saturating_add(size);
        total_compressed = total_compressed.saturating_add(compressed_size);
        if is_encrypted {
            encrypted += 1;
        }
        if name.eq_ignore_ascii_case("androidmanifest.xml") {
            if size > config.max_manifest_bytes {
                return Err(PluginError::EntryTooLarge {
                    actual: size,
                    limit: config.max_manifest_bytes,
                });
            }
            manifest_index = Some((index, size));
        }
        if starts_with_ignore_ascii_case(&name, "classes")
            && ends_with_ignore_ascii_case(&name, ".dex")
        {
            dex_files.push(json!({"path":name,"uncompressed_bytes":size,"compressed_bytes":compressed_size,"crc32":format!("{crc32:08x}")}));
        }
        if starts_with_ignore_ascii_case(&name, "lib/")
            && ends_with_ignore_ascii_case(&name, ".so")
        {
            let abi = name.split('/').nth(1);
            native_libraries.push(json!({"path":name,"abi":abi,"uncompressed_bytes":size,"crc32":format!("{crc32:08x}")}));
        }
        let suspicious = ends_with_ignore_ascii_case(&name, ".exe")
            || ends_with_ignore_ascii_case(&name, ".dll")
            || ends_with_ignore_ascii_case(&name, ".sh")
            || ends_with_ignore_ascii_case(&name, ".jar")
            || (ends_with_ignore_ascii_case(&name, ".dex")
                && !starts_with_ignore_ascii_case(&name, "classes"))
            || (ends_with_ignore_ascii_case(&name, ".so")
                && !starts_with_ignore_ascii_case(&name, "lib/"))
            || name.split('/').any(|p| p == "..")
            || name.starts_with('/');
        if suspicious && suspicious_entries.len() < 4096 {
            suspicious_entries.push(json!({"path":name,"uncompressed_bytes":size}));
        }
        if starts_with_ignore_ascii_case(&name, "meta-inf/")
            && (ends_with_ignore_ascii_case(&name, ".rsa")
                || ends_with_ignore_ascii_case(&name, ".dsa")
                || ends_with_ignore_ascii_case(&name, ".ec"))
            && size <= 16 * 1024 * 1024
        {
            cert_indices.push((index, size));
        }
        if index as u64 % config.progress_interval == 0 {
            sink.progress(
                index as u64,
                Some(entry_count as u64),
                "inventorying APK entries",
            )?;
        }
    }
    let manifest_data = if let Some((index, size)) = manifest_index {
        let mut entry = archive.by_index(index)?;
        let mut data = Vec::with_capacity((size as usize).min(config.max_manifest_bytes as usize));
        (&mut entry)
            .take(config.max_manifest_bytes + 1)
            .read_to_end(&mut data)?;
        if data.len() as u64 > config.max_manifest_bytes {
            return Err(PluginError::EntryTooLarge {
                actual: data.len() as u64,
                limit: config.max_manifest_bytes,
            });
        }
        Some(data)
    } else {
        None
    };
    for (index, size) in cert_indices {
        if cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        let mut entry = archive.by_index(index)?;
        let mut bytes = Vec::with_capacity((size as usize).min(16 * 1024 * 1024));
        (&mut entry)
            .take(16 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() <= 16 * 1024 * 1024 {
            certs.extend(scan_der_certificates(&bytes, "jar-signature-v1"));
        }
    }
    let data = manifest_data
        .ok_or_else(|| PluginError::MalformedArchive("AndroidManifest.xml is absent".into()))?;
    let manifest = parse_manifest(&data)?;
    let mut seen_cert = BTreeSet::new();
    certs.retain(|c| seen_cert.insert(c.sha256.clone()));
    let mut stats = ParseStats {
        inputs: 1,
        ..Default::default()
    };
    if !duplicate_names.is_empty() {
        warning(
            sink,
            &mut stats,
            "DUPLICATE_ZIP_ENTRY",
            format!(
                "APK contains {} duplicate entry name(s)",
                duplicate_names.len()
            ),
        )?;
    }
    let cert_values = certs.iter().map(cert_json).collect::<Vec<_>>();
    let mut attrs = Map::new();
    attrs.insert("package_name".into(), json!(manifest.package));
    attrs.insert("version_code".into(), string_opt(&manifest.version_code));
    attrs.insert("version_name".into(), string_opt(&manifest.version_name));
    attrs.insert("compile_sdk".into(), string_opt(&manifest.compile_sdk));
    attrs.insert("min_sdk".into(), string_opt(&manifest.min_sdk));
    attrs.insert("target_sdk".into(), string_opt(&manifest.target_sdk));
    attrs.insert(
        "application_class".into(),
        string_opt(&manifest.application_name),
    );
    attrs.insert("application_label".into(), string_opt(&manifest.label));
    attrs.insert(
        "application_permission".into(),
        string_opt(&manifest.application_permission),
    );
    attrs.insert("debuggable".into(), json!(manifest.debuggable));
    attrs.insert("allow_backup".into(), json!(manifest.allow_backup));
    attrs.insert(
        "uses_cleartext_traffic".into(),
        json!(manifest.uses_cleartext_traffic),
    );
    attrs.insert("test_only".into(), json!(manifest.test_only));
    attrs.insert("entry_count".into(), json!(archive.len()));
    attrs.insert("total_uncompressed_bytes".into(), json!(total_uncompressed));
    attrs.insert("total_compressed_bytes".into(), json!(total_compressed));
    attrs.insert("encrypted_entry_count".into(), json!(encrypted));
    attrs.insert("duplicate_entry_names".into(), json!(duplicate_names));
    attrs.insert("dex_files".into(), json!(dex_files));
    attrs.insert("native_libraries".into(), json!(native_libraries));
    attrs.insert("signing_certificates".into(), json!(cert_values));
    attrs.insert("suspicious_entries".into(), json!(suspicious_entries));
    emit(
        sink,
        &mut stats,
        config,
        artifact(input, "mobile.application_manifest", attrs, "/manifest"),
    )?;
    for (index, p) in manifest.permissions.iter().enumerate() {
        let mut a = Map::new();
        a.insert("package_name".into(), json!(manifest.package));
        a.insert("permission".into(), json!(p.name));
        a.insert("max_sdk".into(), string_opt(&p.max_sdk));
        a.insert("flags".into(), string_opt(&p.flags));
        a.insert(
            "dangerous_or_sensitive".into(),
            json!(DANGEROUS_PERMISSIONS.contains(&p.name.as_str())),
        );
        emit(
            sink,
            &mut stats,
            config,
            artifact(
                input,
                "mobile.application_permission",
                a,
                &format!("/manifest/uses-permission[{index}]"),
            ),
        )?;
    }
    for (index, c) in manifest.components.iter().enumerate() {
        let mut a = Map::new();
        a.insert("package_name".into(), json!(manifest.package));
        a.insert("component_type".into(), json!(c.kind));
        a.insert("component_name".into(), json!(c.name));
        a.insert("exported_declared".into(), json!(c.exported));
        a.insert("enabled_declared".into(), json!(c.enabled));
        a.insert("permission".into(), string_opt(&c.permission));
        a.insert(
            "effective_manifest_permission".into(),
            json!(
                c.permission
                    .as_ref()
                    .or(manifest.application_permission.as_ref())
            ),
        );
        a.insert("process".into(), string_opt(&c.process));
        a.insert("intent_actions".into(), json!(c.actions));
        a.insert("intent_categories".into(), json!(c.categories));
        a.insert("intent_data".into(), json!(c.data));
        emit(
            sink,
            &mut stats,
            config,
            artifact(
                input,
                "mobile.application_component",
                a,
                &format!("/manifest/application/{}[{index}]", c.kind),
            ),
        )?;
    }
    if manifest.debuggable == Some(true) {
        emit(
            sink,
            &mut stats,
            config,
            finding(
                input,
                "ANDROID_DEBUGGABLE",
                "medium",
                "Application is explicitly debuggable",
                json!({"package":manifest.package}),
                "/manifest/application/@debuggable",
            ),
        )?;
    }
    if manifest.test_only == Some(true) {
        emit(
            sink,
            &mut stats,
            config,
            finding(
                input,
                "ANDROID_TEST_ONLY",
                "low",
                "Application is marked testOnly",
                json!({"package":manifest.package}),
                "/manifest/application/@testOnly",
            ),
        )?;
    }
    if manifest.uses_cleartext_traffic == Some(true) {
        emit(
            sink,
            &mut stats,
            config,
            finding(
                input,
                "ANDROID_CLEARTEXT_TRAFFIC",
                "low",
                "Application explicitly permits cleartext network traffic",
                json!({"package":manifest.package}),
                "/manifest/application/@usesCleartextTraffic",
            ),
        )?;
    }
    if manifest.allow_backup == Some(true) {
        emit(
            sink,
            &mut stats,
            config,
            finding(
                input,
                "ANDROID_BACKUP_ALLOWED",
                "info",
                "Application explicitly permits backup",
                json!({"package":manifest.package}),
                "/manifest/application/@allowBackup",
            ),
        )?;
    }
    let dangerous = manifest
        .permissions
        .iter()
        .filter(|p| DANGEROUS_PERMISSIONS.contains(&p.name.as_str()))
        .map(|p| p.name.clone())
        .collect::<Vec<_>>();
    if !dangerous.is_empty() {
        emit(
            sink,
            &mut stats,
            config,
            finding(
                input,
                "ANDROID_SENSITIVE_PERMISSIONS",
                "info",
                "Application requests sensitive Android permissions",
                json!({"permissions":dangerous}),
                "/manifest/uses-permission",
            ),
        )?;
    }
    let exposed = manifest
        .components
        .iter()
        .filter(|c| {
            c.exported == Some(true)
                && c.permission.is_none()
                && manifest.application_permission.is_none()
        })
        .map(|c| json!({"type":c.kind,"name":c.name,"actions":c.actions}))
        .collect::<Vec<_>>();
    if !exposed.is_empty() {
        emit(
            sink,
            &mut stats,
            config,
            finding(
                input,
                "ANDROID_UNPROTECTED_EXPORTED_COMPONENT",
                "low",
                "Review explicitly exported components with no manifest permission",
                json!({"components":exposed,"note":"Exported components can be intentional; runtime authorization and implementation must be reviewed before treating this as exploitable."}),
                "/manifest/application",
            ),
        )?;
    }
    if !suspicious_entries.is_empty() {
        emit(
            sink,
            &mut stats,
            config,
            finding(
                input,
                "ANDROID_UNUSUAL_ARCHIVE_CONTENT",
                "low",
                "APK contains executable or archive content in unusual paths",
                json!({"entries":suspicious_entries}),
                "/zip",
            ),
        )?;
    }
    Ok(stats)
}
fn cert_json(c: &CertificateInfo) -> Value {
    json!({"sha256":c.sha256,"subject":c.subject,"issuer":c.issuer,"serial":c.serial,"signature_scheme":c.signature_scheme})
}
fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}
fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    haystack
        .len()
        .checked_sub(suffix.len())
        .and_then(|start| haystack.as_bytes().get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix.as_bytes()))
}
