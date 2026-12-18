//! Offline bounded INI parser for AWS CLI `~/.aws/credentials` and `~/.aws/config`.

use crate::{
    Artifact, ArtifactSink, InputMessage, MAX_AWS_BYTES, MAX_ENTRIES_PER_FILE, ParseStats,
    PluginError, RecoveryConfig, check, decode_text, make_provenance, read_bounded, sha256_hex,
};
use serde_json::{Map, Value, json};
use std::sync::atomic::AtomicBool;
use zeroize::Zeroizing;

const MAX_LINE_BYTES: usize = (isize::MAX - 1) as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AwsFileKind {
    Credentials,
    Config,
}

impl AwsFileKind {
    fn source_store(self) -> &'static str {
        match self {
            Self::Credentials => "aws_credentials_ini",
            Self::Config => "aws_config_ini",
        }
    }

    fn operation(self) -> &'static str {
        match self {
            Self::Credentials => "offline AWS CLI credentials INI recovery",
            Self::Config => "offline AWS CLI config INI recovery",
        }
    }
}

struct AwsSection {
    raw_header: String,
    section_type: String,
    profile_name: String,
    region: Option<String>,
    output: Option<String>,
    role_arn: Option<String>,
    source_profile: Option<String>,
    credential_source: Option<String>,
    credential_process: Option<String>,
    web_identity_token_file: Option<String>,
    mfa_serial: Option<String>,
    sso_session: Option<String>,
    sso_start_url: Option<String>,
    sso_region: Option<String>,
    sso_account_id: Option<String>,
    sso_role_name: Option<String>,
    endpoint_url: Option<String>,
    aws_access_key_id: Option<String>,
    aws_secret_access_key: Option<Zeroizing<String>>,
    aws_session_token: Option<Zeroizing<String>>,
    aws_security_token: Option<Zeroizing<String>>,
}

impl AwsSection {
    fn new(raw_header: &str, file_kind: AwsFileKind) -> Self {
        let trimmed = raw_header.trim();
        let (section_type, profile_name) = match file_kind {
            AwsFileKind::Credentials => ("profile".to_owned(), trimmed.to_owned()),
            AwsFileKind::Config => {
                if let Some(rest) = trimmed.strip_prefix("profile ") {
                    ("profile".to_owned(), rest.trim().to_owned())
                } else if let Some(rest) = trimmed.strip_prefix("sso-session ") {
                    ("sso_session".to_owned(), rest.trim().to_owned())
                } else if let Some(rest) = trimmed.strip_prefix("services ") {
                    ("services".to_owned(), rest.trim().to_owned())
                } else {
                    ("profile".to_owned(), trimmed.to_owned())
                }
            }
        };

        Self {
            raw_header: trimmed.to_owned(),
            section_type,
            profile_name,
            region: None,
            output: None,
            role_arn: None,
            source_profile: None,
            credential_source: None,
            credential_process: None,
            web_identity_token_file: None,
            mfa_serial: None,
            sso_session: None,
            sso_start_url: None,
            sso_region: None,
            sso_account_id: None,
            sso_role_name: None,
            endpoint_url: None,
            aws_access_key_id: None,
            aws_secret_access_key: None,
            aws_session_token: None,
            aws_security_token: None,
        }
    }

    fn has_any_field(&self) -> bool {
        self.region.is_some()
            || self.output.is_some()
            || self.role_arn.is_some()
            || self.source_profile.is_some()
            || self.credential_source.is_some()
            || self.credential_process.is_some()
            || self.web_identity_token_file.is_some()
            || self.mfa_serial.is_some()
            || self.sso_session.is_some()
            || self.sso_start_url.is_some()
            || self.sso_region.is_some()
            || self.sso_account_id.is_some()
            || self.sso_role_name.is_some()
            || self.endpoint_url.is_some()
            || self.aws_access_key_id.is_some()
            || self.aws_secret_access_key.is_some()
            || self.aws_session_token.is_some()
            || self.aws_security_token.is_some()
    }
}

pub fn recover_aws_file(
    input: &InputMessage,
    source: &str,
    kind: AwsFileKind,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(cancelled)?;
    let limit = config.effective_file_limit(MAX_AWS_BYTES);
    let raw = Zeroizing::new(read_bounded(&input.staged_path, limit)?);
    let bytes_read = raw.len() as u64;
    let sha256 = sha256_hex(&raw);

    let text = decode_text(&raw)?;
    let sections = parse_aws_ini(&text, kind, cancelled)?;

    let mut stats = ParseStats {
        bytes_read,
        ..Default::default()
    };

    for section in sections {
        check(cancelled)?;
        if !section.has_any_field() {
            continue;
        }
        let mut attrs = Map::new();
        attrs.insert("app".into(), json!("aws_cli"));
        let credential_kind = match (kind, section.section_type.as_str()) {
            (AwsFileKind::Credentials, _) => "aws_credentials_profile",
            (AwsFileKind::Config, "sso_session") => "aws_sso_session",
            (AwsFileKind::Config, "services") => "aws_services_profile",
            (AwsFileKind::Config, _) => "aws_config_profile",
        };
        attrs.insert("credential_kind".into(), json!(credential_kind));
        attrs.insert("source_store".into(), json!(kind.source_store()));
        attrs.insert("profile_name".into(), json!(section.profile_name));
        attrs.insert("section_header".into(), json!(section.raw_header));

        insert_opt(&mut attrs, "region", &section.region);
        insert_opt(&mut attrs, "output", &section.output);
        insert_opt(&mut attrs, "role_arn", &section.role_arn);
        insert_opt(&mut attrs, "source_profile", &section.source_profile);
        insert_opt(&mut attrs, "credential_source", &section.credential_source);
        insert_opt(&mut attrs, "credential_process", &section.credential_process);
        insert_opt(
            &mut attrs,
            "web_identity_token_file",
            &section.web_identity_token_file,
        );
        insert_opt(&mut attrs, "mfa_serial", &section.mfa_serial);
        insert_opt(&mut attrs, "sso_session", &section.sso_session);
        insert_opt(&mut attrs, "sso_start_url", &section.sso_start_url);
        insert_opt(&mut attrs, "sso_region", &section.sso_region);
        insert_opt(&mut attrs, "sso_account_id", &section.sso_account_id);
        insert_opt(&mut attrs, "sso_role_name", &section.sso_role_name);
        insert_opt(&mut attrs, "endpoint_url", &section.endpoint_url);
        insert_opt(&mut attrs, "aws_access_key_id", &section.aws_access_key_id);

        let mut secret_fields: Vec<&'static str> = Vec::new();
        if let Some(ref sak) = section.aws_secret_access_key {
            attrs.insert("aws_secret_access_key".into(), json!(sak.as_str()));
            secret_fields.push("aws_secret_access_key");
        }
        if let Some(ref st) = section.aws_session_token {
            attrs.insert("aws_session_token".into(), json!(st.as_str()));
            secret_fields.push("aws_session_token");
        }
        if let Some(ref sec_tok) = section.aws_security_token {
            attrs.insert("aws_security_token".into(), json!(sec_tok.as_str()));
            secret_fields.push("aws_security_token");
        }

        let sensitivity = if secret_fields.is_empty() {
            attrs.insert("decryption_state".into(), json!("no_password"));
            "private"
        } else {
            attrs.insert("decryption_state".into(), json!("plaintext"));
            attrs.insert("secret_fields".into(), json!(secret_fields));
            stats.recovered += 1;
            "secret"
        };
        attrs.insert("decryption_authenticated".into(), json!(false));

        sink.artifact(Artifact {
            artifact_type: "app.credential".into(),
            category: "credential-access".into(),
            timestamp: None,
            attributes: attrs,
            provenance: make_provenance(source, &input.input_id, kind.operation(), &sha256),
            sensitivity: sensitivity.into(),
        })?;
        stats.artifacts += 1;
    }

    sink.progress(bytes_read, Some(bytes_read), "AWS CLI file recovery complete")?;
    Ok(stats)
}

fn parse_aws_ini(
    text: &str,
    kind: AwsFileKind,
    cancelled: &AtomicBool,
) -> Result<Vec<AwsSection>, PluginError> {
    let mut sections: Vec<AwsSection> = Vec::new();
    let mut current: Option<AwsSection> = None;

    for raw_line in text.lines() {
        check(cancelled)?;
        if raw_line.len() > MAX_LINE_BYTES {
            return Err(PluginError::Malformed);
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if let Some(prev) = current.take() {
                sections.push(prev);
            }
            if sections.len() >= MAX_ENTRIES_PER_FILE {
                return Err(PluginError::EntryLimit);
            }
            let header = &trimmed[1..trimmed.len() - 1];
            if header.trim().is_empty() {
                continue;
            }
            current = Some(AwsSection::new(header, kind));
            continue;
        }

        // Ignore indented sub-property lines (e.g. nested `s3 =\n  max_concurrent_requests = 20`).
        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
            continue;
        }

        let Some(section) = current.as_mut() else {
            continue;
        };
        let Some((raw_k, raw_v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = raw_k.trim().to_ascii_lowercase();
        let val = raw_v.trim();
        if val.is_empty() {
            continue;
        }

        match key.as_str() {
            "region" => section.region = Some(val.to_owned()),
            "output" => section.output = Some(val.to_owned()),
            "role_arn" => section.role_arn = Some(val.to_owned()),
            "source_profile" => section.source_profile = Some(val.to_owned()),
            "credential_source" => section.credential_source = Some(val.to_owned()),
            "credential_process" => section.credential_process = Some(val.to_owned()),
            "web_identity_token_file" => section.web_identity_token_file = Some(val.to_owned()),
            "mfa_serial" => section.mfa_serial = Some(val.to_owned()),
            "sso_session" => section.sso_session = Some(val.to_owned()),
            "sso_start_url" => section.sso_start_url = Some(val.to_owned()),
            "sso_region" => section.sso_region = Some(val.to_owned()),
            "sso_account_id" => section.sso_account_id = Some(val.to_owned()),
            "sso_role_name" => section.sso_role_name = Some(val.to_owned()),
            "endpoint_url" => section.endpoint_url = Some(val.to_owned()),
            "aws_access_key_id" => section.aws_access_key_id = Some(val.to_owned()),
            "aws_secret_access_key" => {
                section.aws_secret_access_key = Some(Zeroizing::new(val.to_owned()))
            }
            "aws_session_token" => {
                section.aws_session_token = Some(Zeroizing::new(val.to_owned()))
            }
            "aws_security_token" => {
                section.aws_security_token = Some(Zeroizing::new(val.to_owned()))
            }
            _ => {}
        }
    }

    if let Some(last) = current {
        sections.push(last);
    }
    Ok(sections)
}

fn insert_opt(attrs: &mut Map<String, Value>, key: &str, val: &Option<String>) {
    if let Some(s) = val {
        attrs.insert(key.into(), json!(s));
    }
}
