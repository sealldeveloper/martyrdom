use std::collections::HashSet;

use serde_json::{Map, Value, json};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    model::{normalize_path, provenance, source_path, stable_id},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientKind {
    Thunderbird,
    AppleMail,
    Outlook,
}

impl ClientKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Thunderbird => "Mozilla Thunderbird",
            Self::AppleMail => "Apple Mail",
            Self::Outlook => "Microsoft Outlook",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            Self::Thunderbird => "thunderbird",
            Self::AppleMail => "apple-mail",
            Self::Outlook => "outlook",
        }
    }
}

#[derive(Debug, Clone)]
pub struct MailContext {
    pub client: ClientKind,
    pub client_id: String,
    pub profile_id: String,
    pub profile_name: String,
    pub profile_path: String,
    pub account_hint: Option<String>,
    pub folder_hint: Option<String>,
}

impl MailContext {
    pub fn infer(input: &InputMessage, client: ClientKind) -> Self {
        let source = source_path(input);
        let (profile_path, profile_name) = profile_parts(&source, client);
        let client_id = stable_id("email-client", &[client.key(), &profile_path]);
        let profile_id = stable_id("email-profile", &[client.key(), &profile_path]);
        let (account_hint, folder_hint) = path_hints(&source, client);
        Self {
            client,
            client_id,
            profile_id,
            profile_name,
            profile_path,
            account_hint,
            folder_hint,
        }
    }

    pub fn account_id(&self, key: &str) -> String {
        stable_id("email-account", &[&self.profile_id, key])
    }
    pub fn folder_id(&self, key: &str) -> String {
        stable_id("email-folder", &[&self.profile_id, key])
    }
    pub fn identity_id(address: &str) -> String {
        stable_id(
            "email-identity",
            &[address.trim().to_ascii_lowercase().as_str()],
        )
    }
}

fn profile_parts(source: &str, client: ClientKind) -> (String, String) {
    let source = normalize_path(source);
    let components = source
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    match client {
        ClientKind::Thunderbird => {
            if let Some(index) = components
                .iter()
                .position(|part| part.eq_ignore_ascii_case("Profiles"))
            {
                if let Some(name) = components.get(index + 1) {
                    return (
                        format!("/{}/{}", components[..=index].join("/"), name),
                        (*name).to_owned(),
                    );
                }
            }
            for marker in [".thunderbird", ".mozilla-thunderbird"] {
                if let Some(index) = components
                    .iter()
                    .position(|part| part.eq_ignore_ascii_case(marker))
                {
                    if let Some(name) = components.get(index + 1) {
                        return (
                            format!("/{}/{}", components[..=index].join("/"), name),
                            (*name).to_owned(),
                        );
                    }
                }
            }
        }
        ClientKind::AppleMail => {
            if let Some(index) = components
                .iter()
                .position(|part| part.eq_ignore_ascii_case("Library"))
            {
                if components
                    .get(index + 1)
                    .is_some_and(|part| part.eq_ignore_ascii_case("Mail"))
                {
                    let user = index
                        .checked_sub(1)
                        .and_then(|i| components.get(i))
                        .copied()
                        .unwrap_or("unknown");
                    return (
                        format!("/{}/Library/Mail", components[..index].join("/")),
                        user.to_owned(),
                    );
                }
            }
        }
        ClientKind::Outlook => {
            if let Some(index) = components
                .iter()
                .position(|part| part.eq_ignore_ascii_case("Outlook"))
            {
                let user = components
                    .iter()
                    .position(|part| part.eq_ignore_ascii_case("Users"))
                    .and_then(|i| components.get(i + 1))
                    .copied()
                    .unwrap_or("unknown");
                return (
                    format!("/{}/Outlook", components[..index].join("/")),
                    user.to_owned(),
                );
            }
        }
    }
    let parent = source
        .rsplit_once('/')
        .map(|(parent, _)| parent)
        .unwrap_or("/");
    let name = parent
        .rsplit('/')
        .next()
        .filter(|value| !value.is_empty())
        .unwrap_or("unknown");
    (parent.to_owned(), name.to_owned())
}

fn path_hints(source: &str, client: ClientKind) -> (Option<String>, Option<String>) {
    let source = normalize_path(source);
    let parts = source.split('/').collect::<Vec<_>>();
    if client == ClientKind::Thunderbird {
        for marker in ["ImapMail", "Mail"] {
            if let Some(index) = parts
                .iter()
                .position(|part| part.eq_ignore_ascii_case(marker))
            {
                let account = parts
                    .get(index + 1)
                    .filter(|part| !part.is_empty())
                    .map(|part| (*part).to_owned());
                let folder = (index + 2 < parts.len())
                    .then(|| parts[index + 2..].join("/"))
                    .filter(|value| !value.is_empty());
                return (account, folder);
            }
        }
    }
    if client == ClientKind::AppleMail {
        if let Some(index) = parts
            .iter()
            .position(|part| part.starts_with('V') && part[1..].chars().all(|c| c.is_ascii_digit()))
        {
            let account = parts
                .get(index + 1)
                .filter(|part| !part.is_empty() && !part.eq_ignore_ascii_case("MailData"))
                .map(|part| (*part).to_owned());
            let folder = parts
                .iter()
                .position(|part| part.eq_ignore_ascii_case("Messages"))
                .and_then(|message_index| {
                    (message_index > index + 1).then(|| parts[index + 1..message_index].join("/"))
                });
            return (account, folder);
        }
    }
    (None, source.rsplit('/').nth(1).map(ToOwned::to_owned))
}

pub struct Emitter<'a> {
    input: &'a InputMessage,
    pub config: ParseConfig,
    sink: &'a mut dyn ArtifactSink,
    pub stats: &'a mut ParseStats,
    emitted_entities: HashSet<String>,
    emitted_relationships: HashSet<String>,
}

impl<'a> Emitter<'a> {
    pub fn new(
        input: &'a InputMessage,
        config: ParseConfig,
        sink: &'a mut dyn ArtifactSink,
        stats: &'a mut ParseStats,
    ) -> Self {
        Self {
            input,
            config,
            sink,
            stats,
            emitted_entities: HashSet::new(),
            emitted_relationships: HashSet::new(),
        }
    }

    pub fn warning(&mut self, code: &str, message: impl Into<String>) -> Result<(), PluginError> {
        self.sink.warning(crate::Warning {
            code: code.into(),
            message: message.into(),
        })?;
        self.stats.warnings += 1;
        Ok(())
    }

    pub fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.sink.progress(completed, total, message)
    }

    pub fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        if self.stats.artifacts >= self.config.max_artifacts {
            return Err(PluginError::ArtifactLimit(self.config.max_artifacts));
        }
        let artifact_type = artifact.artifact_type.clone();
        self.sink.artifact(artifact)?;
        self.stats.record(&artifact_type);
        Ok(())
    }

    pub fn base_context(&mut self, context: &MailContext, format: &str) -> Result<(), PluginError> {
        if self.emitted_entities.insert(context.client_id.clone()) {
            let mut attributes = base_attributes(context);
            attributes.insert("entity_id".into(), json!(context.client_id));
            attributes.insert("client_name".into(), json!(context.client.name()));
            attributes.insert("client_key".into(), json!(context.client.key()));
            self.artifact(Artifact {
                artifact_type: "email.client".into(),
                category: "communications".into(),
                timestamp: None,
                attributes,
                provenance: provenance(self.input, format, "client"),
                sensitivity: "private".into(),
            })?;
        }
        if self.emitted_entities.insert(context.profile_id.clone()) {
            let mut attributes = base_attributes(context);
            attributes.insert("entity_id".into(), json!(context.profile_id));
            attributes.insert("profile_name".into(), json!(context.profile_name));
            attributes.insert("profile_path".into(), json!(context.profile_path));
            self.artifact(Artifact {
                artifact_type: "email.profile".into(),
                category: "communications".into(),
                timestamp: None,
                attributes,
                provenance: provenance(self.input, format, "profile"),
                sensitivity: "private".into(),
            })?;
            self.relationship(
                context,
                "client_has_profile",
                &context.client_id,
                &context.profile_id,
                format,
                "client-profile",
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn account(
        &mut self,
        context: &MailContext,
        account_key: &str,
        display_name: Option<&str>,
        addresses: &[String],
        server: Option<&str>,
        format: &str,
        locator: &str,
    ) -> Result<String, PluginError> {
        self.account_with_preferences(
            context,
            account_key,
            display_name,
            addresses,
            server,
            None,
            format,
            locator,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn account_with_preferences(
        &mut self,
        context: &MailContext,
        account_key: &str,
        display_name: Option<&str>,
        addresses: &[String],
        server: Option<&str>,
        preferences: Option<Map<String, Value>>,
        format: &str,
        locator: &str,
    ) -> Result<String, PluginError> {
        let account_id = context.account_id(account_key);
        if self.emitted_entities.insert(account_id.clone()) {
            let mut attributes = base_attributes(context);
            attributes.insert("entity_id".into(), json!(account_id));
            attributes.insert("account_key".into(), json!(account_key));
            attributes.insert("display_name".into(), json!(display_name));
            attributes.insert("email_addresses".into(), json!(addresses));
            attributes.insert("server_hostname".into(), json!(server));
            if let Some(preferences) = preferences {
                if !preferences.is_empty() {
                    attributes.insert("preferences".into(), Value::Object(preferences));
                }
            }
            self.artifact(Artifact {
                artifact_type: "email.account".into(),
                category: "communications".into(),
                timestamp: None,
                attributes,
                provenance: provenance(self.input, format, locator),
                sensitivity: "private".into(),
            })?;
            self.relationship(
                context,
                "profile_has_account",
                &context.profile_id,
                &account_id,
                format,
                locator,
            )?;
        }
        for address in addresses {
            self.identity(
                context,
                Some(&account_id),
                address,
                display_name,
                format,
                locator,
            )?;
        }
        Ok(account_id)
    }

    pub fn identity(
        &mut self,
        context: &MailContext,
        account_id: Option<&str>,
        address: &str,
        display_name: Option<&str>,
        format: &str,
        locator: &str,
    ) -> Result<String, PluginError> {
        let normalized = address.trim().to_ascii_lowercase();
        if !looks_like_email(&normalized) {
            return Ok(String::new());
        }
        let identity_id = MailContext::identity_id(&normalized);
        if self.emitted_entities.insert(identity_id.clone()) {
            let mut attributes = base_attributes(context);
            attributes.insert("entity_id".into(), json!(identity_id));
            attributes.insert("address".into(), json!(address.trim()));
            attributes.insert("address_normalized".into(), json!(normalized));
            attributes.insert("display_name".into(), json!(display_name));
            self.artifact(Artifact {
                artifact_type: "email.identity".into(),
                category: "communications".into(),
                timestamp: None,
                attributes,
                provenance: provenance(self.input, format, locator),
                sensitivity: "private".into(),
            })?;
        }
        if let Some(account_id) = account_id {
            self.relationship(
                context,
                "account_has_identity",
                account_id,
                &identity_id,
                format,
                locator,
            )?;
        }
        Ok(identity_id)
    }

    pub fn folder(
        &mut self,
        context: &MailContext,
        account_id: Option<&str>,
        folder_key: &str,
        display_name: Option<&str>,
        format: &str,
        locator: &str,
    ) -> Result<String, PluginError> {
        let folder_id = context.folder_id(folder_key);
        if self.emitted_entities.insert(folder_id.clone()) {
            let mut attributes = base_attributes(context);
            attributes.insert("entity_id".into(), json!(folder_id));
            attributes.insert("folder_key".into(), json!(folder_key));
            attributes.insert("folder_name".into(), json!(display_name));
            self.artifact(Artifact {
                artifact_type: "email.folder".into(),
                category: "communications".into(),
                timestamp: None,
                attributes,
                provenance: provenance(self.input, format, locator),
                sensitivity: "private".into(),
            })?;
            let parent = account_id.unwrap_or(&context.profile_id);
            self.relationship(
                context,
                if account_id.is_some() {
                    "account_has_folder"
                } else {
                    "profile_has_folder"
                },
                parent,
                &folder_id,
                format,
                locator,
            )?;
        }
        Ok(folder_id)
    }

    pub fn relationship(
        &mut self,
        context: &MailContext,
        relation: &str,
        source_id: &str,
        target_id: &str,
        format: &str,
        locator: &str,
    ) -> Result<(), PluginError> {
        let relationship_id = stable_id(
            "email-relationship",
            &[
                relation,
                source_id,
                target_id,
                &source_path(self.input),
                locator,
            ],
        );
        if !self.emitted_relationships.insert(relationship_id.clone()) {
            return Ok(());
        }
        let mut attributes = base_attributes(context);
        attributes.insert("entity_id".into(), json!(relationship_id));
        attributes.insert("relation".into(), json!(relation));
        attributes.insert("source_entity_id".into(), json!(source_id));
        attributes.insert("target_entity_id".into(), json!(target_id));
        self.artifact(Artifact {
            artifact_type: "email.relationship".into(),
            category: "communications".into(),
            timestamp: None,
            attributes,
            provenance: provenance(self.input, format, locator),
            sensitivity: "private".into(),
        })
    }

    pub fn input(&self) -> &InputMessage {
        self.input
    }
}

pub fn base_attributes(context: &MailContext) -> Map<String, Value> {
    Map::from_iter([
        ("schema_version".into(), json!("1.0.0")),
        ("client_id".into(), json!(context.client_id)),
        ("client_name".into(), json!(context.client.name())),
        ("profile_id".into(), json!(context.profile_id)),
        ("profile_name".into(), json!(context.profile_name)),
        ("profile_path".into(), json!(context.profile_path)),
    ])
}

pub fn looks_like_email(value: &str) -> bool {
    let value = value.trim();
    let Some((local, domain)) = value.rsplit_once('@') else {
        return false;
    };
    !local.is_empty()
        && domain.contains('.')
        && !value.chars().any(char::is_whitespace)
        && value.len() <= 320
}
