//! Storage-neutral operating-system account contracts for Martyrdom.
//!
//! The crate models the first-class account, realm, host, attribute, association,
//! and provenance concepts used by Autopsy without depending on a database or web
//! framework. Opaque cursors are owned by a store implementation and must never be
//! decoded or synthesized by callers.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, fmt};
use thiserror::Error;

pub const DEFAULT_PAGE_LIMIT: u16 = 50;
pub const MAX_PAGE_LIMIT: u16 = 250;
pub const MAX_CURSOR_BYTES: usize = 2_048;
pub const MAX_SEARCH_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OpaqueCursor(String);

impl OpaqueCursor {
    pub fn new(value: impl Into<String>) -> Result<Self, ValidationError> {
        let value = value.into();
        if value.is_empty() || value.len() > MAX_CURSOR_BYTES || value.chars().any(char::is_control)
        {
            return Err(ValidationError::InvalidCursor);
        }
        Ok(Self(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CursorPage<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<OpaqueCursor>,
    pub previous_cursor: Option<OpaqueCursor>,
    pub total: Option<u64>,
    /// Store-defined snapshot/watermark to explain whether pages share one view.
    pub as_of: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountQuery {
    pub search: String,
    pub realm_id: Option<String>,
    pub host_id: Option<String>,
    pub cursor: Option<OpaqueCursor>,
    pub limit: u16,
}

impl Default for AccountQuery {
    fn default() -> Self {
        Self {
            search: String::new(),
            realm_id: None,
            host_id: None,
            cursor: None,
            limit: DEFAULT_PAGE_LIMIT,
        }
    }
}

impl AccountQuery {
    pub fn normalized(mut self) -> Result<Self, ValidationError> {
        self.search = self.search.trim().to_owned();
        if self.search.len() > MAX_SEARCH_BYTES || self.search.chars().any(char::is_control) {
            return Err(ValidationError::InvalidSearch);
        }
        self.realm_id = normalize_optional(self.realm_id);
        self.host_id = normalize_optional(self.host_id);
        self.limit = self.limit.clamp(1, MAX_PAGE_LIMIT);
        Ok(self)
    }
}

fn normalize_optional(value: Option<String>) -> Option<String> {
    value.and_then(|value| {
        let value = value.trim();
        (!value.is_empty()).then(|| value.to_owned())
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccountType {
    User,
    Service,
    Group,
    System,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AccountStatus {
    Active,
    Disabled,
    Locked,
    Expired,
    Deleted,
    Merged,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IdentifierKind {
    Sid,
    Uid,
    Gid,
    Uuid,
    Login,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountIdentifier {
    pub kind: IdentifierKind,
    pub value: String,
    pub primary: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RealmScope {
    Local,
    Domain,
    Global,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScopeConfidence {
    Certain,
    Likely,
    Inferred,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostRef {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Realm {
    pub id: String,
    pub names: Vec<String>,
    pub address: Option<String>,
    pub scope: RealmScope,
    pub scope_confidence: ScopeConfidence,
    pub scope_host: Option<HostRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataSourceRef {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstanceType {
    Launched,
    Referenced,
    AccessedData,
    LoggedIn,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountInstance {
    pub id: String,
    pub instance_type: InstanceType,
    pub host: HostRef,
    pub data_source: DataSourceRef,
    pub provenance: ExactProvenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSummary {
    pub id: String,
    pub object_id: Option<u64>,
    pub login_name: Option<String>,
    pub full_name: Option<String>,
    pub account_type: AccountType,
    pub status: AccountStatus,
    pub primary_identifier: Option<AccountIdentifier>,
    pub realm: Realm,
    pub hosts: Vec<HostRef>,
    pub attribute_count: u64,
    pub file_count: u64,
    pub artifact_count: u64,
}

impl AccountSummary {
    pub fn display_name(&self) -> &str {
        self.login_name
            .as_deref()
            .or(self.full_name.as_deref())
            .or_else(|| {
                self.primary_identifier
                    .as_ref()
                    .map(|value| value.value.as_str())
            })
            .unwrap_or("Unnamed account")
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        require_id("account.id", &self.id)?;
        self.realm.validate()?;
        if self.login_name.as_deref().is_none_or(str::is_empty)
            && self
                .primary_identifier
                .as_ref()
                .is_none_or(|identifier| identifier.value.is_empty())
        {
            return Err(ValidationError::MissingIdentity);
        }
        for host in &self.hosts {
            host.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountDetails {
    pub summary: AccountSummary,
    pub identifiers: Vec<AccountIdentifier>,
    /// Unix epoch seconds; callers retain the raw integer and choose a display timezone.
    pub created_at: Option<i64>,
    pub instances: Vec<AccountInstance>,
    pub provenance: Vec<ExactProvenance>,
}

impl AccountDetails {
    pub fn validate(&self) -> Result<(), ValidationError> {
        self.summary.validate()?;
        if self.identifiers.iter().any(|value| value.value.is_empty()) {
            return Err(ValidationError::EmptyField("identifiers.value"));
        }
        for instance in &self.instances {
            require_id("instance.id", &instance.id)?;
            instance.host.validate()?;
            instance.data_source.validate()?;
            instance.provenance.validate()?;
        }
        if self.provenance.is_empty() {
            return Err(ValidationError::MissingProvenance);
        }
        for provenance in &self.provenance {
            provenance.validate()?;
        }
        Ok(())
    }
}

impl Realm {
    pub fn validate(&self) -> Result<(), ValidationError> {
        require_id("realm.id", &self.id)?;
        if self.names.iter().all(String::is_empty)
            && self.address.as_deref().is_none_or(str::is_empty)
        {
            return Err(ValidationError::EmptyField("realm.name-or-address"));
        }
        if let Some(host) = &self.scope_host {
            host.validate()?;
        }
        Ok(())
    }
}

impl HostRef {
    pub fn validate(&self) -> Result<(), ValidationError> {
        require_id("host.id", &self.id)?;
        require_id("host.name", &self.name)
    }
}

impl DataSourceRef {
    pub fn validate(&self) -> Result<(), ValidationError> {
        require_id("dataSource.id", &self.id)?;
        require_id("dataSource.name", &self.name)
    }
}

fn require_id(field: &'static str, value: &str) -> Result<(), ValidationError> {
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(ValidationError::EmptyField(field));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum AttributeValue {
    Text(String),
    Signed(i64),
    Unsigned(u64),
    Float(f64),
    Boolean(bool),
    DateTime(i64),
    Bytes {
        length: u64,
        preview_hex: Option<String>,
    },
}

impl fmt::Display for AttributeValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(value) => formatter.write_str(value),
            Self::Signed(value) => write!(formatter, "{value}"),
            Self::Unsigned(value) => write!(formatter, "{value}"),
            Self::Float(value) => write!(formatter, "{value}"),
            Self::Boolean(value) => write!(formatter, "{value}"),
            Self::DateTime(value) => write!(formatter, "{value}"),
            Self::Bytes {
                length,
                preview_hex,
            } => match preview_hex {
                Some(preview) => write!(formatter, "{length} bytes · {preview}"),
                None => write!(formatter, "{length} bytes"),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountAttribute {
    pub id: String,
    pub name: String,
    pub value: AttributeValue,
    pub host: Option<HostRef>,
    pub data_source: Option<DataSourceRef>,
    pub provenance: ExactProvenance,
}

impl AccountAttribute {
    pub fn validate(&self) -> Result<(), ValidationError> {
        require_id("attribute.id", &self.id)?;
        require_id("attribute.name", &self.name)?;
        if let Some(host) = &self.host {
            host.validate()?;
        }
        if let Some(source) = &self.data_source {
            source.validate()?;
        }
        self.provenance.validate()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AssociationKind {
    File,
    Artifact,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssociatedObject {
    pub id: String,
    pub kind: AssociationKind,
    pub label: String,
    pub object_type: String,
    pub path: Option<String>,
    pub observed_at: Option<i64>,
    pub host: Option<HostRef>,
    pub data_source: DataSourceRef,
    pub provenance: ExactProvenance,
}

impl AssociatedObject {
    pub fn validate(&self) -> Result<(), ValidationError> {
        require_id("association.id", &self.id)?;
        require_id("association.label", &self.label)?;
        require_id("association.objectType", &self.object_type)?;
        self.data_source.validate()?;
        if let Some(host) = &self.host {
            host.validate()?;
        }
        self.provenance.validate()
    }
}

/// Semantic class for a credential value. The original artifact field name is
/// retained separately so future worker schemas remain lossless.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CredentialSecretKind {
    Password,
    PasswordHint,
    NtHash,
    LmHash,
    CachedCredential,
    SecurityAnswer,
    DpapiKey,
    Secret,
    Other,
}

/// An explicitly sensitive JSON value. Serialization is intentionally lossless
/// for the selected-account credential endpoint, while Debug is always redacted
/// so an error or tracing statement cannot disclose the value.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CredentialSecretValue(Value);

impl CredentialSecretValue {
    pub fn new(value: Value) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &Value {
        &self.0
    }
}

impl fmt::Debug for CredentialSecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted credential secret>")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialSecretDescriptor {
    pub name: String,
    pub kind: CredentialSecretKind,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialSecretField {
    pub name: String,
    pub kind: CredentialSecretKind,
    pub value: CredentialSecretValue,
}

/// Bounded list-row contract. It declares which fields can be explicitly
/// revealed, but never contains their values.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountCredentialSummary {
    pub id: String,
    pub credential_kind: String,
    pub account_id: String,
    pub sid: Option<String>,
    pub username: Option<String>,
    pub sensitivity: String,
    pub metadata: BTreeMap<String, Value>,
    pub secret_fields: Vec<CredentialSecretDescriptor>,
    pub observed_at: Option<i64>,
    pub data_source: DataSourceRef,
    pub provenance: ExactProvenance,
}

/// A single credential returned only after an exact scoped reveal read.
/// `metadata` is a conservative allowlist of non-secret fields; every other
/// artifact attribute is placed in `secrets` and redacted from Debug output.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountCredential {
    pub id: String,
    pub credential_kind: String,
    pub account_id: String,
    pub sid: Option<String>,
    pub username: Option<String>,
    pub sensitivity: String,
    pub metadata: BTreeMap<String, Value>,
    pub secrets: Vec<CredentialSecretField>,
    pub observed_at: Option<i64>,
    pub data_source: DataSourceRef,
    pub provenance: ExactProvenance,
}

impl fmt::Debug for CredentialSecretField {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialSecretField")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("value", &"<redacted credential secret>")
            .finish()
    }
}

impl fmt::Debug for AccountCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccountCredential")
            .field("id", &self.id)
            .field("credential_kind", &self.credential_kind)
            .field("account_id", &self.account_id)
            .field("sid", &self.sid)
            .field("username", &self.username)
            .field("sensitivity", &self.sensitivity)
            .field("metadata", &self.metadata)
            .field("secrets", &self.secrets)
            .field("observed_at", &self.observed_at)
            .field("data_source", &self.data_source)
            .field("provenance", &self.provenance)
            .finish()
    }
}

impl AccountCredentialSummary {
    pub fn validate(&self) -> Result<(), ValidationError> {
        require_id("credential.id", &self.id)?;
        require_id("credential.credentialKind", &self.credential_kind)?;
        require_id("credential.accountId", &self.account_id)?;
        require_id("credential.sensitivity", &self.sensitivity)?;
        self.data_source.validate()?;
        self.provenance.validate()?;
        if self
            .secret_fields
            .iter()
            .any(|secret| secret.name.is_empty())
        {
            return Err(ValidationError::EmptyField("credential.secretFields.name"));
        }
        Ok(())
    }
}

impl AccountCredential {
    pub fn validate(&self) -> Result<(), ValidationError> {
        require_id("credential.id", &self.id)?;
        require_id("credential.credentialKind", &self.credential_kind)?;
        require_id("credential.accountId", &self.account_id)?;
        require_id("credential.sensitivity", &self.sensitivity)?;
        self.data_source.validate()?;
        self.provenance.validate()?;
        if self.secrets.iter().any(|secret| secret.name.is_empty()) {
            return Err(ValidationError::EmptyField("credential.secrets.name"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProvenanceSourceKind {
    File,
    Artifact,
    Registry,
    Database,
    Json,
    Module,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum SourceLocator {
    FileOffset {
        offset: u64,
        length: Option<u64>,
    },
    SqlRow {
        database_path: String,
        table: String,
        row_id: String,
    },
    Registry {
        hive_path: String,
        key_path: String,
        value_name: Option<String>,
    },
    Json {
        source_path: String,
        pointer: String,
    },
    Artifact {
        artifact_id: String,
        attribute: Option<String>,
    },
    Other {
        description: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExactProvenance {
    pub source_object_id: Option<u64>,
    pub source_kind: ProvenanceSourceKind,
    pub source_name: String,
    pub source_path: Option<String>,
    pub module_id: String,
    pub module_version: Option<String>,
    pub locator: SourceLocator,
    pub observed_at: Option<i64>,
}

impl ExactProvenance {
    pub fn validate(&self) -> Result<(), ValidationError> {
        require_id("provenance.sourceName", &self.source_name)?;
        require_id("provenance.moduleId", &self.module_id)?;
        let complete = match &self.locator {
            SourceLocator::FileOffset { .. } => true,
            SourceLocator::SqlRow {
                database_path,
                table,
                row_id,
            } => !database_path.is_empty() && !table.is_empty() && !row_id.is_empty(),
            SourceLocator::Registry {
                hive_path,
                key_path,
                ..
            } => !hive_path.is_empty() && !key_path.is_empty(),
            SourceLocator::Json {
                source_path,
                pointer,
            } => !source_path.is_empty() && !pointer.is_empty(),
            SourceLocator::Artifact { artifact_id, .. } => !artifact_id.is_empty(),
            SourceLocator::Other { description } => !description.is_empty(),
        };
        complete
            .then_some(())
            .ok_or(ValidationError::MissingProvenance)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssociationQuery {
    pub account_id: String,
    pub kind: Option<AssociationKind>,
    pub cursor: Option<OpaqueCursor>,
    pub limit: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttributeQuery {
    pub account_id: String,
    pub cursor: Option<OpaqueCursor>,
    pub limit: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialQuery {
    pub account_id: String,
    pub cursor: Option<OpaqueCursor>,
    pub limit: u16,
}

/// Database-neutral read boundary. Implementations may use DuckDB, PostgreSQL,
/// ClickHouse, SQLite, or a remote API while preserving the same cursor contract.
pub trait AccountStore: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    fn search_accounts(
        &self,
        query: &AccountQuery,
    ) -> Result<CursorPage<AccountSummary>, Self::Error>;
    fn get_account(&self, account_id: &str) -> Result<Option<AccountDetails>, Self::Error>;
    fn list_attributes(
        &self,
        query: &AttributeQuery,
    ) -> Result<CursorPage<AccountAttribute>, Self::Error>;
    fn list_associations(
        &self,
        query: &AssociationQuery,
    ) -> Result<CursorPage<AssociatedObject>, Self::Error>;
    fn list_credentials(
        &self,
        query: &CredentialQuery,
    ) -> Result<CursorPage<AccountCredentialSummary>, Self::Error>;
    fn get_credential(
        &self,
        account_id: &str,
        credential_id: &str,
    ) -> Result<Option<AccountCredential>, Self::Error>;
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ValidationError {
    #[error("cursor is empty, too large, or contains control characters")]
    InvalidCursor,
    #[error("search is too large or contains control characters")]
    InvalidSearch,
    #[error("required field is empty: {0}")]
    EmptyField(&'static str),
    #[error("account must have a login name or primary identifier")]
    MissingIdentity,
    #[error("an exact source locator is required")]
    MissingProvenance,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provenance() -> ExactProvenance {
        ExactProvenance {
            source_object_id: Some(42),
            source_kind: ProvenanceSourceKind::Registry,
            source_name: "SAM".into(),
            source_path: Some("/Windows/System32/config/SAM".into()),
            module_id: "org.martyrdom.recent-activity".into(),
            module_version: Some("0.1.0".into()),
            locator: SourceLocator::Registry {
                hive_path: "/Windows/System32/config/SAM".into(),
                key_path: "SAM\\Domains\\Account\\Users\\000003E9".into(),
                value_name: Some("V".into()),
            },
            observed_at: None,
        }
    }

    fn summary() -> AccountSummary {
        AccountSummary {
            id: "account-1001".into(),
            object_id: Some(9_007_199_254_740_993),
            login_name: Some("alice".into()),
            full_name: Some("Alice Example".into()),
            account_type: AccountType::User,
            status: AccountStatus::Active,
            primary_identifier: Some(AccountIdentifier {
                kind: IdentifierKind::Sid,
                value: "S-1-5-21-100-200-300-1001".into(),
                primary: true,
            }),
            realm: Realm {
                id: "realm-local".into(),
                names: vec!["WORKSTATION".into()],
                address: Some("S-1-5-21-100-200-300".into()),
                scope: RealmScope::Local,
                scope_confidence: ScopeConfidence::Certain,
                scope_host: Some(HostRef {
                    id: "host-1".into(),
                    name: "WORKSTATION".into(),
                }),
            },
            hosts: vec![HostRef {
                id: "host-1".into(),
                name: "WORKSTATION".into(),
            }],
            attribute_count: 4,
            file_count: 12,
            artifact_count: 3,
        }
    }

    #[test]
    fn normalizes_queries_and_bounds_pages() {
        let query = AccountQuery {
            search: "  alice  ".into(),
            realm_id: Some(" ".into()),
            host_id: Some(" host-1 ".into()),
            cursor: None,
            limit: u16::MAX,
        }
        .normalized()
        .unwrap();
        assert_eq!(query.search, "alice");
        assert_eq!(query.realm_id, None);
        assert_eq!(query.host_id.as_deref(), Some("host-1"));
        assert_eq!(query.limit, MAX_PAGE_LIMIT);
    }

    #[test]
    fn rejects_ambiguous_accounts_and_inexact_provenance() {
        let mut account = summary();
        account.login_name = None;
        account.primary_identifier = None;
        assert_eq!(account.validate(), Err(ValidationError::MissingIdentity));

        let mut source = provenance();
        source.locator = SourceLocator::Other {
            description: String::new(),
        };
        assert_eq!(source.validate(), Err(ValidationError::MissingProvenance));
    }

    #[test]
    fn validates_complete_details_and_preserves_large_object_ids() {
        let account = AccountDetails {
            summary: summary(),
            identifiers: vec![AccountIdentifier {
                kind: IdentifierKind::Uid,
                value: "1001".into(),
                primary: false,
            }],
            created_at: Some(1_704_067_200),
            instances: vec![AccountInstance {
                id: "instance-1".into(),
                instance_type: InstanceType::LoggedIn,
                host: HostRef {
                    id: "host-1".into(),
                    name: "WORKSTATION".into(),
                },
                data_source: DataSourceRef {
                    id: "source-1".into(),
                    name: "Disk image".into(),
                },
                provenance: provenance(),
            }],
            provenance: vec![provenance()],
        };
        account.validate().unwrap();
        let json = serde_json::to_string(&account).unwrap();
        assert!(json.contains("9007199254740993"));
        assert!(json.contains("keyPath"));
    }

    #[test]
    fn cursors_are_opaque_and_bounded() {
        let cursor = OpaqueCursor::new("signed:v1:abc").unwrap();
        assert_eq!(cursor.expose(), "signed:v1:abc");
        assert_eq!(
            OpaqueCursor::new("bad\ncursor"),
            Err(ValidationError::InvalidCursor)
        );
        assert_eq!(
            OpaqueCursor::new("x".repeat(MAX_CURSOR_BYTES + 1)),
            Err(ValidationError::InvalidCursor)
        );
    }

    #[test]
    fn credential_secret_debug_is_redacted_but_serialization_is_lossless() {
        let value = CredentialSecretValue::new(serde_json::json!("SECRET-SENTINEL"));
        assert!(!format!("{value:?}").contains("SECRET-SENTINEL"));
        assert_eq!(
            serde_json::to_value(&value).unwrap(),
            serde_json::json!("SECRET-SENTINEL")
        );
        let field = CredentialSecretField {
            name: "nt_hash".into(),
            kind: CredentialSecretKind::NtHash,
            value,
        };
        assert!(!format!("{field:?}").contains("SECRET-SENTINEL"));
        let credential = AccountCredential {
            id: "credential-1".into(),
            credential_kind: "nt_hash".into(),
            account_id: "windows:sid:S-1-5-21-1-2-3-1001".into(),
            sid: Some("S-1-5-21-1-2-3-1001".into()),
            username: Some("alice".into()),
            sensitivity: "secret".into(),
            metadata: BTreeMap::new(),
            secrets: vec![field],
            observed_at: None,
            data_source: DataSourceRef {
                id: "source-1".into(),
                name: "Disk image".into(),
            },
            provenance: provenance(),
        };
        assert!(!format!("{credential:?}").contains("SECRET-SENTINEL"));
        assert!(serde_json::to_string(&credential)
            .unwrap()
            .contains("SECRET-SENTINEL"));
    }
}
