//! Windows-facing read models projected from current artifact rows.
//!
//! Account artifacts remain the parser truth. This module deliberately projects
//! them at read time instead of claiming a second authoritative account store.
//! The projection is case/source scoped, cursor bounded, and preserves exact
//! artifact provenance. The same DuckDB connection builds every section of a
//! source-summary snapshot against one source watermark.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, SecondsFormat, Utc};
use duckdb::{Connection, params, params_from_iter, types::Value as DuckValue};
use martyrdom_accounts::{
    AccountAttribute, AccountCredential, AccountCredentialSummary, AccountDetails,
    AccountIdentifier, AccountInstance, AccountStatus, AccountSummary as AccountRecordSummary,
    AccountType, AssociatedObject, AssociationKind, AttributeValue, CredentialSecretDescriptor,
    CredentialSecretField, CredentialSecretKind, CredentialSecretValue, CursorPage, DataSourceRef,
    ExactProvenance, HostRef, IdentifierKind, InstanceType, OpaqueCursor, ProvenanceSourceKind,
    Realm, RealmScope, ScopeConfidence, SourceLocator,
};
use martyrdom_source_summary::{
    AccountBucket, AccountSummary, BoundedFacet, BrowserCategoryBucket, BrowserFamilySummary,
    Confidence, DataSourceSummarySnapshot, DecimalCount, FileCounts, FileSystemSummary,
    FileTypeBucket, IngestModuleSummary, ModuleState, NavigationTarget, NotableResultSummary,
    NotableSeverity, OperatingSystemSummary, OsFamily, RecentActivityBucket, SnapshotWatermark,
    SourceGeometry, SourceIdentity, SourceKind, SourceState, TimelinePrecision, TimelineSummary,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    error::{AppError, AppResult},
    models::{DataSourceRecord, ModuleRunRecord},
};

const ACCOUNT_ARTIFACT_TYPES: &[&str] = &[
    "os.account",
    "os.account_group",
    "os.account_realm",
    "os.host_identity",
    "os.user_profile",
    "os.account_membership",
];
const MAX_ACCOUNT_EVIDENCE: usize = 250_000;
const ACCOUNT_ASSOCIATION_ACCOUNT_ID_FIELDS: &[&str] = &["account_id", "id"];
const ACCOUNT_ASSOCIATION_SID_FIELDS: &[&str] = &[
    "sid",
    "account_sid",
    "user_sid",
    "target_user_sid",
    "subject_user_sid",
    "member_sid",
];
const CURSOR_VERSION: u8 = 1;

/// Current-result visibility seam for overlapping Windows producers.
///
/// The dedicated Windows devices technique emits a strict superset of the
/// Recent Activity USBSTOR row. Keep both durable rows and their provenance,
/// but hide only the legacy row from normal counts/lists when the same source
/// has a current dedicated row with the same non-empty class and instance.
/// Exact-ID audit retrieval remains available through the stored row.
pub(crate) const CURRENT_VISIBLE_ARTIFACT_PREDICATE: &str = r#"
COALESCE(artifacts.is_current,TRUE)=TRUE AND NOT (
    artifacts.artifact_type='os.installed_application'
    AND COALESCE(artifacts.technique_id,artifacts.parser_id,'')='org.martyrdom.recent-activity'
    AND COALESCE(artifacts.file_id,'')<>''
    AND (artifacts.case_id, artifacts.data_source_id, artifacts.file_id) IN (
        SELECT (dedicated.case_id, dedicated.data_source_id, dedicated.file_id) FROM artifacts dedicated
        WHERE COALESCE(dedicated.is_current,TRUE)=TRUE
          AND dedicated.artifact_type='os.installed_application'
          AND COALESCE(dedicated.technique_id,dedicated.parser_id)='org.martyrdom.macos.system'
    )
) AND NOT (
    artifacts.artifact_type='os.usb_device'
    AND COALESCE(artifacts.technique_id,artifacts.parser_id)='org.martyrdom.recent-activity'
    AND COALESCE(json_extract_string(CASE WHEN artifacts.artifact_type='os.usb_device' THEN artifacts.details_json END,'$.attributes.device_class'),'')<>''
    AND COALESCE(json_extract_string(CASE WHEN artifacts.artifact_type='os.usb_device' THEN artifacts.details_json END,'$.attributes.device_instance_id'),'')<>''
    AND (artifacts.case_id, artifacts.data_source_id,
         upper(trim(COALESCE(json_extract_string(CASE WHEN artifacts.artifact_type='os.usb_device' THEN artifacts.details_json END,'$.attributes.device_class'),''))),
         upper(trim(COALESCE(json_extract_string(CASE WHEN artifacts.artifact_type='os.usb_device' THEN artifacts.details_json END,'$.attributes.device_instance_id'),'')))) IN (
        SELECT (dedicated.case_id, dedicated.data_source_id,
                upper(trim(COALESCE(json_extract_string(dedicated.details_json,'$.attributes.device_class'),''))),
                upper(trim(COALESCE(json_extract_string(dedicated.details_json,'$.attributes.device_instance_id'),''))))
        FROM artifacts dedicated
        WHERE COALESCE(dedicated.is_current,TRUE)=TRUE
          AND dedicated.artifact_type='os.usb_device'
          AND COALESCE(dedicated.technique_id,dedicated.parser_id)='org.martyrdom.windows.devices'
    )
)"#;

#[derive(Debug, Clone)]
pub struct AccountProjectionQuery {
    pub search: String,
    pub data_source_id: Option<String>,
    pub realm_id: Option<String>,
    pub host_id: Option<String>,
    pub cursor: Option<String>,
    pub limit: u16,
}

#[derive(Debug, Clone)]
pub struct AccountChildQuery {
    pub data_source_id: Option<String>,
    pub cursor: Option<String>,
    pub limit: u16,
}

#[derive(Debug, Clone)]
pub struct AccountAssociationQuery {
    pub data_source_id: Option<String>,
    pub kind: Option<AssociationKind>,
    pub cursor: Option<String>,
    pub limit: u16,
}

#[derive(Debug, Clone)]
pub struct AccountCredentialQuery {
    pub data_source_id: Option<String>,
    pub cursor: Option<String>,
    pub limit: u16,
}

#[derive(Clone)]
struct ProjectionArtifact {
    id: String,
    data_source_id: String,
    file_id: Option<String>,
    artifact_type: String,
    title: String,
    source: String,
    timestamp: Option<String>,
    details: Value,
    parser_id: String,
    parser_version: String,
    provenance: Value,
}

impl ProjectionArtifact {
    fn attributes(&self) -> &serde_json::Map<String, Value> {
        match self.details.get("attributes").and_then(Value::as_object) {
            Some(attributes) => attributes,
            None => empty_json_object(),
        }
    }
}

fn empty_json_object() -> &'static serde_json::Map<String, Value> {
    static EMPTY: std::sync::OnceLock<serde_json::Map<String, Value>> = std::sync::OnceLock::new();
    EMPTY.get_or_init(serde_json::Map::new)
}

#[derive(Clone)]
pub(crate) struct AccountAggregate {
    summary: AccountRecordSummary,
    identifiers: Vec<AccountIdentifier>,
    created_at: Option<i64>,
    evidence: Vec<ProjectionArtifact>,
    attribute_names: BTreeSet<String>,
    file_ids: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct ProjectionCursor {
    version: u8,
    entity: String,
    case_id: String,
    data_source_id: Option<String>,
    account_id: Option<String>,
    search: Option<String>,
    realm_id: Option<String>,
    host_id: Option<String>,
    association_kind: Option<AssociationKind>,
    after_key: String,
    after_id: String,
}

pub(crate) fn list_account_associations_with_projection(
    connection: &Connection,
    projected: &[AccountAggregate],
    case_id: &str,
    sources: &[DataSourceRecord],
    account_id: &str,
    query: &AccountAssociationQuery,
    watermark: u64,
) -> AppResult<Option<CursorPage<AssociatedObject>>> {
    let Some(account) = projected.iter().find(|value| value.summary.id == account_id) else {
        return Ok(None);
    };
    list_account_associations_for_account(
        connection,
        account,
        case_id,
        sources,
        account_id,
        query,
        watermark,
    )
}

pub(crate) fn list_account_credentials_with_projection(
    connection: &Connection,
    projected: &[AccountAggregate],
    case_id: &str,
    sources: &[DataSourceRecord],
    account_id: &str,
    query: &AccountCredentialQuery,
    watermark: u64,
) -> AppResult<Option<CursorPage<AccountCredentialSummary>>> {
    if let Some(source_id) = query.data_source_id.as_deref()
        && !sources
            .iter()
            .any(|source| source.case_id == case_id && source.id == source_id)
    {
        return Err(AppError::NotFound("data source".into()));
    }
    let member_source_ids = sources
        .iter()
        .filter(|source| source.case_id == case_id)
        .map(|source| source.id.clone())
        .collect::<BTreeSet<_>>();
    let Some(account) = projected.iter().find(|value| {
        value.summary.id == account_id
            && value
                .evidence
                .iter()
                .any(|artifact| member_source_ids.contains(&artifact.data_source_id))
    }) else {
        return Ok(None);
    };
    list_account_credentials_for_account(
        connection,
        account,
        case_id,
        sources,
        &member_source_ids,
        account_id,
        query,
        watermark,
    )
}

pub(crate) fn get_account_credential_with_projection(
    connection: &Connection,
    projected: &[AccountAggregate],
    case_id: &str,
    sources: &[DataSourceRecord],
    account_id: &str,
    credential_id: &str,
    data_source_id: Option<&str>,
) -> AppResult<Option<AccountCredential>> {
    if let Some(source_id) = data_source_id
        && !sources
            .iter()
            .any(|source| source.case_id == case_id && source.id == source_id)
    {
        return Err(AppError::NotFound("data source".into()));
    }
    let member_source_ids = sources
        .iter()
        .filter(|source| source.case_id == case_id)
        .map(|source| source.id.clone())
        .collect::<BTreeSet<_>>();
    let Some(account) = projected.iter().find(|value| {
        value.summary.id == account_id
            && value
                .evidence
                .iter()
                .any(|artifact| member_source_ids.contains(&artifact.data_source_id))
    }) else {
        return Ok(None);
    };
    get_account_credential_for_account(
        connection,
        account,
        case_id,
        sources,
        &member_source_ids,
        account_id,
        credential_id,
        data_source_id,
    )
}

pub fn search_accounts(
    connection: &Connection,
    case_id: &str,
    sources: &[DataSourceRecord],
    query: &AccountProjectionQuery,
    watermark: u64,
) -> AppResult<CursorPage<AccountRecordSummary>> {
    let projected = project_accounts(
        connection,
        case_id,
        sources,
        query.data_source_id.as_deref(),
    )?;
    search_accounts_with_projection(&projected, case_id, query, watermark)
}

pub(crate) fn search_accounts_with_projection(
    projected: &[AccountAggregate],
    case_id: &str,
    query: &AccountProjectionQuery,
    watermark: u64,
) -> AppResult<CursorPage<AccountRecordSummary>> {
    let mut accounts = projected.to_vec();
    let search = query.search.trim().to_ascii_lowercase();
    accounts.retain(|account| {
        let summary = &account.summary;
        (search.is_empty()
            || [
                summary.login_name.as_deref(),
                summary.full_name.as_deref(),
                summary
                    .primary_identifier
                    .as_ref()
                    .map(|value| value.value.as_str()),
                Some(summary.realm.id.as_str()),
            ]
            .into_iter()
            .flatten()
            .any(|value| value.to_ascii_lowercase().contains(&search)))
            && query
                .realm_id
                .as_deref()
                .is_none_or(|realm| summary.realm.id == realm)
            && query
                .host_id
                .as_deref()
                .is_none_or(|host| summary.hosts.iter().any(|candidate| candidate.id == host))
    });
    accounts.sort_by(|left, right| cmp_accounts(left, right));
    let total = accounts.len() as u64;
    let scope = ProjectionCursor {
        version: CURSOR_VERSION,
        entity: "accounts".into(),
        case_id: case_id.into(),
        data_source_id: query.data_source_id.clone(),
        account_id: None,
        search: (!search.is_empty()).then_some(search),
        realm_id: query.realm_id.clone(),
        host_id: query.host_id.clone(),
        association_kind: None,
        after_key: String::new(),
        after_id: String::new(),
    };
    if let Some(encoded) = query.cursor.as_deref() {
        let cursor = decode_cursor(encoded, &scope)?;
        accounts.retain(|account| {
            cmp_ascii_ignore_case(account.summary.display_name(), &cursor.after_key)
                .then_with(|| account.summary.id.cmp(&cursor.after_id))
                .is_gt()
        });
    }
    let limit = query.limit.clamp(1, martyrdom_accounts::MAX_PAGE_LIMIT) as usize;
    let has_more = accounts.len() > limit;
    accounts.truncate(limit);
    let next_cursor = if has_more {
        accounts
            .last()
            .map(|account| {
                let (after_key, after_id) = account_sort_key(account);
                encode_cursor(ProjectionCursor {
                    after_key,
                    after_id,
                    ..scope.clone()
                })
            })
            .transpose()?
    } else {
        None
    };
    Ok(CursorPage {
        items: accounts.into_iter().map(|value| value.summary).collect(),
        next_cursor,
        previous_cursor: None,
        total: Some(total),
        as_of: Some(watermark.to_string()),
    })
}

pub fn get_account(
    connection: &Connection,
    case_id: &str,
    sources: &[DataSourceRecord],
    account_id: &str,
    data_source_id: Option<&str>,
) -> AppResult<Option<AccountDetails>> {
    let projected = project_accounts(connection, case_id, sources, data_source_id)?;
    get_account_with_projection(&projected, sources, account_id)
}

pub(crate) fn get_account_with_projection(
    projected: &[AccountAggregate],
    sources: &[DataSourceRecord],
    account_id: &str,
) -> AppResult<Option<AccountDetails>> {
    let Some(account) = projected.iter().find(|value| value.summary.id == account_id) else {
        return Ok(None);
    };
    let account = account.clone();
    let source_names = source_names(sources);
    let fallback_host = account
        .summary
        .hosts
        .first()
        .cloned()
        .unwrap_or_else(|| HostRef {
            id: format!("source-host:{}", account.evidence[0].data_source_id),
            name: source_names
                .get(&account.evidence[0].data_source_id)
                .cloned()
                .unwrap_or_else(|| account.evidence[0].data_source_id.clone()),
        });
    let provenance = account
        .evidence
        .iter()
        .map(exact_provenance)
        .collect::<Vec<_>>();
    let instances = account
        .evidence
        .iter()
        .map(|artifact| AccountInstance {
            id: format!("account-instance:{}", artifact.id),
            instance_type: account_instance_type(artifact),
            host: host_from_artifact(artifact, &account.summary.hosts)
                .unwrap_or_else(|| fallback_host.clone()),
            data_source: DataSourceRef {
                id: artifact.data_source_id.clone(),
                name: source_names
                    .get(&artifact.data_source_id)
                    .cloned()
                    .unwrap_or_else(|| artifact.data_source_id.clone()),
            },
            provenance: exact_provenance(artifact),
        })
        .collect();
    Ok(Some(AccountDetails {
        summary: account.summary,
        identifiers: account.identifiers,
        created_at: account.created_at,
        instances,
        provenance,
    }))
}

pub fn list_account_attributes(
    connection: &Connection,
    case_id: &str,
    sources: &[DataSourceRecord],
    account_id: &str,
    query: &AccountChildQuery,
    watermark: u64,
) -> AppResult<Option<CursorPage<AccountAttribute>>> {
    let projected = project_accounts(
        connection,
        case_id,
        sources,
        query.data_source_id.as_deref(),
    )?;
    list_account_attributes_with_projection(
        &projected,
        case_id,
        sources,
        account_id,
        query,
        watermark,
    )
}

pub(crate) fn list_account_attributes_with_projection(
    projected: &[AccountAggregate],
    case_id: &str,
    sources: &[DataSourceRecord],
    account_id: &str,
    query: &AccountChildQuery,
    watermark: u64,
) -> AppResult<Option<CursorPage<AccountAttribute>>> {
    let Some(account) = projected.iter().find(|value| value.summary.id == account_id) else {
        return Ok(None);
    };
    let source_names = source_names(sources);
    let mut attributes = Vec::new();
    for artifact in &account.evidence {
        let host = host_from_artifact(artifact, &account.summary.hosts);
        for (name, value) in artifact.attributes() {
            attributes.push(AccountAttribute {
                id: format!("{}:{}:{}", account_id, artifact.id, name),
                name: name.clone(),
                value: attribute_value(value),
                host: host.clone(),
                data_source: Some(DataSourceRef {
                    id: artifact.data_source_id.clone(),
                    name: source_names
                        .get(&artifact.data_source_id)
                        .cloned()
                        .unwrap_or_else(|| artifact.data_source_id.clone()),
                }),
                provenance: exact_provenance(artifact),
            });
        }
    }
    attributes.sort_by(|left, right| {
        cmp_ascii_ignore_case(&left.name, &right.name).then_with(|| left.id.cmp(&right.id))
    });
    let total = attributes.len() as u64;
    let scope = ProjectionCursor {
        version: CURSOR_VERSION,
        entity: "account-attributes".into(),
        case_id: case_id.into(),
        data_source_id: query.data_source_id.clone(),
        account_id: Some(account_id.into()),
        search: None,
        realm_id: None,
        host_id: None,
        association_kind: None,
        after_key: String::new(),
        after_id: String::new(),
    };
    if let Some(encoded) = query.cursor.as_deref() {
        let cursor = decode_cursor(encoded, &scope)?;
        attributes.retain(|attribute| {
            cmp_ascii_ignore_case(&attribute.name, &cursor.after_key)
                .then_with(|| attribute.id.cmp(&cursor.after_id))
                .is_gt()
        });
    }
    let limit = query.limit.clamp(1, martyrdom_accounts::MAX_PAGE_LIMIT) as usize;
    let has_more = attributes.len() > limit;
    attributes.truncate(limit);
    let next_cursor = if has_more {
        attributes
            .last()
            .map(|attribute| {
                encode_cursor(ProjectionCursor {
                    after_key: attribute.name.to_ascii_lowercase(),
                    after_id: attribute.id.clone(),
                    ..scope.clone()
                })
            })
            .transpose()?
    } else {
        None
    };
    Ok(Some(CursorPage {
        items: attributes,
        next_cursor,
        previous_cursor: None,
        total: Some(total),
        as_of: Some(watermark.to_string()),
    }))
}

pub fn list_account_associations(
    connection: &Connection,
    case_id: &str,
    sources: &[DataSourceRecord],
    account_id: &str,
    query: &AccountAssociationQuery,
    watermark: u64,
) -> AppResult<Option<CursorPage<AssociatedObject>>> {
    let account = project_accounts(
        connection,
        case_id,
        sources,
        query.data_source_id.as_deref(),
    )?
    .into_iter()
    .find(|value| value.summary.id == account_id);
    let Some(account) = account else {
        return Ok(None);
    };
    list_account_associations_for_account(
        connection,
        &account,
        case_id,
        sources,
        account_id,
        query,
        watermark,
    )
}

fn list_account_associations_for_account(
    connection: &Connection,
    account: &AccountAggregate,
    case_id: &str,
    sources: &[DataSourceRecord],
    account_id: &str,
    query: &AccountAssociationQuery,
    watermark: u64,
) -> AppResult<Option<CursorPage<AssociatedObject>>> {
    let source_names = source_names(sources);
    let sid = account
        .identifiers
        .iter()
        .find(|value| value.kind == IdentifierKind::Sid)
        .map(|value| value.value.clone());
    let login = account.summary.login_name.clone();
    let artifacts = load_matching_association_artifacts(
        connection,
        case_id,
        query.data_source_id.as_deref(),
        account_id,
        sid.as_deref(),
        login.as_deref(),
    )?;
    let mut associations = Vec::new();
    if query.kind != Some(AssociationKind::File) {
        associations.extend(artifacts.iter().map(|artifact| {
            let label = if matches!(
                artifact.artifact_type.as_str(),
                "os.account_credential" | "os.system_secret"
            ) {
                string_attr(
                    artifact.attributes(),
                    &["credential_kind", "state", "record_kind"],
                )
                .map(|value| artifact_label(&value))
                .unwrap_or_else(|| artifact_label(&artifact.artifact_type))
            } else {
                artifact.title.clone()
            };
            AssociatedObject {
                id: artifact.id.clone(),
                kind: AssociationKind::Artifact,
                label,
                object_type: artifact.artifact_type.clone(),
                path: Some(artifact.source.clone()),
                observed_at: artifact.timestamp.as_deref().and_then(parse_epoch),
                host: host_from_artifact(artifact, &account.summary.hosts),
                data_source: DataSourceRef {
                    id: artifact.data_source_id.clone(),
                    name: source_names
                        .get(&artifact.data_source_id)
                        .cloned()
                        .unwrap_or_else(|| artifact.data_source_id.clone()),
                },
                provenance: exact_provenance(artifact),
            }
        }));
    }
    if query.kind != Some(AssociationKind::Artifact) {
        let mut evidence_by_file = BTreeMap::<String, &ProjectionArtifact>::new();
        for artifact in &artifacts {
            if let Some(file_id) = artifact.file_id.as_ref() {
                evidence_by_file.entry(file_id.clone()).or_insert(artifact);
            }
        }
        let file_ids: Vec<&str> = evidence_by_file.keys().map(String::as_str).collect();
        let file_identities = load_file_identities(connection, case_id, &file_ids)?;
        for (file_id, artifact) in evidence_by_file {
            if let Some((name, path, source_id)) = file_identities.get(&file_id) {
                associations.push(AssociatedObject {
                    id: file_id,
                    kind: AssociationKind::File,
                    label: name.clone(),
                    object_type: "file".into(),
                    path: Some(path.clone()),
                    observed_at: None,
                    host: host_from_artifact(artifact, &account.summary.hosts),
                    data_source: DataSourceRef {
                        id: source_id.clone(),
                        name: source_names
                            .get(source_id)
                            .cloned()
                            .unwrap_or_else(|| source_id.clone()),
                    },
                    provenance: exact_provenance(artifact),
                });
            }
        }
    }
    associations.sort_by(|left, right| left.id.cmp(&right.id));
    associations.dedup_by(|left, right| left.id == right.id && left.kind == right.kind);
    let total = associations.len() as u64;
    let scope = ProjectionCursor {
        version: CURSOR_VERSION,
        entity: "account-associations".into(),
        case_id: case_id.into(),
        data_source_id: query.data_source_id.clone(),
        account_id: Some(account_id.into()),
        search: None,
        realm_id: None,
        host_id: None,
        association_kind: query.kind,
        after_key: String::new(),
        after_id: String::new(),
    };
    if let Some(encoded) = query.cursor.as_deref() {
        let cursor = decode_cursor(encoded, &scope)?;
        let after_id = cursor.after_id;
        associations.retain(|association| association.id > after_id);
    }
    let limit = query.limit.clamp(1, martyrdom_accounts::MAX_PAGE_LIMIT) as usize;
    let has_more = associations.len() > limit;
    associations.truncate(limit);
    let next_cursor = if has_more {
        associations
            .last()
            .map(|association| {
                encode_cursor(ProjectionCursor {
                    after_id: association.id.clone(),
                    ..scope.clone()
                })
            })
            .transpose()?
    } else {
        None
    };
    Ok(Some(CursorPage {
        items: associations,
        next_cursor,
        previous_cursor: None,
        total: Some(total),
        as_of: Some(watermark.to_string()),
    }))
}

pub fn list_account_credentials(
    connection: &Connection,
    case_id: &str,
    sources: &[DataSourceRecord],
    account_id: &str,
    query: &AccountCredentialQuery,
    watermark: u64,
) -> AppResult<Option<CursorPage<AccountCredentialSummary>>> {
    if let Some(source_id) = query.data_source_id.as_deref()
        && !sources
            .iter()
            .any(|source| source.case_id == case_id && source.id == source_id)
    {
        return Err(AppError::NotFound("data source".into()));
    }
    let member_source_ids = sources
        .iter()
        .filter(|source| source.case_id == case_id)
        .map(|source| source.id.clone())
        .collect::<BTreeSet<_>>();
    let account = project_accounts(
        connection,
        case_id,
        sources,
        query.data_source_id.as_deref(),
    )?
    .into_iter()
    .find(|value| {
        value.summary.id == account_id
            && value
                .evidence
                .iter()
                .any(|artifact| member_source_ids.contains(&artifact.data_source_id))
    });
    let Some(account) = account else {
        return Ok(None);
    };
    list_account_credentials_for_account(
        connection,
        &account,
        case_id,
        sources,
        &member_source_ids,
        account_id,
        query,
        watermark,
    )
}

#[allow(clippy::too_many_arguments)]
fn list_account_credentials_for_account(
    connection: &Connection,
    account: &AccountAggregate,
    case_id: &str,
    sources: &[DataSourceRecord],
    member_source_ids: &BTreeSet<String>,
    account_id: &str,
    query: &AccountCredentialQuery,
    watermark: u64,
) -> AppResult<Option<CursorPage<AccountCredentialSummary>>> {
    let member_source_ids = member_source_ids.clone();
    let sid = account
        .identifiers
        .iter()
        .find(|value| value.kind == IdentifierKind::Sid)
        .map(|value| value.value.as_str());
    let login = account.summary.login_name.as_deref();
    let source_names = source_names(sources);
    let member_source_ids = member_source_ids.into_iter().collect::<Vec<_>>();
    let mut credentials = load_matching_credential_artifacts(
        connection,
        case_id,
        query.data_source_id.as_deref(),
        &member_source_ids,
        account_id,
        sid,
        login,
        None,
    )?
    .into_iter()
    .map(|artifact| {
        let attrs = artifact.attributes();
        let declared_secrets = declared_credential_secret_fields(attrs);
        let mut metadata = BTreeMap::new();
        let mut secrets = Vec::new();
        for (name, value) in attrs {
            if name == "secret_fields" || credential_identity_field(name) {
                continue;
            }
            if declared_credential_secret(&declared_secrets, name)
                || credential_secret_kind(name).is_some()
            {
                secrets.push(CredentialSecretDescriptor {
                    name: name.clone(),
                    kind: credential_secret_kind(name).unwrap_or(CredentialSecretKind::Other),
                });
            } else if credential_metadata_field(name) {
                metadata.insert(name.clone(), value.clone());
            } else {
                // Future, unknown worker fields fail closed into the explicit
                // reveal-gated collection instead of leaking as metadata.
                secrets.push(CredentialSecretDescriptor {
                    name: name.clone(),
                    kind: CredentialSecretKind::Other,
                });
            }
        }
        let credential_kind = string_attr(
            attrs,
            &[
                "credential_kind",
                "credential_type",
                "record_kind",
                "password_type",
                "hash_type",
            ],
        )
        .unwrap_or_else(|| "credential".into());
        AccountCredentialSummary {
            id: artifact.id.clone(),
            credential_kind,
            account_id: account_id.into(),
            sid: string_attr(attrs, &["sid", "account_sid", "user_sid"])
                .or_else(|| sid.map(str::to_owned)),
            username: string_attr(attrs, &["username", "user_name", "login_name"])
                .or_else(|| login.map(str::to_owned)),
            sensitivity: artifact
                .details
                .get("sensitivity")
                .and_then(Value::as_str)
                .unwrap_or("secret")
                .to_owned(),
            metadata,
            secret_fields: secrets,
            observed_at: artifact.timestamp.as_deref().and_then(parse_epoch),
            data_source: DataSourceRef {
                id: artifact.data_source_id.clone(),
                name: source_names
                    .get(&artifact.data_source_id)
                    .cloned()
                    .unwrap_or_else(|| artifact.data_source_id.clone()),
            },
            provenance: exact_provenance(&artifact),
        }
    })
    .collect::<Vec<_>>();
    credentials.sort_by(|left, right| left.id.cmp(&right.id));
    let total = credentials.len() as u64;
    let scope = ProjectionCursor {
        version: CURSOR_VERSION,
        entity: "account-credentials".into(),
        case_id: case_id.into(),
        data_source_id: query.data_source_id.clone(),
        account_id: Some(account_id.into()),
        search: None,
        realm_id: None,
        host_id: None,
        association_kind: None,
        after_key: String::new(),
        after_id: String::new(),
    };
    if let Some(encoded) = query.cursor.as_deref() {
        let cursor = decode_cursor(encoded, &scope)?;
        credentials.retain(|credential| credential.id > cursor.after_id);
    }
    let limit = query.limit.clamp(1, martyrdom_accounts::MAX_PAGE_LIMIT) as usize;
    let has_more = credentials.len() > limit;
    credentials.truncate(limit);
    let next_cursor = if has_more {
        credentials
            .last()
            .map(|credential| {
                encode_cursor(ProjectionCursor {
                    after_id: credential.id.clone(),
                    ..scope.clone()
                })
            })
            .transpose()?
    } else {
        None
    };
    Ok(Some(CursorPage {
        items: credentials,
        next_cursor,
        previous_cursor: None,
        total: Some(total),
        as_of: Some(watermark.to_string()),
    }))
}

pub fn get_account_credential(
    connection: &Connection,
    case_id: &str,
    sources: &[DataSourceRecord],
    account_id: &str,
    credential_id: &str,
    data_source_id: Option<&str>,
) -> AppResult<Option<AccountCredential>> {
    if let Some(source_id) = data_source_id
        && !sources
            .iter()
            .any(|source| source.case_id == case_id && source.id == source_id)
    {
        return Err(AppError::NotFound("data source".into()));
    }
    let member_source_ids = sources
        .iter()
        .filter(|source| source.case_id == case_id)
        .map(|source| source.id.clone())
        .collect::<BTreeSet<_>>();
    let account = project_accounts(connection, case_id, sources, data_source_id)?
        .into_iter()
        .find(|value| {
            value.summary.id == account_id
                && value
                    .evidence
                    .iter()
                    .any(|artifact| member_source_ids.contains(&artifact.data_source_id))
        });
    let Some(account) = account else {
        return Ok(None);
    };
    get_account_credential_for_account(
        connection,
        &account,
        case_id,
        sources,
        &member_source_ids,
        account_id,
        credential_id,
        data_source_id,
    )
}

#[allow(clippy::too_many_arguments)]
fn get_account_credential_for_account(
    connection: &Connection,
    account: &AccountAggregate,
    case_id: &str,
    sources: &[DataSourceRecord],
    member_source_ids: &BTreeSet<String>,
    account_id: &str,
    credential_id: &str,
    data_source_id: Option<&str>,
) -> AppResult<Option<AccountCredential>> {
    let member_source_ids = member_source_ids.clone();
    let sid = account
        .identifiers
        .iter()
        .find(|value| value.kind == IdentifierKind::Sid)
        .map(|value| value.value.as_str());
    let login = account.summary.login_name.as_deref();
    let member_source_ids = member_source_ids.into_iter().collect::<Vec<_>>();
    let Some(artifact) = load_matching_credential_artifacts(
        connection,
        case_id,
        data_source_id,
        &member_source_ids,
        account_id,
        sid,
        login,
        Some(credential_id),
    )?
    .into_iter()
    .next() else {
        return Ok(None);
    };
    let attrs = artifact.attributes();
    let declared_secrets = declared_credential_secret_fields(attrs);
    let mut metadata = BTreeMap::new();
    let mut secrets = Vec::new();
    for (name, value) in attrs {
        if name == "secret_fields" || credential_identity_field(name) {
            continue;
        }
        if declared_credential_secret(&declared_secrets, name)
            || credential_secret_kind(name).is_some()
        {
            secrets.push(CredentialSecretField {
                name: name.clone(),
                kind: credential_secret_kind(name).unwrap_or(CredentialSecretKind::Other),
                value: CredentialSecretValue::new(value.clone()),
            });
        } else if credential_metadata_field(name) {
            metadata.insert(name.clone(), value.clone());
        } else {
            secrets.push(CredentialSecretField {
                name: name.clone(),
                kind: CredentialSecretKind::Other,
                value: CredentialSecretValue::new(value.clone()),
            });
        }
    }
    let credential_kind = string_attr(
        attrs,
        &[
            "credential_kind",
            "credential_type",
            "record_kind",
            "password_type",
            "hash_type",
        ],
    )
    .unwrap_or_else(|| "credential".into());
    let source_names = source_names(sources);
    Ok(Some(AccountCredential {
        id: artifact.id.clone(),
        credential_kind,
        account_id: account_id.into(),
        sid: string_attr(attrs, &["sid", "account_sid", "user_sid"])
            .or_else(|| sid.map(str::to_owned)),
        username: string_attr(attrs, &["username", "user_name", "login_name"])
            .or_else(|| login.map(str::to_owned)),
        sensitivity: artifact
            .details
            .get("sensitivity")
            .and_then(Value::as_str)
            .unwrap_or("secret")
            .to_owned(),
        metadata,
        secrets,
        observed_at: artifact.timestamp.as_deref().and_then(parse_epoch),
        data_source: DataSourceRef {
            id: artifact.data_source_id.clone(),
            name: source_names
                .get(&artifact.data_source_id)
                .cloned()
                .unwrap_or_else(|| artifact.data_source_id.clone()),
        },
        provenance: exact_provenance(&artifact),
    }))
}

pub fn build_source_summary(
    connection: &Connection,
    case_id: &str,
    source: &DataSourceRecord,
    runs: &[ModuleRunRecord],
    facet_limit: u16,
) -> AppResult<DataSourceSummarySnapshot> {
    let limit = facet_limit.clamp(
        martyrdom_source_summary::MIN_FACET_LIMIT,
        martyrdom_source_summary::MAX_FACET_LIMIT,
    );
    connection.execute_batch("BEGIN TRANSACTION")?;
    let result = build_source_summary_inner(connection, case_id, source, runs, limit);
    match result {
        Ok(snapshot) => {
            connection.execute_batch("COMMIT")?;
            Ok(snapshot)
        }
        Err(error) => {
            let _ = connection.execute_batch("ROLLBACK");
            Err(error)
        }
    }
}

fn build_source_summary_inner(
    connection: &Connection,
    case_id: &str,
    source: &DataSourceRecord,
    runs: &[ModuleRunRecord],
    limit: u16,
) -> AppResult<DataSourceSummarySnapshot> {
    if source.case_id != case_id {
        return Err(AppError::NotFound("data source".into()));
    }
    let source_watermark = connection.query_row(
        "SELECT COALESCE(MAX(watermark),0) FROM ingest_batches WHERE case_id=? AND data_source_id=?",
        params![case_id, source.id],
        |row| row.get::<_, i64>(0),
    )?.max(0) as u64;
    let token = summary_token(source, runs, source_watermark);
    let incomplete_reasons = source_incomplete_reasons(source, runs);
    let watermark = SnapshotWatermark {
        token,
        sequence: DecimalCount(source_watermark),
        generated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        source_updated_at: source.updated_at.clone(),
        complete: incomplete_reasons.is_empty(),
        incomplete_reasons,
    };

    let (files, directories, allocated, deleted, unallocated, derived_files) = connection.query_row(
        "SELECT
            COALESCE(SUM(CASE WHEN kind='file' THEN 1 ELSE 0 END),0),
            COALESCE(SUM(CASE WHEN kind='directory' THEN 1 ELSE 0 END),0),
            COALESCE(SUM(CASE WHEN allocation='allocated' THEN 1 ELSE 0 END),0),
            COALESCE(SUM(CASE WHEN allocation='deleted' THEN 1 ELSE 0 END),0),
            COALESCE(SUM(CASE WHEN allocation='unallocated' THEN 1 ELSE 0 END),0),
            COALESCE(SUM(CASE WHEN COALESCE(derivation_depth,0)>0 THEN 1 ELSE 0 END),0)
         FROM files WHERE case_id=? AND data_source_id=?",
        params![case_id, source.id],
        |row| {
            Ok((
                nonnegative(row.get(0)?),
                nonnegative(row.get(1)?),
                nonnegative(row.get(2)?),
                nonnegative(row.get(3)?),
                nonnegative(row.get(4)?),
                nonnegative(row.get(5)?),
            ))
        },
    )?;

    let file_types = file_type_facet(connection, case_id, &source.id, limit)?;
    let operating_systems = operating_system_facet(connection, case_id, source, limit)?;
    let account_aggregates = project_accounts(
        connection,
        case_id,
        std::slice::from_ref(source),
        Some(&source.id),
    )?;
    let accounts = account_summary(&account_aggregates, source, limit);
    let recent_activity =
        artifact_type_facet(connection, case_id, &source.id, "os.%", limit, false)?;
    let browsers = browser_facet(connection, case_id, &source.id, limit)?;
    let ingest_modules = ingest_module_facet(runs, &source.id, limit);
    let (timeline, artifacts) = timeline_summary(connection, case_id, &source.id)?;
    let counts = FileCounts {
        files: DecimalCount(files),
        directories: DecimalCount(directories),
        allocated: DecimalCount(allocated),
        deleted: DecimalCount(deleted),
        unallocated: DecimalCount(unallocated),
        slack: DecimalCount(0),
        artifacts: DecimalCount(artifacts),
        derived_files: DecimalCount(derived_files),
    };
    let notable_results = notable_facet(connection, case_id, &source.id, limit)?;
    let host_name = operating_systems
        .items
        .iter()
        .find_map(|value| value.host_name.clone());
    let geometry_size = if source.kind == "disk-image" {
        std::fs::metadata(&source.canonical_path)
            .ok()
            .map(|value| DecimalCount(value.len()))
    } else {
        None
    };

    let snapshot = DataSourceSummarySnapshot {
        schema_version: "1".into(),
        watermark,
        identity: SourceIdentity {
            id: source.id.clone(),
            case_id: source.case_id.clone(),
            name: source.name.clone(),
            display_path: source.path.clone(),
            kind: summary_source_kind(&source.kind),
            state: summary_source_state(&source.status),
            acquisition_tool: None,
            acquired_at: None,
            added_at: source.created_at.clone(),
            examiner: None,
            host_name,
            time_zone: None,
        },
        geometry: SourceGeometry {
            size_bytes: geometry_size,
            sector_size_bytes: None,
            sector_count: None,
            image_type: None,
            device_model: None,
            device_serial: None,
            partition_table: None,
        },
        hashes: Vec::new(),
        counts,
        volumes: empty_facet(limit),
        file_systems: empty_facet::<FileSystemSummary>(limit),
        file_types,
        operating_systems,
        accounts,
        recent_activity,
        browsers,
        ingest_modules,
        timeline,
        notable_results,
    };
    snapshot.validate().map_err(|error| {
        AppError::Internal(format!("invalid source summary projection: {error}"))
    })?;
    Ok(snapshot)
}

pub(crate) fn project_accounts(
    connection: &Connection,
    case_id: &str,
    sources: &[DataSourceRecord],
    data_source_id: Option<&str>,
) -> AppResult<Vec<AccountAggregate>> {
    let evidence = load_account_evidence(connection, case_id, data_source_id)?;
    let source_names = source_names(sources);
    let mut hosts = HashMap::<String, HostRef>::new();
    let mut realms = HashMap::<String, Realm>::new();
    for artifact in &evidence {
        let attrs = artifact.attributes();
        if artifact.artifact_type == "os.host_identity"
            && let Some(id) = string_attr(attrs, &["id", "host_id"])
        {
            let name = string_attr(attrs, &["name", "hostname"]).unwrap_or_else(|| id.clone());
            hosts.insert(id.clone(), HostRef { id, name });
        }
    }
    for artifact in &evidence {
        let attrs = artifact.attributes();
        if artifact.artifact_type == "os.account_realm"
            && let Some(id) = string_attr(attrs, &["id", "realm_id"])
        {
            let name = string_attr(attrs, &["name", "domain", "machine_sid"])
                .unwrap_or_else(|| id.clone());
            let host =
                string_attr(attrs, &["host_id"]).and_then(|host_id| hosts.get(&host_id).cloned());
            realms.insert(
                id.clone(),
                Realm {
                    id,
                    names: vec![name],
                    address: string_attr(attrs, &["machine_sid", "address"]),
                    scope: RealmScope::Local,
                    scope_confidence: ScopeConfidence::Certain,
                    scope_host: host,
                },
            );
        }
    }

    let mut accounts = BTreeMap::<String, AccountAggregate>::new();
    for artifact in evidence.iter().filter(|artifact| {
        matches!(
            artifact.artifact_type.as_str(),
            "os.account" | "os.account_group"
        )
    }) {
        let attrs = artifact.attributes();
        let sid = string_attr(attrs, &["sid", "target_user_sid", "user_sid"]);
        let login = string_attr(
            attrs,
            &[
                "username",
                "login_name",
                "target_user_name",
                "user_name",
                "name",
            ],
        );
        // Semantic EVTX account-creation facts can lack a stable identity. Keep
        // those available as associations/events, but do not pollute the
        // first-class account list unless the parser supplied an ID or SID.
        // A Windows SID is the canonical durable identity. Parser-provided IDs
        // are a fallback only when no SID exists, so secret and metadata
        // producers converge on the same OS-user account.
        let Some(account_id) = sid
            .as_ref()
            .map(|value| format!("windows:sid:{value}"))
            .or_else(|| string_attr(attrs, &["id", "account_id"]))
        else {
            continue;
        };
        let account_type = parse_account_type(
            string_attr(attrs, &["account_type", "type"]).as_deref(),
            attrs,
        );
        let identifier = sid
            .clone()
            .map(|value| AccountIdentifier {
                kind: IdentifierKind::Sid,
                value,
                primary: true,
            })
            .or_else(|| {
                login.clone().map(|value| AccountIdentifier {
                    kind: IdentifierKind::Login,
                    value,
                    primary: true,
                })
            });
        let realm_id = string_attr(attrs, &["realm_id"]);
        let domain = string_attr(attrs, &["target_domain_name", "domain"]);
        let realm = realm_id
            .as_ref()
            .and_then(|id| realms.get(id).cloned())
            .or_else(|| {
                domain.as_ref().map(|name| Realm {
                    id: format!("windows:domain:{}", stable_token(name)),
                    names: vec![name.clone()],
                    address: None,
                    scope: RealmScope::Domain,
                    scope_confidence: ScopeConfidence::Likely,
                    scope_host: None,
                })
            })
            .unwrap_or_else(|| fallback_realm(artifact, &source_names));
        let artifact_hosts = string_attr(attrs, &["host_id"])
            .and_then(|id| hosts.get(&id).cloned())
            .into_iter()
            .collect::<Vec<_>>();
        let status = parse_account_status(string_attr(attrs, &["status"]).as_deref());
        let created_at = artifact
            .timestamp
            .as_deref()
            .and_then(parse_epoch)
            .or_else(|| timestamp_epoch(attrs, "account_created"));
        let entry = accounts
            .entry(account_id.clone())
            .or_insert_with(|| AccountAggregate {
                summary: AccountRecordSummary {
                    id: account_id,
                    object_id: None,
                    login_name: login.clone(),
                    full_name: string_attr(attrs, &["full_name", "display_name"]),
                    account_type,
                    status,
                    primary_identifier: identifier.clone(),
                    realm,
                    hosts: artifact_hosts.clone(),
                    attribute_count: 0,
                    file_count: 0,
                    artifact_count: 0,
                },
                identifiers: identifier.clone().into_iter().collect(),
                created_at,
                evidence: Vec::new(),
                attribute_names: BTreeSet::new(),
                file_ids: BTreeSet::new(),
            });
        if entry.summary.login_name.is_none() {
            entry.summary.login_name = login;
        }
        if entry.summary.full_name.is_none() {
            entry.summary.full_name = string_attr(attrs, &["full_name", "display_name"]);
        }
        if entry.summary.primary_identifier.is_none() {
            entry.summary.primary_identifier = identifier.clone();
        }
        if let Some(identifier) = identifier
            && !entry.identifiers.iter().any(|candidate| {
                candidate.kind == identifier.kind && candidate.value == identifier.value
            })
        {
            entry.identifiers.push(identifier);
        }
        for host in artifact_hosts {
            if !entry
                .summary
                .hosts
                .iter()
                .any(|candidate| candidate.id == host.id)
            {
                entry.summary.hosts.push(host);
            }
        }
        entry.created_at = entry.created_at.or(created_at);
        entry.attribute_names.extend(attrs.keys().cloned());
        if let Some(file_id) = artifact.file_id.as_ref() {
            entry.file_ids.insert(file_id.clone());
        }
        entry.evidence.push(artifact.clone());
    }
    for account in accounts.values_mut() {
        account.summary.attribute_count = account.attribute_names.len() as u64;
        account.summary.file_count = account.file_ids.len() as u64;
        account.summary.artifact_count = account.evidence.len() as u64;
    }
    Ok(accounts.into_values().collect())
}

fn load_account_evidence(
    connection: &Connection,
    case_id: &str,
    data_source_id: Option<&str>,
) -> AppResult<Vec<ProjectionArtifact>> {
    let placeholders = ACCOUNT_ARTIFACT_TYPES
        .iter()
        .map(|_| "?")
        .collect::<Vec<_>>()
        .join(",");
    let mut sql = format!(
        "SELECT id,data_source_id,file_id,artifact_type,title,source,event_timestamp,details_json,parser_id,parser_version,provenance_json \
         FROM artifacts WHERE case_id=? AND COALESCE(is_current,TRUE)=TRUE AND artifact_type IN ({placeholders})"
    );
    let mut values = vec![DuckValue::Text(case_id.into())];
    values.extend(
        ACCOUNT_ARTIFACT_TYPES
            .iter()
            .map(|value| DuckValue::Text((*value).into())),
    );
    if let Some(source) = data_source_id {
        sql.push_str(" AND data_source_id=?");
        values.push(DuckValue::Text(source.into()));
    }
    sql.push_str(" ORDER BY id LIMIT ?");
    values.push(DuckValue::BigInt((MAX_ACCOUNT_EVIDENCE + 1) as i64));
    let mut statement = connection.prepare(&sql)?;
    let rows = statement.query_map(params_from_iter(values), map_projection_artifact)?;
    let artifacts = rows.collect::<Result<Vec<_>, _>>()?;
    if artifacts.len() > MAX_ACCOUNT_EVIDENCE {
        return Err(AppError::Unavailable(format!(
            "account artifact projection exceeded the {MAX_ACCOUNT_EVIDENCE}-row safety cap"
        )));
    }
    Ok(artifacts)
}

fn is_json_literal_safe(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
}

fn load_matching_association_artifacts(
    connection: &Connection,
    case_id: &str,
    data_source_id: Option<&str>,
    account_id: &str,
    sid: Option<&str>,
    login: Option<&str>,
) -> AppResult<Vec<ProjectionArtifact>> {
    let mut prefilter_clauses = Vec::new();
    let mut prefilter_values = Vec::new();
    if is_json_literal_safe(account_id) {
        prefilter_clauses.push("contains(details_json,?)".to_owned());
        prefilter_values.push(DuckValue::Text(account_id.into()));
    } else {
        prefilter_clauses.push(
            "(contains(details_json,'\"account_id\"') OR contains(details_json,'\"group_id\"') OR contains(details_json,'\"id\"'))"
                .to_owned(),
        );
    }
    if let Some(sid) = sid {
        if is_json_literal_safe(sid) {
            prefilter_clauses.push("contains(details_json,?)".to_owned());
            prefilter_values.push(DuckValue::Text(sid.into()));
        } else {
            prefilter_clauses.push(
                "(contains(details_json,'\"sid\"') OR contains(details_json,'\"user_sid\"') OR contains(details_json,'\"target_user_sid\"') OR contains(details_json,'\"subject_user_sid\"'))"
                    .to_owned(),
            );
        }
    }
    if login.is_some() {
        // Pure ASCII JSON key pre-filter: skips 99.9%+ of non-account
        // artifacts (file.type, MFT, USN, hashes, etc.) with zero false
        // negatives even for Unicode or JSON-escaped login values.
        prefilter_clauses.push(
            "(contains(details_json,'\"username\"') OR contains(details_json,'\"target_user_name\"') OR contains(details_json,'\"subject_user_name\"') OR contains(details_json,'\"login_name\"'))"
                .to_owned(),
        );
    }

    let mut clauses = vec![
        "json_extract_string(details_json,'$.attributes.account_id')=?".to_owned(),
        "json_extract_string(details_json,'$.attributes.group_id')=?".to_owned(),
        "json_extract_string(details_json,'$.attributes.id')=?".to_owned(),
    ];
    let mut match_values = vec![
        DuckValue::Text(account_id.into()),
        DuckValue::Text(account_id.into()),
        DuckValue::Text(account_id.into()),
    ];
    if let Some(sid) = sid {
        for field in ACCOUNT_ASSOCIATION_SID_FIELDS {
            clauses.push(format!(
                "json_extract_string(details_json,'$.attributes.{field}')=?"
            ));
            match_values.push(DuckValue::Text(sid.into()));
        }
    }
    if let Some(login) = login {
        for field in [
            "username",
            "target_user_name",
            "subject_user_name",
            "login_name",
        ] {
            clauses.push(format!(
                "lower(json_extract_string(details_json,'$.attributes.{field}'))=lower(?)"
            ));
            match_values.push(DuckValue::Text(login.into()));
        }
    }
    // Deliberately do not restrict artifact_type: account-scoped evidence such
    // as os.account_credential and os.system_secret is an association, not an
    // account root, and joins safely through account_id or an exact SID.
    // Wrap the JSON extractions inside `CASE WHEN (<SIMD substring prefilter>)`
    // so DuckDB short-circuits and never parses JSON on unrelated artifacts.
    let mut sql = format!(
        "SELECT id,data_source_id,file_id,artifact_type,title,source,event_timestamp,details_json,parser_id,parser_version,provenance_json \
         FROM artifacts WHERE case_id=? AND COALESCE(is_current,TRUE)=TRUE \
         AND CASE WHEN ({}) THEN ({}) ELSE FALSE END",
        prefilter_clauses.join(" OR "),
        clauses.join(" OR ")
    );
    let mut values = vec![DuckValue::Text(case_id.into())];
    values.extend(prefilter_values);
    values.extend(match_values);
    if let Some(source) = data_source_id {
        sql.push_str(" AND data_source_id=?");
        values.push(DuckValue::Text(source.into()));
    }
    sql.push_str(" ORDER BY id LIMIT ?");
    values.push(DuckValue::BigInt((MAX_ACCOUNT_EVIDENCE + 1) as i64));
    let mut statement = connection.prepare(&sql)?;
    let rows = statement.query_map(params_from_iter(values), map_projection_artifact)?;
    let artifacts = rows
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|artifact| {
            !matches!(
                artifact.artifact_type.as_str(),
                "os.account_credential" | "os.system_secret"
            ) || credential_identity_is_consistent(artifact, account_id, sid)
        })
        .collect::<Vec<_>>();
    if artifacts.len() > MAX_ACCOUNT_EVIDENCE {
        return Err(AppError::Unavailable(format!(
            "account association projection exceeded the {MAX_ACCOUNT_EVIDENCE}-row safety cap"
        )));
    }
    Ok(artifacts)
}

fn load_matching_credential_artifacts(
    connection: &Connection,
    case_id: &str,
    data_source_id: Option<&str>,
    member_source_ids: &[String],
    account_id: &str,
    sid: Option<&str>,
    _login: Option<&str>,
    credential_id: Option<&str>,
) -> AppResult<Vec<ProjectionArtifact>> {
    let mut clauses = vec![
        "json_extract_string(details_json,'$.attributes.account_id')=?".to_owned(),
        "json_extract_string(details_json,'$.attributes.id')=?".to_owned(),
    ];
    let mut values = vec![
        DuckValue::Text(case_id.into()),
        DuckValue::Text(account_id.into()),
        DuckValue::Text(account_id.into()),
    ];
    if let Some(sid) = sid {
        for field in ACCOUNT_ASSOCIATION_SID_FIELDS {
            clauses.push(format!(
                "json_extract_string(details_json,'$.attributes.{field}')=?"
            ));
            values.push(DuckValue::Text(sid.into()));
        }
    }
    // Credentials are never associated by login name. Local, domain, and
    // cached-domain principals can share the same username, so credential
    // access requires a canonical account ID or an exact SID.
    let mut sql = format!(
        "SELECT id,data_source_id,file_id,artifact_type,title,source,event_timestamp,details_json,parser_id,parser_version,provenance_json \
         FROM artifacts WHERE case_id=? AND COALESCE(is_current,TRUE)=TRUE \
         AND artifact_type='os.account_credential' AND ({})",
        clauses.join(" OR ")
    );
    if let Some(credential_id) = credential_id {
        sql.push_str(" AND id=?");
        values.push(DuckValue::Text(credential_id.into()));
    }
    if let Some(source) = data_source_id {
        sql.push_str(" AND data_source_id=?");
        values.push(DuckValue::Text(source.into()));
    } else {
        if member_source_ids.is_empty() {
            return Ok(Vec::new());
        }
        sql.push_str(" AND data_source_id IN (");
        sql.push_str(
            &member_source_ids
                .iter()
                .map(|_| "?")
                .collect::<Vec<_>>()
                .join(","),
        );
        sql.push(')');
        values.extend(member_source_ids.iter().cloned().map(DuckValue::Text));
    }
    sql.push_str(" ORDER BY id LIMIT ?");
    values.push(DuckValue::BigInt((MAX_ACCOUNT_EVIDENCE + 1) as i64));
    let mut statement = connection.prepare(&sql)?;
    let rows = statement.query_map(params_from_iter(values), map_projection_artifact)?;
    let artifacts = rows
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|artifact| credential_identity_is_consistent(artifact, account_id, sid))
        .collect::<Vec<_>>();
    if artifacts.len() > MAX_ACCOUNT_EVIDENCE {
        return Err(AppError::Unavailable(format!(
            "account credential projection exceeded the {MAX_ACCOUNT_EVIDENCE}-row safety cap"
        )));
    }
    Ok(artifacts)
}

fn credential_identity_is_consistent(
    artifact: &ProjectionArtifact,
    requested_account_id: &str,
    requested_sid: Option<&str>,
) -> bool {
    let attributes = artifact.attributes();
    let mut has_explicit_identity = false;
    for field in ACCOUNT_ASSOCIATION_ACCOUNT_ID_FIELDS {
        if let Some(account_id) = string_attr(attributes, &[*field]) {
            has_explicit_identity = true;
            if account_id != requested_account_id {
                return false;
            }
        }
    }
    for field in ACCOUNT_ASSOCIATION_SID_FIELDS {
        if let Some(artifact_sid) = string_attr(attributes, &[*field]) {
            has_explicit_identity = true;
            if requested_sid != Some(artifact_sid.as_str()) {
                return false;
            }
        }
    }
    // Secret artifacts must carry an explicit canonical account ID or SID.
    // A matching username is not sufficient: local, domain, and cached-domain
    // principals can legitimately share the same login name.
    has_explicit_identity
}

fn declared_credential_secret_fields(
    attributes: &serde_json::Map<String, Value>,
) -> BTreeSet<String> {
    attributes
        .get("secret_fields")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|field| !field.is_empty())
        .map(str::to_owned)
        .collect()
}

fn declared_credential_secret(declared: &BTreeSet<String>, name: &str) -> bool {
    declared.iter().any(|field| {
        field == name
            || field.strip_prefix(name).is_some_and(|suffix| {
                suffix.starts_with('.') || suffix.starts_with('/') || suffix.starts_with('[')
            })
    })
}

fn credential_secret_kind(name: &str) -> Option<CredentialSecretKind> {
    let key = name.to_ascii_lowercase().replace(['-', '.'], "_");
    let compact = key.replace('_', "");
    let kind = match key.as_str() {
        "password"
        | "password_value"
        | "decrypted_password"
        | "service_password"
        | "machine_password"
        | "machine_account_password_hex" => CredentialSecretKind::Password,
        "password_hint" | "password_hints" | "hint" | "hints" => CredentialSecretKind::PasswordHint,
        "nt_hash" | "nthash" | "current_nt_hash" => CredentialSecretKind::NtHash,
        "lm_hash" | "lmhash" | "current_lm_hash" => CredentialSecretKind::LmHash,
        "nt_history" | "lm_history" | "nt_hash_history" | "lm_hash_history"
        | "password_history" => CredentialSecretKind::Secret,
        "dcc_hash"
        | "dcc2_hash"
        | "dcc_verifier"
        | "dcc2_verifier"
        | "mscache"
        | "mscache_v2"
        | "cached_domain_credential"
        | "cached_domain_verifier"
        | "cached_credential" => CredentialSecretKind::CachedCredential,
        "security_answer"
        | "security_answers"
        | "security_answer_verifier"
        | "security_question_answer"
        | "security_question_answers"
        | "security_question_verifier"
        | "answer"
        | "answers" => CredentialSecretKind::SecurityAnswer,
        "dpapi_machine_key"
        | "dpapi_user_key"
        | "dpapi_unlock_value"
        | "dpapi_machine_unlock"
        | "dpapi_user_unlock" => CredentialSecretKind::DpapiKey,
        "nlkm_key" | "credential_value" | "credential_blob" | "service_secret"
        | "machine_secret" => CredentialSecretKind::Secret,
        "credhist" | "credhist_value" | "credhist_key" => CredentialSecretKind::Secret,
        "vault_secret" | "vault_value" | "vault_password" | "vault_credential" => {
            CredentialSecretKind::Secret
        }
        "value" | "data" | "secret" | "secret_value" | "secret_sha256" | "hash" | "hash_value" => {
            CredentialSecretKind::Secret
        }
        _ if compact == "securityanswer" || compact == "securityanswers" => {
            CredentialSecretKind::SecurityAnswer
        }
        _ if compact == "dpapimachinekey" || compact == "dpapiuserkey" => {
            CredentialSecretKind::DpapiKey
        }
        _ if key.starts_with("dpapi_")
            && (key.contains("key") || key.contains("unlock") || key.contains("value")) =>
        {
            CredentialSecretKind::DpapiKey
        }
        _ if key.starts_with("credhist_") || key.starts_with("vault_") => {
            CredentialSecretKind::Secret
        }
        _ if key.contains("dcc") && key.contains("hash") => CredentialSecretKind::CachedCredential,
        _ if key.contains("history") && (key.contains("hash") || key.contains("password")) => {
            CredentialSecretKind::Secret
        }
        _ if key.ends_with("_password") => CredentialSecretKind::Password,
        _ if key.ends_with("_answer") || key.ends_with("_answers") => {
            CredentialSecretKind::SecurityAnswer
        }
        _ if key.ends_with("_key") => CredentialSecretKind::DpapiKey,
        _ if key.ends_with("_hash") => CredentialSecretKind::Secret,
        _ if key.ends_with("_credential") => CredentialSecretKind::CachedCredential,
        _ => return None,
    };
    Some(kind)
}

fn credential_identity_field(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().replace(['-', '.'], "_").as_str(),
        "account_id"
            | "id"
            | "sid"
            | "account_sid"
            | "user_sid"
            | "target_user_sid"
            | "subject_user_sid"
            | "member_sid"
            | "username"
            | "user_name"
            | "login_name"
            | "account_name"
    )
}

fn credential_metadata_field(name: &str) -> bool {
    let key = name.to_ascii_lowercase().replace(['-', '.'], "_");
    // Credential lists are descriptor-only. Keep this allowlist explicit so a
    // future secret with a metadata-shaped suffix cannot bypass exact reveal.
    matches!(
        key.as_str(),
        "rid"
            | "kind"
            | "credential_kind"
            | "credential_type"
            | "credential_material_type"
            | "record_kind"
            | "password_type"
            | "hash_type"
            | "method"
            | "version"
            | "algorithm"
            | "encoding"
            | "credential_encoding"
            | "hash_encoding"
            | "key_encoding"
            | "secret_encoding"
            | "length"
            | "count"
            | "answer_count"
            | "secret_bytes"
            | "domain"
            | "realm_id"
            | "host_id"
            | "service_name"
            | "cache_record_name"
            | "cached_credential_format"
            | "iteration_count"
            | "status"
            | "state"
            | "nt_hash_state"
            | "lm_hash_state"
            | "password_history_state"
            | "decryption_state"
            | "authenticated"
            | "recovery_authenticated"
            | "downstream_unlock_performed"
            | "secret_value_emitted"
            | "security_question_version"
            | "source_kind"
    )
}

fn borrow_json_value(row: &duckdb::Row<'_>, column: usize) -> duckdb::Result<Value> {
    let value = row.get_ref(column)?;
    let owned;
    let json = match value.as_str() {
        Ok(text) => text,
        Err(_) => {
            owned = row.get::<_, String>(column)?;
            &owned
        }
    };
    Ok(serde_json::from_str(json).unwrap_or_default())
}

fn map_projection_artifact(row: &duckdb::Row<'_>) -> duckdb::Result<ProjectionArtifact> {
    let details = borrow_json_value(row, 7)?;
    let provenance = borrow_json_value(row, 10)?;
    Ok(ProjectionArtifact {
        id: row.get(0)?,
        data_source_id: row.get(1)?,
        file_id: row.get(2)?,
        artifact_type: row.get(3)?,
        title: row.get(4)?,
        source: row.get(5)?,
        timestamp: row.get(6)?,
        details,
        parser_id: row.get(8)?,
        parser_version: row.get(9)?,
        provenance,
    })
}

fn file_type_facet(
    connection: &Connection,
    case_id: &str,
    source_id: &str,
    limit: u16,
) -> AppResult<BoundedFacet<FileTypeBucket>> {
    let mut statement = connection.prepare(
        "SELECT COALESCE(detected_mime_type,mime_type),COUNT(*),SUM(COALESCE(size,0)) \
         FROM files WHERE case_id=? AND data_source_id=? AND kind='file' \
         GROUP BY 1 ORDER BY COUNT(*) DESC,1 ASC",
    )?;
    let rows = statement.query_map(params![case_id, source_id], |row| {
        let mime: String = row.get(0)?;
        Ok((mime, nonnegative(row.get(1)?), nonnegative(row.get(2)?)))
    })?;
    let all = rows.collect::<Result<Vec<_>, _>>()?;
    let total_items = all.len() as u64;
    let other_count = all.iter().skip(limit as usize).map(|value| value.1).sum();
    let items = all
        .into_iter()
        .take(limit as usize)
        .map(|(mime_type, count, bytes)| FileTypeBucket {
            label: mime_type.clone(),
            mime_type: mime_type.clone(),
            count: DecimalCount(count),
            size_bytes: Some(DecimalCount(bytes)),
            navigation: Some(navigation(
                "files",
                source_id,
                vec![("mimeType", mime_type)],
            )),
        })
        .collect();
    Ok(facet(items, total_items, other_count, limit))
}

fn operating_system_facet(
    connection: &Connection,
    case_id: &str,
    source: &DataSourceRecord,
    limit: u16,
) -> AppResult<BoundedFacet<OperatingSystemSummary>> {
    let mut statement = connection.prepare(
        "SELECT id,title,details_json FROM artifacts WHERE case_id=? AND data_source_id=? \
         AND COALESCE(is_current,TRUE)=TRUE AND artifact_type='os.system_info' ORDER BY id",
    )?;
    let rows = statement.query_map(params![case_id, source.id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ))
    })?;
    let mut windows_versions = Vec::new();
    let mut windows_configurations = Vec::new();
    let mut items = Vec::new();
    for row in rows {
        let (id, title, details) = row?;
        let details: Value = serde_json::from_str(&details).unwrap_or_default();
        let attrs = match details.get("attributes").and_then(Value::as_object) {
            Some(attributes) => attributes,
            None => empty_json_object(),
        };
        let family = os_family(string_attr(attrs, &["platform", "os_family"]).as_deref());
        let record_kind = string_attr(attrs, &["record_kind"]);
        let summary = OperatingSystemSummary {
            id,
            family,
            product_name: string_attr(attrs, &["product_name", "name"])
                .filter(|value| !value.trim().is_empty())
                .unwrap_or(title),
            version: string_attr(
                attrs,
                &[
                    "display_version",
                    "release_id",
                    "product_version",
                    "current_version",
                    "version",
                ],
            ),
            architecture: string_attr(attrs, &["architecture_normalized", "architecture"]),
            install_id: string_attr(attrs, &["installation_id", "product_id"]),
            host_name: string_attr(attrs, &["hostname", "host"]),
            confidence: Confidence::Certain,
            evidence_count: DecimalCount(1),
            navigation: Some(navigation(
                "artifacts",
                &source.id,
                vec![("artifactType", "os.system_info".into())],
            )),
        };
        match (family, record_kind.as_deref()) {
            (OsFamily::Windows, Some("windows_version")) => windows_versions.push(summary),
            (OsFamily::Windows, Some("windows_system_configuration")) => {
                windows_configurations.push(summary)
            }
            _ => items.push(summary),
        }
    }

    if let Some(primary) = windows_versions.first_mut() {
        primary.architecture = primary.architecture.take().or_else(|| {
            windows_configurations
                .iter()
                .find_map(|configuration| configuration.architecture.clone())
        });
        primary.host_name = primary.host_name.take().or_else(|| {
            windows_configurations
                .iter()
                .find_map(|configuration| configuration.host_name.clone())
        });
        primary.evidence_count = DecimalCount(
            primary
                .evidence_count
                .0
                .saturating_add(windows_configurations.len() as u64),
        );
        items.extend(windows_versions);
    } else if let Some(mut configuration) = windows_configurations.first().cloned() {
        configuration.product_name = "Windows".into();
        configuration.architecture = windows_configurations
            .iter()
            .find_map(|value| value.architecture.clone());
        configuration.host_name = windows_configurations
            .iter()
            .find_map(|value| value.host_name.clone());
        configuration.evidence_count = DecimalCount(windows_configurations.len() as u64);
        items.push(configuration);
    }

    let total = items.len() as u64;
    let truncated = total > limit as u64;
    items.truncate(limit as usize);
    Ok(BoundedFacet {
        items,
        total_items: DecimalCount(total),
        other_count: DecimalCount(if truncated { total - limit as u64 } else { 0 }),
        limit,
        truncated,
    })
}

fn account_summary(
    accounts: &[AccountAggregate],
    source: &DataSourceRecord,
    limit: u16,
) -> AccountSummary {
    let users = accounts
        .iter()
        .filter(|value| value.summary.account_type == AccountType::User)
        .count() as u64;
    let groups = accounts
        .iter()
        .filter(|value| value.summary.account_type == AccountType::Group)
        .count() as u64;
    let service_accounts = accounts
        .iter()
        .filter(|value| value.summary.account_type == AccountType::Service)
        .count() as u64;
    let disabled = accounts
        .iter()
        .filter(|value| value.summary.status == AccountStatus::Disabled)
        .count() as u64;
    let mut ranked = accounts.iter().collect::<Vec<_>>();
    ranked.sort_by(|left, right| {
        right
            .summary
            .artifact_count
            .cmp(&left.summary.artifact_count)
            .then_with(|| cmp_accounts(left, right))
    });
    let total = ranked.len() as u64;
    let other_count = ranked
        .iter()
        .skip(limit as usize)
        .map(|value| value.summary.artifact_count)
        .sum();
    let items = ranked
        .into_iter()
        .take(limit as usize)
        .map(|account| AccountBucket {
            id: account.summary.id.clone(),
            display_name: account.summary.display_name().into(),
            identifier: account
                .summary
                .primary_identifier
                .as_ref()
                .map(|value| value.value.clone()),
            occurrence_count: DecimalCount(account.summary.artifact_count),
            navigation: Some(navigation(
                "accounts",
                &source.id,
                vec![("accountId", account.summary.id.clone())],
            )),
        })
        .collect();
    AccountSummary {
        total: DecimalCount(accounts.len() as u64),
        users: DecimalCount(users),
        groups: DecimalCount(groups),
        service_accounts: DecimalCount(service_accounts),
        disabled: DecimalCount(disabled),
        top_accounts: facet(items, total, other_count, limit),
        navigation: Some(navigation("accounts", &source.id, Vec::new())),
    }
}

fn artifact_type_facet(
    connection: &Connection,
    case_id: &str,
    source_id: &str,
    pattern: &str,
    limit: u16,
    notable: bool,
) -> AppResult<BoundedFacet<RecentActivityBucket>> {
    let operator = if pattern.ends_with('%') { "LIKE" } else { "=" };
    let projected_type = if pattern == "os.%" {
        "CASE WHEN artifact_type='os.prefetch_execution' AND COALESCE(json_extract_string(details_json,'$.attributes.semantic_type'),json_extract_string(details_json,'$.attributes.semanticType'))='os.program_execution' THEN 'os.program_execution' ELSE artifact_type END"
    } else {
        "artifact_type"
    };
    // The source-summary activity facet includes server-side requests explicitly;
    // their semantic type is not an OS record or browser activity. Keep the
    // supplied pattern bound as data and never broaden inclusion to all web.*.
    let type_predicate = if pattern == "os.%" {
        "(artifact_type LIKE ? OR artifact_type='web.server_request')".to_owned()
    } else {
        format!("artifact_type {operator} ?")
    };
    let sql = format!(
        "SELECT {projected_type},COUNT(*),MAX(event_timestamp) FROM artifacts \
         WHERE case_id=? AND data_source_id=? AND {CURRENT_VISIBLE_ARTIFACT_PREDICATE} \
         AND {type_predicate} GROUP BY 1 ORDER BY COUNT(*) DESC,1 ASC"
    );
    let mut statement = connection.prepare(&sql)?;
    let rows = statement.query_map(params![case_id, source_id, pattern], |row| {
        Ok((
            row.get::<_, String>(0)?,
            nonnegative(row.get(1)?),
            row.get::<_, Option<String>>(2)?,
        ))
    })?;
    let all = rows.collect::<Result<Vec<_>, _>>()?;
    let total = all.len() as u64;
    let other = all.iter().skip(limit as usize).map(|value| value.1).sum();
    let items = all
        .into_iter()
        .take(limit as usize)
        .map(|(artifact_type, count, latest)| RecentActivityBucket {
            id: artifact_type.clone(),
            label: artifact_label(&artifact_type),
            artifact_type: artifact_type.clone(),
            count: DecimalCount(count),
            latest_at: latest,
            navigation: Some(navigation(
                if notable {
                    "analysis-results"
                } else {
                    "artifacts"
                },
                source_id,
                vec![("artifactType", artifact_type)],
            )),
        })
        .collect();
    Ok(facet(items, total, other, limit))
}

fn browser_facet(
    connection: &Connection,
    case_id: &str,
    source_id: &str,
    limit: u16,
) -> AppResult<BoundedFacet<BrowserFamilySummary>> {
    let mut statement = connection.prepare(
        "SELECT COALESCE(NULLIF(json_extract_string(details_json,'$.attributes.browser_family'),''),'unknown'),artifact_type,COUNT(*) \
         FROM artifacts WHERE case_id=? AND data_source_id=? AND COALESCE(is_current,TRUE)=TRUE AND starts_with(lower(artifact_type),'web.') \
         AND artifact_type<>'web.server_request' \
         GROUP BY 1,artifact_type ORDER BY 1,COUNT(*) DESC,artifact_type",
    )?;
    let rows = statement.query_map(params![case_id, source_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            nonnegative(row.get(2)?),
        ))
    })?;
    let mut families = BTreeMap::<String, Vec<(String, u64)>>::new();
    for row in rows {
        let (family, artifact_type, count) = row?;
        families
            .entry(family)
            .or_default()
            .push((artifact_type, count));
    }
    let total = families.len() as u64;
    let mut built = families
        .into_iter()
        .map(|(family, categories)| {
            let artifact_count = categories.iter().map(|value| value.1).sum::<u64>();
            let category_total = categories.len() as u64;
            let category_other = categories
                .iter()
                .skip(limit as usize)
                .map(|value| value.1)
                .sum();
            let category_items = categories
                .into_iter()
                .take(limit as usize)
                .map(|(artifact_type, count)| BrowserCategoryBucket {
                    key: artifact_type.trim_start_matches("web.").into(),
                    label: artifact_label(&artifact_type),
                    artifact_count: DecimalCount(count),
                    evidence_count: DecimalCount(0),
                    navigation: Some(navigation(
                        "web-artifacts",
                        source_id,
                        vec![("artifactType", artifact_type)],
                    )),
                })
                .collect();
            BrowserFamilySummary {
                display_name: artifact_label(&family),
                family: family.clone(),
                profile_count: DecimalCount(0),
                artifact_count: DecimalCount(artifact_count),
                evidence_count: DecimalCount(0),
                categories: facet(category_items, category_total, category_other, limit),
                navigation: Some(navigation(
                    "web-artifacts",
                    source_id,
                    vec![("browserFamily", family)],
                )),
            }
        })
        .collect::<Vec<_>>();
    built.sort_by(|left, right| {
        right
            .artifact_count
            .0
            .cmp(&left.artifact_count.0)
            .then_with(|| left.family.cmp(&right.family))
    });
    let other = built
        .iter()
        .skip(limit as usize)
        .map(|value| value.artifact_count.0)
        .sum();
    built.truncate(limit as usize);
    Ok(facet(built, total, other, limit))
}

fn ingest_module_facet(
    runs: &[ModuleRunRecord],
    source_id: &str,
    limit: u16,
) -> BoundedFacet<IngestModuleSummary> {
    let mut selected = runs
        .iter()
        .filter(|run| run.data_source_id == source_id)
        .map(|run| IngestModuleSummary {
            id: run.id.clone(),
            name: run.technique_id.clone(),
            version: Some(run.technique_version.clone()),
            state: module_state(&run.status),
            phase: Some(run.message.clone()),
            processed: DecimalCount(run.processed),
            total: None,
            started_at: run.started_at.clone(),
            finished_at: run.completed_at.clone(),
            warning_count: DecimalCount(run.warning_count),
            error: run.error.clone(),
            navigation: Some(navigation(
                "ingest-job",
                source_id,
                vec![("moduleRunId", run.id.clone())],
            )),
        })
        .collect::<Vec<_>>();
    selected.sort_by(|left, right| left.id.cmp(&right.id));
    let total = selected.len() as u64;
    let other = selected.len().saturating_sub(limit as usize) as u64;
    selected.truncate(limit as usize);
    facet(selected, total, other, limit)
}

fn timeline_summary(
    connection: &Connection,
    case_id: &str,
    source_id: &str,
) -> AppResult<(TimelineSummary, u64)> {
    let (earliest, latest, count, undated) = connection.query_row(
        &format!(
            "SELECT MIN(event_timestamp),MAX(event_timestamp),COUNT(*),COALESCE(SUM(CASE WHEN event_timestamp IS NULL THEN 1 ELSE 0 END),0) \
             FROM artifacts WHERE case_id=? AND data_source_id=? AND {CURRENT_VISIBLE_ARTIFACT_PREDICATE}"
        ),
        params![case_id, source_id],
        |row| Ok((
            row.get::<_, Option<String>>(0)?,
            row.get::<_, Option<String>>(1)?,
            nonnegative(row.get(2)?),
            nonnegative(row.get(3)?),
        )),
    )?;
    Ok((
        TimelineSummary {
            earliest,
            latest,
            event_count: DecimalCount(count.saturating_sub(undated)),
            undated_count: DecimalCount(undated),
            precision: if count == 0 {
                TimelinePrecision::Unknown
            } else if undated == 0 {
                TimelinePrecision::Exact
            } else {
                TimelinePrecision::Mixed
            },
            navigation: Some(navigation("timeline", source_id, Vec::new())),
        },
        count,
    ))
}

fn notable_facet(
    connection: &Connection,
    case_id: &str,
    source_id: &str,
    limit: u16,
) -> AppResult<BoundedFacet<NotableResultSummary>> {
    let mut statement = connection.prepare(
        "SELECT artifact_type,MIN(title),COUNT(*),MAX(event_timestamp) FROM artifacts \
         WHERE case_id=? AND data_source_id=? AND COALESCE(is_current,TRUE)=TRUE AND starts_with(lower(artifact_type),'analysis.') \
         GROUP BY artifact_type ORDER BY COUNT(*) DESC,artifact_type",
    )?;
    let rows = statement.query_map(params![case_id, source_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            nonnegative(row.get(2)?),
            row.get::<_, Option<String>>(3)?,
        ))
    })?;
    let all = rows.collect::<Result<Vec<_>, _>>()?;
    let total = all.len() as u64;
    let other = all.iter().skip(limit as usize).map(|value| value.2).sum();
    let items = all
        .into_iter()
        .take(limit as usize)
        .map(|(kind, title, count, observed_at)| NotableResultSummary {
            id: kind.clone(),
            title: if title.is_empty() {
                artifact_label(&kind)
            } else {
                title
            },
            reason: artifact_label(&kind),
            severity: notable_severity(&kind),
            result_type: kind.clone(),
            count: DecimalCount(count),
            observed_at,
            navigation: Some(navigation(
                "analysis-results",
                source_id,
                vec![("artifactType", kind)],
            )),
        })
        .collect();
    Ok(facet(items, total, other, limit))
}

fn exact_provenance(artifact: &ProjectionArtifact) -> ExactProvenance {
    let source_path = artifact
        .provenance
        .get("sourcePath")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| Some(artifact.source.clone()));
    let source_name = artifact
        .provenance
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or(&artifact.source)
        .to_owned();
    let source_object_id = artifact
        .provenance
        .get("sourceObjectId")
        .and_then(value_u64);
    let format = artifact
        .provenance
        .get("format")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let locator_text = artifact
        .provenance
        .get("locator")
        .and_then(Value::as_str)
        .unwrap_or("artifact projection");
    let (source_kind, locator) =
        if format.contains("registry") || locator_text.starts_with("registry:") {
            let (key_path, value_name) = parse_registry_locator(locator_text);
            (
                ProvenanceSourceKind::Registry,
                SourceLocator::Registry {
                    hive_path: source_path.clone().unwrap_or_else(|| source_name.clone()),
                    key_path,
                    value_name,
                },
            )
        } else if format.contains("evtx") {
            (
                ProvenanceSourceKind::Artifact,
                SourceLocator::Artifact {
                    artifact_id: artifact.id.clone(),
                    attribute: Some(locator_text.into()),
                },
            )
        } else if let Some(offset) = artifact.provenance.get("byteOffset").and_then(value_u64) {
            (
                ProvenanceSourceKind::File,
                SourceLocator::FileOffset {
                    offset,
                    length: artifact.provenance.get("byteLength").and_then(value_u64),
                },
            )
        } else {
            (
                ProvenanceSourceKind::Artifact,
                SourceLocator::Artifact {
                    artifact_id: artifact.id.clone(),
                    attribute: Some(locator_text.into()),
                },
            )
        };
    ExactProvenance {
        source_object_id,
        source_kind,
        source_name: if source_name.is_empty() {
            artifact.source.clone()
        } else {
            source_name
        },
        source_path,
        module_id: artifact.parser_id.clone(),
        module_version: Some(artifact.parser_version.clone()),
        locator,
        observed_at: artifact.timestamp.as_deref().and_then(parse_epoch),
    }
}

fn parse_registry_locator(locator: &str) -> (String, Option<String>) {
    let locator = locator.strip_prefix("registry:").unwrap_or(locator);
    let (path, value_name) = locator
        .split_once(" value ")
        .map(|(path, value)| {
            let value = value.trim();
            let value = value
                .strip_prefix("Some(\"")
                .and_then(|value| value.strip_suffix("\")"))
                .or_else(|| {
                    value
                        .strip_prefix('"')
                        .and_then(|value| value.strip_suffix('"'))
                })
                .map(str::to_owned);
            (path, value)
        })
        .unwrap_or((locator, None));
    (path.to_owned(), value_name)
}

fn account_instance_type(artifact: &ProjectionArtifact) -> InstanceType {
    match string_attr(artifact.attributes(), &["action", "event_kind"]).as_deref() {
        Some("successful_logon" | "session_logon") => InstanceType::LoggedIn,
        Some("process_created") => InstanceType::Launched,
        _ => InstanceType::Referenced,
    }
}

fn host_from_artifact(artifact: &ProjectionArtifact, known: &[HostRef]) -> Option<HostRef> {
    string_attr(artifact.attributes(), &["host_id"])
        .and_then(|id| known.iter().find(|host| host.id == id).cloned())
        .or_else(|| {
            string_attr(
                artifact.attributes(),
                &["hostname", "computer", "workstation_name"],
            )
            .map(|name| HostRef {
                id: format!("observed-host:{}", stable_token(&name)),
                name,
            })
        })
}

fn attribute_value(value: &Value) -> AttributeValue {
    match value {
        Value::String(value) => AttributeValue::Text(value.clone()),
        Value::Bool(value) => AttributeValue::Boolean(*value),
        Value::Number(value) => value
            .as_i64()
            .map(AttributeValue::Signed)
            .or_else(|| value.as_u64().map(AttributeValue::Unsigned))
            .or_else(|| value.as_f64().map(AttributeValue::Float))
            .unwrap_or_else(|| AttributeValue::Text(value.to_string())),
        Value::Null => AttributeValue::Text("null".into()),
        Value::Array(_) | Value::Object(_) => AttributeValue::Text(value.to_string()),
    }
}

fn fallback_realm(artifact: &ProjectionArtifact, source_names: &HashMap<String, String>) -> Realm {
    Realm {
        id: format!("source-realm:{}", artifact.data_source_id),
        names: vec![
            source_names
                .get(&artifact.data_source_id)
                .cloned()
                .unwrap_or_else(|| artifact.data_source_id.clone()),
        ],
        address: None,
        scope: RealmScope::Local,
        scope_confidence: ScopeConfidence::Inferred,
        scope_host: None,
    }
}

fn parse_account_type(value: Option<&str>, attrs: &serde_json::Map<String, Value>) -> AccountType {
    match value.unwrap_or_default().to_ascii_lowercase().as_str() {
        "user" => AccountType::User,
        "service" | "service-account" => AccountType::Service,
        "group" => AccountType::Group,
        "system" => AccountType::System,
        _ if attrs.contains_key("member_sids") || attrs.contains_key("member_count") => {
            AccountType::Group
        }
        _ => AccountType::Unknown,
    }
}

fn parse_account_status(value: Option<&str>) -> AccountStatus {
    match value.unwrap_or_default().to_ascii_lowercase().as_str() {
        "active" | "enabled" => AccountStatus::Active,
        "disabled" => AccountStatus::Disabled,
        "locked" | "locked-out" => AccountStatus::Locked,
        "expired" => AccountStatus::Expired,
        "deleted" => AccountStatus::Deleted,
        "merged" => AccountStatus::Merged,
        _ => AccountStatus::Unknown,
    }
}

fn timestamp_epoch(attrs: &serde_json::Map<String, Value>, role: &str) -> Option<i64> {
    let timestamp = attrs.get("timestamps")?.get(role)?;
    timestamp
        .get("normalizedUtc")
        .or_else(|| timestamp.get("normalized_utc"))
        .and_then(Value::as_str)
        .and_then(parse_epoch)
}

fn string_attr(attrs: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        attrs.get(*key).and_then(|value| match value {
            Value::String(value) if !value.trim().is_empty() => Some(value.clone()),
            Value::Number(value) => Some(value.to_string()),
            _ => None,
        })
    })
}

fn source_names(sources: &[DataSourceRecord]) -> HashMap<String, String> {
    sources
        .iter()
        .map(|source| (source.id.clone(), source.name.clone()))
        .collect()
}

fn cmp_ascii_ignore_case(left: &str, right: &str) -> std::cmp::Ordering {
    left.bytes()
        .map(|byte| byte.to_ascii_lowercase())
        .cmp(right.bytes().map(|byte| byte.to_ascii_lowercase()))
}

fn cmp_accounts(left: &AccountAggregate, right: &AccountAggregate) -> std::cmp::Ordering {
    cmp_ascii_ignore_case(left.summary.display_name(), right.summary.display_name())
        .then_with(|| left.summary.id.cmp(&right.summary.id))
}

fn account_sort_key(account: &AccountAggregate) -> (String, String) {
    (
        account.summary.display_name().to_ascii_lowercase(),
        account.summary.id.clone(),
    )
}

fn encode_cursor(cursor: ProjectionCursor) -> AppResult<OpaqueCursor> {
    let encoded = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&cursor)?);
    OpaqueCursor::new(encoded)
        .map_err(|error| AppError::Internal(format!("could not create account cursor: {error}")))
}

fn decode_cursor(encoded: &str, scope: &ProjectionCursor) -> AppResult<ProjectionCursor> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| AppError::BadRequest("invalid account cursor".into()))?;
    let cursor: ProjectionCursor = serde_json::from_slice(&bytes)
        .map_err(|_| AppError::BadRequest("invalid account cursor".into()))?;
    let mut expected = scope.clone();
    expected.after_key = cursor.after_key.clone();
    expected.after_id = cursor.after_id.clone();
    if cursor != expected {
        return Err(AppError::BadRequest(
            "account cursor does not match the requested case or filters".into(),
        ));
    }
    Ok(cursor)
}

fn load_file_identities(
    connection: &Connection,
    case_id: &str,
    file_ids: &[&str],
) -> AppResult<HashMap<String, (String, String, String)>> {
    let mut identities = HashMap::with_capacity(file_ids.len());
    for chunk in file_ids.chunks(256) {
        let placeholders = std::iter::repeat_n("?", chunk.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT id,name,relative_path,data_source_id FROM files \
             WHERE case_id=? AND id IN ({placeholders})"
        );
        let mut values = Vec::with_capacity(1 + chunk.len());
        values.push(DuckValue::Text(case_id.to_owned()));
        values.extend(chunk.iter().map(|id| DuckValue::Text((*id).to_owned())));
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map(params_from_iter(values), |row| {
            Ok((
                row.get::<_, String>(0)?,
                (
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ),
            ))
        })?;
        for row in rows {
            let (id, identity) = row?;
            identities.insert(id, identity);
        }
    }
    Ok(identities)
}

fn summary_token(source: &DataSourceRecord, runs: &[ModuleRunRecord], watermark: u64) -> String {
    let mut digest = Sha256::new();
    digest.update(source.case_id.as_bytes());
    digest.update([0]);
    digest.update(source.id.as_bytes());
    digest.update([0]);
    digest.update(source.updated_at.as_bytes());
    digest.update(watermark.to_le_bytes());
    let mut runs = runs
        .iter()
        .filter(|run| run.data_source_id == source.id)
        .collect::<Vec<_>>();
    runs.sort_by(|left, right| left.id.cmp(&right.id));
    for run in runs {
        for value in [
            run.id.as_str(),
            run.status.as_str(),
            run.message.as_str(),
            run.completed_at.as_deref().unwrap_or_default(),
        ] {
            digest.update(value.as_bytes());
            digest.update([0]);
        }
        digest.update(run.processed.to_le_bytes());
        digest.update(run.artifact_count.to_le_bytes());
    }
    let hash = digest.finalize();
    format!("source-summary-v1-{watermark}-{}", hex_prefix(&hash, 16))
}

fn source_incomplete_reasons(source: &DataSourceRecord, runs: &[ModuleRunRecord]) -> Vec<String> {
    let mut reasons = Vec::new();
    match source.status.as_str() {
        "ready" | "complete" => {}
        "failed" => reasons.push(
            source
                .error
                .as_deref()
                .map(|error| format!("data source failed: {error}"))
                .unwrap_or_else(|| "data source failed".into()),
        ),
        "cancelled" => reasons.push("data source ingest was cancelled".into()),
        _ => reasons.push(format!("data source state is {}", source.status)),
    }
    let active = runs
        .iter()
        .filter(|run| run.data_source_id == source.id)
        .filter(|run| {
            matches!(
                run.status.as_str(),
                "queued" | "running" | "ingesting" | "analyzing"
            )
        })
        .count();
    if active > 0 {
        reasons.push(format!("{active} technique run(s) are not terminal"));
    }
    reasons
}

fn hex_prefix(bytes: &[u8], count: usize) -> String {
    bytes
        .iter()
        .take(count)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn summary_source_kind(kind: &str) -> SourceKind {
    match kind {
        "directory" => SourceKind::Directory,
        "disk-image" => SourceKind::DiskImage,
        "physical-drive" => SourceKind::PhysicalDrive,
        "memory-image" => SourceKind::MemoryImage,
        "logical-files" => SourceKind::LogicalFiles,
        _ => SourceKind::Other,
    }
}

fn summary_source_state(status: &str) -> SourceState {
    match status {
        "queued" => SourceState::Queued,
        "ingesting" | "analyzing" | "running" => SourceState::Ingesting,
        "ready" | "complete" => SourceState::Ready,
        "cancelled" => SourceState::Cancelled,
        _ => SourceState::Failed,
    }
}

fn os_family(value: Option<&str>) -> OsFamily {
    let value = value.unwrap_or_default().to_ascii_lowercase();
    if value.contains("windows") {
        OsFamily::Windows
    } else if value.contains("mac") || value.contains("darwin") {
        OsFamily::Macos
    } else if value.contains("linux") {
        OsFamily::Linux
    } else if value.contains("android") {
        OsFamily::Android
    } else if value == "ios" {
        OsFamily::Ios
    } else if value.is_empty() {
        OsFamily::Unknown
    } else {
        OsFamily::Other
    }
}

fn module_state(status: &str) -> ModuleState {
    match status {
        "queued" => ModuleState::Queued,
        "running" | "ingesting" | "analyzing" => ModuleState::Running,
        "complete" | "ready" => ModuleState::Complete,
        "skipped" => ModuleState::Skipped,
        "cancelled" => ModuleState::Cancelled,
        _ => ModuleState::Failed,
    }
}

fn notable_severity(kind: &str) -> NotableSeverity {
    if kind.contains("malware") || kind.contains("credential") {
        NotableSeverity::High
    } else if kind.contains("encryption_detected") {
        NotableSeverity::Medium
    } else if kind.contains("mismatch") || kind.contains("suspected") {
        NotableSeverity::Low
    } else {
        NotableSeverity::Informational
    }
}

fn navigation(kind: &str, source_id: &str, filter: Vec<(&str, String)>) -> NavigationTarget {
    NavigationTarget {
        kind: kind.into(),
        data_source_id: source_id.into(),
        object_id: None,
        filter: filter
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect(),
    }
}

fn artifact_label(value: &str) -> String {
    if value == "web.server_request" {
        return "Server requests".into();
    }
    value
        .trim_start_matches("os.")
        .trim_start_matches("web.")
        .trim_start_matches("analysis.")
        .split(['.', '_', '-'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            chars
                .next()
                .map(|first| first.to_uppercase().collect::<String>() + chars.as_str())
                .unwrap_or_default()
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn empty_facet<T>(limit: u16) -> BoundedFacet<T> {
    facet(Vec::new(), 0, 0, limit)
}

fn facet<T>(items: Vec<T>, total_items: u64, other_count: u64, limit: u16) -> BoundedFacet<T> {
    BoundedFacet {
        truncated: total_items > items.len() as u64,
        items,
        total_items: DecimalCount(total_items),
        other_count: DecimalCount(other_count),
        limit,
    }
}

fn parse_epoch(value: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|value| value.timestamp())
}

fn value_u64(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_i64().and_then(|value| u64::try_from(value).ok()))
        .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
}

fn stable_token(value: &str) -> String {
    let mut output = String::new();
    for character in value.chars() {
        if character.is_ascii_alphanumeric() {
            output.push(character.to_ascii_lowercase());
        } else if !output.ends_with('-') {
            output.push('-');
        }
    }
    output.trim_matches('-').to_owned()
}

fn nonnegative(value: i64) -> u64 {
    value.max(0) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn current_and_future_credential_fields_are_always_secret_classified() {
        for (field, kind) in [
            ("nt_hash", CredentialSecretKind::NtHash),
            ("lm_hash", CredentialSecretKind::LmHash),
            ("security_answers", CredentialSecretKind::SecurityAnswer),
            ("service_password", CredentialSecretKind::Password),
            ("dpapi_machine_key", CredentialSecretKind::DpapiKey),
            ("dpapi_user_key", CredentialSecretKind::DpapiKey),
            (
                "machine_account_password_hex",
                CredentialSecretKind::Password,
            ),
            ("nlkm_key", CredentialSecretKind::Secret),
            ("password", CredentialSecretKind::Password),
            ("nt_hash_history", CredentialSecretKind::Secret),
            ("dcc2_hash", CredentialSecretKind::CachedCredential),
            ("password_hint", CredentialSecretKind::PasswordHint),
            (
                "security_answer_verifier",
                CredentialSecretKind::SecurityAnswer,
            ),
            ("dpapi_unlock_value", CredentialSecretKind::DpapiKey),
            (
                "cached_domain_verifier",
                CredentialSecretKind::CachedCredential,
            ),
            ("credential_value", CredentialSecretKind::Secret),
            ("secret_sha256", CredentialSecretKind::Secret),
            ("service_secret", CredentialSecretKind::Secret),
            ("machine_secret", CredentialSecretKind::Secret),
            ("credhist_key", CredentialSecretKind::Secret),
            ("vault_value", CredentialSecretKind::Secret),
        ] {
            assert_eq!(credential_secret_kind(field), Some(kind), "{field}");
            assert!(!credential_metadata_field(field), "{field}");
        }
        for future in [
            "nt_hash_sha256",
            "future_private_bytes",
            "future_private_sha256",
        ] {
            assert!(!credential_metadata_field(future), "{future}");
        }
        for identity in [
            "account_id",
            "id",
            "sid",
            "account_sid",
            "user_sid",
            "target_user_sid",
            "subject_user_sid",
            "member_sid",
            "username",
            "user_name",
            "login_name",
            "account_name",
        ] {
            assert!(credential_identity_field(identity), "{identity}");
            assert!(!credential_metadata_field(identity), "{identity}");
        }
        for metadata in [
            "kind",
            "state",
            "method",
            "version",
            "algorithm",
            "length",
            "count",
        ] {
            assert!(credential_metadata_field(metadata), "{metadata}");
        }
        assert_eq!(credential_secret_kind("future_private_blob"), None);
        assert!(!credential_metadata_field("future_private_blob"));
    }

    fn secret_projection(attributes: serde_json::Map<String, Value>) -> ProjectionArtifact {
        ProjectionArtifact {
            id: "secret".into(),
            data_source_id: "source".into(),
            file_id: None,
            artifact_type: "os.account_credential".into(),
            title: "Credential".into(),
            source: "/source/SAM".into(),
            timestamp: None,
            details: json!({"attributes": attributes}),
            parser_id: "parser".into(),
            parser_version: "1".into(),
            provenance: json!({}),
        }
    }

    #[test]
    fn credential_identity_requires_every_explicit_alias_to_match() {
        let account_id = "windows:sid:S-1-5-21-1000";
        let sid = "S-1-5-21-1000";

        let mut matching = serde_json::Map::new();
        for field in ACCOUNT_ASSOCIATION_ACCOUNT_ID_FIELDS {
            matching.insert((*field).into(), json!(account_id));
        }
        for field in ACCOUNT_ASSOCIATION_SID_FIELDS {
            matching.insert((*field).into(), json!(sid));
        }
        assert!(credential_identity_is_consistent(
            &secret_projection(matching),
            account_id,
            Some(sid),
        ));

        for field in ACCOUNT_ASSOCIATION_ACCOUNT_ID_FIELDS {
            let mut attributes = serde_json::Map::new();
            attributes.insert("account_sid".into(), json!(sid));
            attributes.insert((*field).into(), json!("windows:sid:S-1-5-21-9999"));
            assert!(
                !credential_identity_is_consistent(
                    &secret_projection(attributes),
                    account_id,
                    Some(sid),
                ),
                "conflicting account ID alias {field} was accepted"
            );
        }
        for field in ACCOUNT_ASSOCIATION_SID_FIELDS {
            let mut attributes = serde_json::Map::new();
            attributes.insert("account_id".into(), json!(account_id));
            attributes.insert((*field).into(), json!("S-1-5-21-2222"));
            assert!(
                !credential_identity_is_consistent(
                    &secret_projection(attributes),
                    account_id,
                    Some(sid),
                ),
                "conflicting SID alias {field} was accepted"
            );
        }

        let mut identifierless = serde_json::Map::new();
        identifierless.insert("username".into(), json!("alice"));
        identifierless.insert("dcc2_hash".into(), json!("secret"));
        assert!(!credential_identity_is_consistent(
            &secret_projection(identifierless),
            account_id,
            Some(sid),
        ));
    }

    #[test]
    fn account_association_labels_for_secret_artifacts_ignore_raw_titles() {
        let connection = credential_projection_fixture();
        connection
            .execute(
                "UPDATE artifacts SET title='ASSOCIATION-TITLE-SECRET' WHERE id='credential-a'",
                [],
            )
            .unwrap();
        let page = list_account_associations(
            &connection,
            "case-a",
            &[credential_source("source-a", "case-a")],
            "windows:sid:S-1-5-21-1000",
            &AccountAssociationQuery {
                data_source_id: Some("source-a".into()),
                kind: Some(AssociationKind::Artifact),
                cursor: None,
                limit: 100,
            },
            1,
        )
        .unwrap()
        .unwrap();
        assert!(page.items.iter().any(|item| item.label == "Nt Hash"));
        assert!(
            page.items
                .iter()
                .any(|item| item.label == "Security Answers")
        );
        assert!(
            page.items
                .iter()
                .all(|item| !item.label.contains("ASSOCIATION-TITLE-SECRET"))
        );
        for rejected in [
            "credential-conflicting-identities",
            "credential-conflicting-account-id-aliases",
            "credential-conflicting-sid-aliases",
            "credential-identifierless-dcc",
            "system-secret-conflicting-sid-aliases",
        ] {
            assert!(
                page.items.iter().all(|item| item.id != rejected),
                "{rejected}"
            );
        }
    }

    #[test]
    fn account_association_matching_includes_future_secret_artifacts() {
        // Credential/secret rows remain explicit selected-account associations;
        // they are not account-root evidence used to derive general attributes.
        assert!(!ACCOUNT_ARTIFACT_TYPES.contains(&"os.account_credential"));
        assert!(!ACCOUNT_ARTIFACT_TYPES.contains(&"os.system_secret"));
        assert!(ACCOUNT_ASSOCIATION_SID_FIELDS.contains(&"sid"));
        assert!(ACCOUNT_ASSOCIATION_SID_FIELDS.contains(&"account_sid"));
        assert!(ACCOUNT_ASSOCIATION_SID_FIELDS.contains(&"user_sid"));

        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE artifacts (
                    id VARCHAR, case_id VARCHAR, data_source_id VARCHAR, file_id VARCHAR,
                    artifact_type VARCHAR, title VARCHAR, source VARCHAR,
                    event_timestamp VARCHAR, details_json VARCHAR, parser_id VARCHAR,
                    parser_version VARCHAR, provenance_json VARCHAR, is_current BOOLEAN
                );
                INSERT INTO artifacts VALUES
                    ('credential','case','source',NULL,'os.account_credential','Credential','evidence',NULL,
                     '{\"attributes\":{\"account_id\":\"account-1\"}}','parser','1','{}',TRUE),
                    ('secret','case','source',NULL,'os.system_secret','Secret','evidence',NULL,
                     '{\"attributes\":{\"account_sid\":\"S-1-5-21-1000\"}}','parser','1','{}',TRUE);",
            )
            .unwrap();
        let artifacts = load_matching_association_artifacts(
            &connection,
            "case",
            Some("source"),
            "account-1",
            Some("S-1-5-21-1000"),
            None,
        )
        .unwrap();
        assert_eq!(
            artifacts
                .iter()
                .map(|artifact| artifact.artifact_type.as_str())
                .collect::<Vec<_>>(),
            vec!["os.account_credential", "os.system_secret"]
        );
    }

    fn credential_source(id: &str, case_id: &str) -> DataSourceRecord {
        DataSourceRecord {
            id: id.into(),
            case_id: case_id.into(),
            name: format!("Evidence {id}"),
            path: format!("/{id}"),
            canonical_path: format!("/{id}"),
            kind: "directory".into(),
            status: "ready".into(),
            file_count: 0,
            artifact_count: 0,
            technique_ids: Vec::new(),
            error: None,
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    fn credential_projection_fixture() -> Connection {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE artifacts (
                    id VARCHAR, case_id VARCHAR, data_source_id VARCHAR, file_id VARCHAR,
                    artifact_type VARCHAR, title VARCHAR, source VARCHAR,
                    event_timestamp VARCHAR, details_json VARCHAR, parser_id VARCHAR,
                    parser_version VARCHAR, provenance_json VARCHAR, is_current BOOLEAN
                );",
            )
            .unwrap();
        let rows = [
            (
                "account-root",
                "case-a",
                "source-a",
                "os.account",
                true,
                json!({"sensitivity":"private","attributes":{
                    "id":"parser-local-account", "sid":"S-1-5-21-1000", "username":"alice",
                    "display_name":"Alice Example", "status":"active"
                }}),
            ),
            (
                "credential-a",
                "case-a",
                "source-a",
                "os.account_credential",
                true,
                json!({"sensitivity":"secret","attributes":{
                    "account_id":"windows:sid:S-1-5-21-1000", "credential_kind":"nt-hash",
                    "algorithm":"MD4", "nt_hash":"NT-SECRET-SENTINEL"
                }}),
            ),
            (
                "credential-b",
                "case-a",
                "source-a",
                "os.account_credential",
                true,
                json!({"sensitivity":"secret","attributes":{
                    "account_sid":"S-1-5-21-1000", "credential_kind":"security-answers",
                    "secret_fields":["security_answers", "secret_sha256"],
                    "security_answers":["ANSWER-SECRET-SENTINEL"],
                    "secret_sha256":"DECLARED-HASH-SECRET-SENTINEL",
                    "future_private_blob":"FUTURE-SECRET-SENTINEL",
                    "future_private_bytes":"FUTURE-BYTES-SECRET-SENTINEL"
                }}),
            ),
            (
                "credential-c",
                "case-a",
                "source-a",
                "os.account_credential",
                true,
                json!({"sensitivity":"secret","attributes":{
                    "account_id":"windows:sid:S-1-5-21-1000", "username":"ALICE",
                    "credential_kind":"service-password",
                    "service_password":"PASSWORD-SECRET-SENTINEL"
                }}),
            ),
            (
                "credential-old",
                "case-a",
                "source-a",
                "os.account_credential",
                false,
                json!({"sensitivity":"secret","attributes":{
                    "account_sid":"S-1-5-21-1000", "nt_hash":"OLD-SECRET-SENTINEL"
                }}),
            ),
            (
                "system-secret",
                "case-a",
                "source-a",
                "os.system_secret",
                true,
                json!({"sensitivity":"secret","attributes":{
                    "account_sid":"S-1-5-21-1000", "nlkm_key":"SYSTEM-SECRET-SENTINEL"
                }}),
            ),
            (
                "credential-other-source",
                "case-a",
                "source-b",
                "os.account_credential",
                true,
                json!({"sensitivity":"secret","attributes":{
                    "account_sid":"S-1-5-21-1000", "nt_hash":"OTHER-SOURCE-SENTINEL"
                }}),
            ),
            (
                "credential-stale-source",
                "case-a",
                "source-stale",
                "os.account_credential",
                true,
                json!({"sensitivity":"secret","attributes":{
                    "account_sid":"S-1-5-21-1000", "nt_hash":"STALE-SOURCE-SENTINEL"
                }}),
            ),
            (
                "credential-other-case",
                "case-b",
                "source-a",
                "os.account_credential",
                true,
                json!({"sensitivity":"secret","attributes":{
                    "account_sid":"S-1-5-21-1000", "nt_hash":"OTHER-CASE-SENTINEL"
                }}),
            ),
            (
                "credential-wrong-account",
                "case-a",
                "source-a",
                "os.account_credential",
                true,
                json!({"sensitivity":"secret","attributes":{
                    "account_id":"windows:sid:S-1-5-21-9999", "username":"bob",
                    "nt_hash":"WRONG-ACCOUNT-SENTINEL"
                }}),
            ),
            (
                "credential-same-login-wrong-sid",
                "case-a",
                "source-a",
                "os.account_credential",
                true,
                json!({"sensitivity":"secret","attributes":{
                    "account_sid":"S-1-5-21-2222", "username":"alice",
                    "nt_hash":"SAME-LOGIN-WRONG-SID-SENTINEL"
                }}),
            ),
            (
                "credential-conflicting-identities",
                "case-a",
                "source-a",
                "os.account_credential",
                true,
                json!({"sensitivity":"secret","attributes":{
                    "account_id":"windows:sid:S-1-5-21-1000",
                    "account_sid":"S-1-5-21-2222",
                    "nt_hash":"CONFLICTING-IDENTITY-SENTINEL"
                }}),
            ),
            (
                "credential-conflicting-account-id-aliases",
                "case-a",
                "source-a",
                "os.account_credential",
                true,
                json!({"sensitivity":"secret","attributes":{
                    "account_id":"windows:sid:S-1-5-21-1000",
                    "id":"windows:sid:S-1-5-21-9999",
                    "nt_hash":"CONFLICTING-ACCOUNT-ID-ALIAS-SENTINEL"
                }}),
            ),
            (
                "credential-conflicting-sid-aliases",
                "case-a",
                "source-a",
                "os.account_credential",
                true,
                json!({"sensitivity":"secret","attributes":{
                    "account_sid":"S-1-5-21-1000",
                    "user_sid":"S-1-5-21-2222",
                    "nt_hash":"CONFLICTING-SID-ALIAS-SENTINEL"
                }}),
            ),
            (
                "credential-identifierless-dcc",
                "case-a",
                "source-a",
                "os.account_credential",
                true,
                json!({"sensitivity":"secret","attributes":{
                    "username":"alice", "credential_kind":"cached-domain-credential",
                    "dcc2_hash":"IDENTIFIERLESS-DCC-SENTINEL"
                }}),
            ),
            (
                "system-secret-conflicting-sid-aliases",
                "case-a",
                "source-a",
                "os.system_secret",
                true,
                json!({"sensitivity":"secret","attributes":{
                    "account_sid":"S-1-5-21-1000",
                    "subject_user_sid":"S-1-5-21-2222",
                    "service_password":"CONFLICTING-SYSTEM-SECRET-SENTINEL"
                }}),
            ),
        ];
        for (id, case_id, source_id, artifact_type, current, details) in rows {
            connection
                .execute(
                    "INSERT INTO artifacts VALUES (?,?,?,NULL,?,?,?,NULL,?,?,?,'{}',?)",
                    params![
                        id,
                        case_id,
                        source_id,
                        artifact_type,
                        artifact_type,
                        format!("/{source_id}/SAM"),
                        details.to_string(),
                        "org.martyrdom.windows.account-secrets",
                        "0.1.0",
                        current
                    ],
                )
                .unwrap();
        }
        connection
    }

    #[test]
    fn account_credentials_are_scoped_current_typed_and_cursor_bounded() {
        let connection = credential_projection_fixture();
        let sources = vec![
            credential_source("source-a", "case-a"),
            credential_source("source-b", "case-a"),
        ];
        let first = list_account_credentials(
            &connection,
            "case-a",
            &sources,
            "windows:sid:S-1-5-21-1000",
            &AccountCredentialQuery {
                data_source_id: Some("source-a".into()),
                cursor: None,
                limit: 2,
            },
            17,
        )
        .unwrap()
        .unwrap();
        assert_eq!(first.total, Some(3));
        assert_eq!(first.items.len(), 2);
        assert_eq!(first.as_of.as_deref(), Some("17"));
        assert_eq!(first.items[0].id, "credential-a");
        assert_eq!(first.items[0].account_id, "windows:sid:S-1-5-21-1000");
        assert_eq!(first.items[0].metadata["algorithm"], "MD4");
        assert_eq!(
            first.items[0].secret_fields[0].kind,
            CredentialSecretKind::NtHash
        );
        assert!(!format!("{:?}", first.items).contains("SECRET-SENTINEL"));
        let serialized = serde_json::to_string(&first.items).unwrap();
        assert!(!serialized.contains("SECRET-SENTINEL"));
        assert!(!serialized.contains("NT-SECRET-SENTINEL"));
        let declared_summary = first
            .items
            .iter()
            .find(|credential| credential.id == "credential-b")
            .unwrap();
        assert!(
            declared_summary
                .secret_fields
                .iter()
                .any(|field| field.name == "secret_sha256")
        );
        assert!(!declared_summary.metadata.contains_key("secret_sha256"));
        assert!(
            !declared_summary
                .metadata
                .contains_key("future_private_bytes")
        );
        assert!(!declared_summary.metadata.contains_key("secret_fields"));
        assert!(!first.items.iter().any(|row| {
            row.metadata
                .values()
                .any(|value| value.to_string().contains("SECRET-SENTINEL"))
        }));
        let second = list_account_credentials(
            &connection,
            "case-a",
            &sources,
            "windows:sid:S-1-5-21-1000",
            &AccountCredentialQuery {
                data_source_id: Some("source-a".into()),
                cursor: first.next_cursor.map(|cursor| cursor.expose().to_owned()),
                limit: 2,
            },
            17,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            second
                .items
                .iter()
                .map(|row| row.id.as_str())
                .collect::<Vec<_>>(),
            vec!["credential-c"]
        );
        assert!(second.next_cursor.is_none());
        let ids = first
            .items
            .iter()
            .chain(&second.items)
            .map(|row| row.id.as_str())
            .collect::<Vec<_>>();
        assert!(!ids.contains(&"credential-old"));
        assert!(!ids.contains(&"system-secret"));
        assert!(!ids.contains(&"credential-other-source"));
        assert!(!ids.contains(&"credential-other-case"));
        assert!(!ids.contains(&"credential-stale-source"));
        assert!(!ids.contains(&"credential-wrong-account"));
        assert!(!ids.contains(&"credential-same-login-wrong-sid"));
        assert!(!ids.contains(&"credential-conflicting-identities"));
        assert!(!ids.contains(&"credential-conflicting-account-id-aliases"));
        assert!(!ids.contains(&"credential-conflicting-sid-aliases"));
        assert!(!ids.contains(&"credential-identifierless-dcc"));

        let whole_case = list_account_credentials(
            &connection,
            "case-a",
            &sources,
            "windows:sid:S-1-5-21-1000",
            &AccountCredentialQuery {
                data_source_id: None,
                cursor: None,
                limit: 50,
            },
            17,
        )
        .unwrap()
        .unwrap();
        assert!(
            whole_case
                .items
                .iter()
                .any(|row| row.id == "credential-other-source")
        );
        assert!(
            !whole_case
                .items
                .iter()
                .any(|row| row.id == "credential-stale-source")
        );

        let revealed = get_account_credential(
            &connection,
            "case-a",
            &sources,
            "windows:sid:S-1-5-21-1000",
            "credential-a",
            Some("source-a"),
        )
        .unwrap()
        .unwrap();
        assert_eq!(revealed.secrets.len(), 1);
        assert_eq!(
            revealed.secrets[0].value.expose(),
            &json!("NT-SECRET-SENTINEL")
        );
        assert!(!format!("{revealed:?}").contains("NT-SECRET-SENTINEL"));
        assert!(
            serde_json::to_string(&revealed)
                .unwrap()
                .contains("NT-SECRET-SENTINEL")
        );
        let declared_reveal = get_account_credential(
            &connection,
            "case-a",
            &sources,
            "windows:sid:S-1-5-21-1000",
            "credential-b",
            Some("source-a"),
        )
        .unwrap()
        .unwrap();
        let declared_hash = declared_reveal
            .secrets
            .iter()
            .find(|secret| secret.name == "secret_sha256")
            .unwrap();
        assert_eq!(declared_hash.kind, CredentialSecretKind::Secret);
        assert_eq!(
            declared_hash.value.expose(),
            &json!("DECLARED-HASH-SECRET-SENTINEL")
        );
        assert!(!declared_reveal.metadata.contains_key("secret_sha256"));
        assert!(!declared_reveal.metadata.contains_key("secret_fields"));
        for credential_id in [
            "credential-old",
            "system-secret",
            "credential-other-source",
            "credential-other-case",
            "credential-stale-source",
            "credential-wrong-account",
            "credential-same-login-wrong-sid",
            "credential-conflicting-identities",
            "credential-conflicting-account-id-aliases",
            "credential-conflicting-sid-aliases",
            "credential-identifierless-dcc",
        ] {
            assert!(
                get_account_credential(
                    &connection,
                    "case-a",
                    &sources,
                    "windows:sid:S-1-5-21-1000",
                    credential_id,
                    Some("source-a"),
                )
                .unwrap()
                .is_none(),
                "{credential_id}"
            );
        }
    }

    #[test]
    fn credential_reads_reject_wrong_scope_and_do_not_pollute_attributes() {
        let connection = credential_projection_fixture();
        let sources = vec![credential_source("source-a", "case-a")];
        let missing = list_account_credentials(
            &connection,
            "case-a",
            &sources,
            "windows:sid:S-1-5-21-9999",
            &AccountCredentialQuery {
                data_source_id: Some("source-a".into()),
                cursor: None,
                limit: 50,
            },
            1,
        )
        .unwrap();
        assert!(missing.is_none());
        let wrong_scope = list_account_credentials(
            &connection,
            "case-a",
            &sources,
            "windows:sid:S-1-5-21-1000",
            &AccountCredentialQuery {
                data_source_id: Some("source-b".into()),
                cursor: None,
                limit: 50,
            },
            1,
        );
        assert!(matches!(wrong_scope, Err(AppError::NotFound(_))));
        let attributes = list_account_attributes(
            &connection,
            "case-a",
            &sources,
            "windows:sid:S-1-5-21-1000",
            &AccountChildQuery {
                data_source_id: Some("source-a".into()),
                cursor: None,
                limit: 250,
            },
            1,
        )
        .unwrap()
        .unwrap();
        let serialized = serde_json::to_string(&attributes).unwrap();
        assert!(!serialized.contains("SECRET-SENTINEL"));
        assert!(!attributes.items.iter().any(|attribute| {
            matches!(
                attribute.name.as_str(),
                "nt_hash" | "security_answers" | "service_password"
            )
        }));
    }

    fn server_summary_fixture() -> Connection {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE artifacts (
                id VARCHAR, case_id VARCHAR, data_source_id VARCHAR,
                artifact_type VARCHAR, event_timestamp VARCHAR, details_json VARCHAR,
                is_current BOOLEAN, technique_id VARCHAR, parser_id VARCHAR, file_id VARCHAR
            );",
            )
            .unwrap();
        // Quote-bearing scope identifiers verify parameters remain data. Future
        // timestamps on excluded rows expose scope/currentness predicate leaks.
        let rows = [
            (
                "request-current",
                "case'primary",
                "source'primary",
                "web.server_request",
                "2026-01-01T01:00:00Z",
                Some(true),
                "chromium",
            ),
            (
                "request-null-current",
                "case'primary",
                "source'primary",
                "web.server_request",
                "2026-01-01T02:00:00Z",
                None,
                "server-only",
            ),
            (
                "request-old",
                "case'primary",
                "source'primary",
                "web.server_request",
                "2099-01-01T00:00:00Z",
                Some(false),
                "old",
            ),
            (
                "request-other-source",
                "case'primary",
                "source-other",
                "web.server_request",
                "2100-01-01T00:00:00Z",
                Some(true),
                "other-source",
            ),
            (
                "request-other-case",
                "case-other",
                "source'primary",
                "web.server_request",
                "2200-01-01T00:00:00Z",
                Some(true),
                "other-case",
            ),
            (
                "history-current",
                "case'primary",
                "source'primary",
                "web.history",
                "2025-01-01T00:00:00Z",
                Some(true),
                "chromium",
            ),
            (
                "history-null-current",
                "case'primary",
                "source'primary",
                "web.history",
                "2025-02-01T00:00:00Z",
                None,
                "chromium",
            ),
            (
                "history-old",
                "case'primary",
                "source'primary",
                "web.history",
                "2099-01-01T00:00:00Z",
                Some(false),
                "chromium",
            ),
            (
                "history-other-source",
                "case'primary",
                "source-other",
                "web.history",
                "2100-01-01T00:00:00Z",
                Some(true),
                "other-source",
            ),
            (
                "history-other-case",
                "case-other",
                "source'primary",
                "web.history",
                "2200-01-01T00:00:00Z",
                Some(true),
                "other-case",
            ),
            (
                "cookie",
                "case'primary",
                "source'primary",
                "web.cookie",
                "2025-01-01T00:00:00Z",
                Some(true),
                "chromium",
            ),
            (
                "other-web-exactness",
                "case'primary",
                "source'primary",
                "web.server_request_extra",
                "2025-01-01T00:00:00Z",
                Some(true),
                "future",
            ),
            (
                "system-current",
                "case'primary",
                "source'primary",
                "os.system_info",
                "2025-01-01T00:00:00Z",
                Some(true),
                "unused",
            ),
            (
                "system-old",
                "case'primary",
                "source'primary",
                "os.system_info",
                "2099-01-01T00:00:00Z",
                Some(false),
                "unused",
            ),
            (
                "prefetch",
                "case'primary",
                "source'primary",
                "os.prefetch_execution",
                "2025-01-01T00:00:00Z",
                Some(true),
                "unused",
            ),
            (
                "network",
                "case'primary",
                "source'primary",
                "network.interface",
                "2025-01-01T00:00:00Z",
                Some(true),
                "unused",
            ),
        ];
        for (id, case_id, source_id, artifact_type, timestamp, current, family) in rows {
            let attributes = serde_json::json!({
                "browser_family": family,
                "semantic_type": (artifact_type == "os.prefetch_execution").then_some("os.program_execution"),
            });
            let details = serde_json::json!({"attributes": attributes}).to_string();
            connection
                .execute(
                    "INSERT INTO artifacts VALUES (?,?,?,?,?,?,?,NULL,NULL,NULL)",
                    params![
                        id,
                        case_id,
                        source_id,
                        artifact_type,
                        timestamp,
                        details,
                        current
                    ],
                )
                .unwrap();
        }
        connection
    }

    #[test]
    fn server_requests_are_activity_not_browser_with_exact_scoped_counts_and_navigation() {
        let connection = server_summary_fixture();
        let activity = artifact_type_facet(
            &connection,
            "case'primary",
            "source'primary",
            "os.%",
            12,
            false,
        )
        .unwrap();
        assert_eq!(activity.total_items.0, 3);
        assert_eq!(activity.other_count.0, 0);
        let request = activity
            .items
            .iter()
            .find(|row| row.artifact_type == "web.server_request")
            .unwrap();
        assert_eq!(request.label, "Server requests");
        assert_eq!(request.count.0, 2);
        assert_eq!(request.latest_at.as_deref(), Some("2026-01-01T02:00:00Z"));
        let target = request.navigation.as_ref().unwrap();
        assert_eq!(target.kind, "artifacts");
        assert_eq!(target.data_source_id, "source'primary");
        assert!(target.object_id.is_none());
        assert_eq!(
            target.filter,
            vec![("artifactType".to_owned(), "web.server_request".to_owned())]
        );
        assert!(
            activity
                .items
                .iter()
                .any(|row| row.artifact_type == "os.system_info" && row.count.0 == 1)
        );
        // Preserve the existing prefetch semantic projection, not a new OS alias.
        assert!(
            activity
                .items
                .iter()
                .any(|row| row.artifact_type == "os.program_execution" && row.count.0 == 1)
        );
        assert!(activity.items.iter().all(|row| !matches!(
            row.artifact_type.as_str(),
            "web.history" | "web.cookie" | "web.server_request_extra" | "network.interface"
        )));
    }

    #[test]
    fn server_request_exclusion_preserves_browser_history_categories_and_scope() {
        let connection = server_summary_fixture();
        let browsers = browser_facet(&connection, "case'primary", "source'primary", 12).unwrap();
        assert_eq!(browsers.total_items.0, 2);
        assert_eq!(browsers.other_count.0, 0);
        assert!(!browsers.truncated);
        let chromium = browsers
            .items
            .iter()
            .find(|family| family.family == "chromium")
            .unwrap();
        assert_eq!(chromium.artifact_count.0, 3);
        assert_eq!(chromium.categories.total_items.0, 2);
        let history = chromium
            .categories
            .items
            .iter()
            .find(|category| category.key == "history")
            .unwrap();
        assert_eq!(history.artifact_count.0, 2);
        let target = history.navigation.as_ref().unwrap();
        assert_eq!(target.kind, "web-artifacts");
        assert_eq!(target.data_source_id, "source'primary");
        assert_eq!(
            target.filter,
            vec![("artifactType".to_owned(), "web.history".to_owned())]
        );
        assert!(
            chromium
                .categories
                .items
                .iter()
                .any(|category| category.key == "cookie" && category.artifact_count.0 == 1)
        );
        // The exclusion is exact, not a new blanket policy for unknown web types.
        assert!(browsers.items.iter().any(|family| {
            family.family == "future"
                && family
                    .categories
                    .items
                    .iter()
                    .any(|category| category.key == "server_request_extra")
        }));
        assert!(
            browsers
                .items
                .iter()
                .flat_map(|family| &family.categories.items)
                .all(|category| category.key != "server_request")
        );
        assert!(browsers.items.iter().all(|family| !matches!(
            family.family.as_str(),
            "server-only" | "old" | "other-source" | "other-case"
        )));
    }

    #[test]
    fn server_activity_inclusion_is_explicit_and_preserves_facet_bounds() {
        let connection = server_summary_fixture();
        let exact_history = artifact_type_facet(
            &connection,
            "case'primary",
            "source'primary",
            "web.history",
            12,
            false,
        )
        .unwrap();
        assert_eq!(exact_history.items.len(), 1);
        assert_eq!(exact_history.items[0].artifact_type, "web.history");
        assert_eq!(exact_history.items[0].count.0, 2);
        let bounded = artifact_type_facet(
            &connection,
            "case'primary",
            "source'primary",
            "os.%",
            1,
            false,
        )
        .unwrap();
        assert_eq!(bounded.items.len(), 1);
        assert_eq!(bounded.items[0].artifact_type, "web.server_request");
        assert_eq!(bounded.items[0].count.0, 2);
        assert_eq!(bounded.total_items.0, 3);
        assert_eq!(bounded.other_count.0, 2);
        assert!(bounded.truncated);
    }

    #[test]
    fn projection_cursor_is_scoped_and_opaque() {
        let scope = ProjectionCursor {
            version: CURSOR_VERSION,
            entity: "accounts".into(),
            case_id: "case".into(),
            data_source_id: Some("source".into()),
            account_id: None,
            search: Some("alice".into()),
            realm_id: None,
            host_id: None,
            association_kind: None,
            after_key: String::new(),
            after_id: String::new(),
        };
        let encoded = encode_cursor(ProjectionCursor {
            after_key: "alice".into(),
            after_id: "account-1".into(),
            ..scope.clone()
        })
        .unwrap();
        let decoded = decode_cursor(encoded.expose(), &scope).unwrap();
        assert_eq!(decoded.after_id, "account-1");
        let mut wrong = scope;
        wrong.case_id = "other".into();
        assert!(decode_cursor(encoded.expose(), &wrong).is_err());
    }

    #[test]
    fn registry_locator_becomes_typed_path() {
        assert_eq!(
            parse_registry_locator("registry:SAM\\Domains\\Users\\000003E9 value Some(\"V\")"),
            ("SAM\\Domains\\Users\\000003E9".into(), Some("V".into()))
        );
    }
}
