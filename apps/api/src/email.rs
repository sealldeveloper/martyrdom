use std::collections::{BTreeMap, BTreeSet, HashMap};

use duckdb::{Connection, params_from_iter, types::Value as DuckValue};
use serde_json::Value;

use crate::{
    error::AppResult,
    models::{
        EmailAccountProjection, EmailClientProjection, EmailClientsResponse, EmailFolderProjection,
        EmailIdentityProjection, EmailProfileProjection, EmailProjectionTotals,
    },
    windows::CURRENT_VISIBLE_ARTIFACT_PREDICATE,
};

const MAX_ENTITY_ROWS: usize = 20_000;
const MAX_RELATIONSHIP_ROWS: usize = 50_000;
const MAX_AGGREGATE_ROWS: usize = 50_000;

#[derive(Debug, Clone, Default)]
struct Entity {
    data_source_id: String,
    id: String,
    artifact_type: String,
    client_id: String,
    client_name: String,
    client_key: String,
    profile_id: String,
    profile_name: String,
    profile_path: String,
    account_key: String,
    display_name: Option<String>,
    addresses: Vec<String>,
    server_hostname: Option<String>,
    address: String,
    normalized_address: String,
    folder_key: String,
    folder_name: String,
}

#[derive(Debug, Clone, Default)]
struct MessageAggregate {
    data_source_id: String,
    client_id: String,
    profile_id: String,
    account_id: String,
    folder_id: String,
    messages: u64,
    attachments: u64,
}

#[derive(Debug, Clone, Default)]
struct Counts {
    messages: u64,
    attachments: u64,
}

pub(crate) fn project_email_clients(
    connection: &Connection,
    case_id: &str,
    source_id: Option<&str>,
    watermark: u64,
) -> AppResult<EmailClientsResponse> {
    let (entities, entities_truncated) = load_entities(connection, case_id, source_id)?;
    let (relationships, relationships_truncated) =
        load_relationships(connection, case_id, source_id)?;
    let (message_aggregates, aggregates_truncated) =
        load_message_aggregates(connection, case_id, source_id)?;
    let identity_message_counts = load_identity_message_counts(connection, case_id, source_id)?;

    let mut parent_by_child = HashMap::<(String, String, String), String>::new();
    for (source, relation, parent, child) in relationships {
        parent_by_child
            .entry((source, relation, child))
            .or_insert(parent);
    }

    let mut counts_by_client = HashMap::<(String, String), Counts>::new();
    let mut counts_by_profile = HashMap::<(String, String), Counts>::new();
    let mut counts_by_account = HashMap::<(String, String), Counts>::new();
    let mut counts_by_folder = HashMap::<(String, String), Counts>::new();
    let mut total_messages = 0_u64;
    let mut total_attachments = 0_u64;
    for aggregate in message_aggregates {
        total_messages = total_messages.saturating_add(aggregate.messages);
        total_attachments = total_attachments.saturating_add(aggregate.attachments);
        add_counts(
            &mut counts_by_client,
            (&aggregate.data_source_id, &aggregate.client_id),
            aggregate.messages,
            aggregate.attachments,
        );
        add_counts(
            &mut counts_by_profile,
            (&aggregate.data_source_id, &aggregate.profile_id),
            aggregate.messages,
            aggregate.attachments,
        );
        if !aggregate.account_id.is_empty() {
            add_counts(
                &mut counts_by_account,
                (&aggregate.data_source_id, &aggregate.account_id),
                aggregate.messages,
                aggregate.attachments,
            );
        }
        if !aggregate.folder_id.is_empty() {
            add_counts(
                &mut counts_by_folder,
                (&aggregate.data_source_id, &aggregate.folder_id),
                aggregate.messages,
                aggregate.attachments,
            );
        }
    }

    let mut clients = BTreeMap::<(String, String), Entity>::new();
    let mut profiles = BTreeMap::<(String, String), Entity>::new();
    let mut accounts = BTreeMap::<(String, String), Entity>::new();
    let mut identities = BTreeMap::<(String, String), Entity>::new();
    let mut folders = BTreeMap::<(String, String), Entity>::new();
    for entity in entities {
        let key = (entity.data_source_id.clone(), entity.id.clone());
        match entity.artifact_type.as_str() {
            "email.client" => {
                clients.entry(key).or_insert(entity);
            }
            "email.profile" => {
                profiles.entry(key).or_insert(entity);
            }
            "email.account" => {
                accounts.entry(key).or_insert(entity);
            }
            "email.identity" => {
                identities.entry(key).or_insert(entity);
            }
            "email.folder" => {
                folders.entry(key).or_insert(entity);
            }
            _ => {}
        }
    }

    // Entity rows deliberately carry client/profile context. Create conservative
    // presentation parents when a bounded batch did not repeat the base entity;
    // no identity, address, or account is invented.
    let mut missing_profiles = BTreeMap::new();
    for entity in profiles
        .values()
        .chain(accounts.values())
        .chain(identities.values())
        .chain(folders.values())
    {
        if !entity.client_id.is_empty() {
            clients
                .entry((entity.data_source_id.clone(), entity.client_id.clone()))
                .or_insert_with(|| Entity {
                    data_source_id: entity.data_source_id.clone(),
                    id: entity.client_id.clone(),
                    artifact_type: "email.client".into(),
                    client_id: entity.client_id.clone(),
                    client_name: entity.client_name.clone(),
                    client_key: entity.client_key.clone(),
                    ..Entity::default()
                });
        }
        if !entity.profile_id.is_empty() {
            let profile_key = (entity.data_source_id.clone(), entity.profile_id.clone());
            if !profiles.contains_key(&profile_key) {
                missing_profiles
                    .entry(profile_key)
                    .or_insert_with(|| Entity {
                        data_source_id: entity.data_source_id.clone(),
                        id: entity.profile_id.clone(),
                        artifact_type: "email.profile".into(),
                        client_id: entity.client_id.clone(),
                        client_name: entity.client_name.clone(),
                        profile_id: entity.profile_id.clone(),
                        profile_name: entity.profile_name.clone(),
                        profile_path: entity.profile_path.clone(),
                        ..Entity::default()
                    });
            }
        }
    }
    profiles.extend(missing_profiles);

    // Group the bounded entity batch once. Relationship parents are already
    // first-match per source/child; an account's children are not restricted to
    // its profile, while profile-level orphans are restricted to their own.
    let mut accounts_by_profile = HashMap::<(String, String), Vec<&Entity>>::new();
    let mut identities_by_profile = HashMap::<(String, String), Vec<&Entity>>::new();
    let mut identities_by_account = HashMap::<(String, String), Vec<&Entity>>::new();
    let mut folders_by_profile = HashMap::<(String, String), Vec<&Entity>>::new();
    let mut folders_by_account = HashMap::<(String, String), Vec<&Entity>>::new();
    for account in accounts.values() {
        accounts_by_profile
            .entry((account.data_source_id.clone(), account.profile_id.clone()))
            .or_default()
            .push(account);
    }
    for identity in identities.values() {
        identities_by_profile
            .entry((identity.data_source_id.clone(), identity.profile_id.clone()))
            .or_default()
            .push(identity);
        if let Some(parent) = parent_by_child.get(&(
            identity.data_source_id.clone(),
            "account_has_identity".into(),
            identity.id.clone(),
        )) {
            identities_by_account
                .entry((identity.data_source_id.clone(), parent.clone()))
                .or_default()
                .push(identity);
        }
    }
    for folder in folders.values() {
        folders_by_profile
            .entry((folder.data_source_id.clone(), folder.profile_id.clone()))
            .or_default()
            .push(folder);
        if let Some(parent) = parent_by_child.get(&(
            folder.data_source_id.clone(),
            "account_has_folder".into(),
            folder.id.clone(),
        )) {
            folders_by_account
                .entry((folder.data_source_id.clone(), parent.clone()))
                .or_default()
                .push(folder);
        }
    }

    let mut profiles_by_client = BTreeMap::<(String, String), Vec<EmailProfileProjection>>::new();
    for ((source, profile_id), profile) in &profiles {
        let client_id = if !profile.client_id.is_empty() {
            profile.client_id.clone()
        } else {
            parent_by_child
                .get(&(
                    source.clone(),
                    "client_has_profile".into(),
                    profile_id.clone(),
                ))
                .cloned()
                .unwrap_or_default()
        };
        if client_id.is_empty() {
            continue;
        }

        let mut profile_accounts = Vec::new();
        let mut assigned_identity_ids = BTreeSet::new();
        let mut assigned_folder_ids = BTreeSet::new();
        for account in accounts_by_profile
            .get(&(source.clone(), profile_id.clone()))
            .into_iter()
            .flatten()
        {
            let account_id = &account.id;
            let mut account_identities = Vec::new();
            for identity in identities_by_account
                .get(&(source.clone(), account_id.clone()))
                .into_iter()
                .flatten()
            {
                assigned_identity_ids.insert(identity.id.clone());
                account_identities.push(identity_projection(
                    identity,
                    identity_message_counts
                        .get(&(source.clone(), identity.id.clone()))
                        .copied()
                        .unwrap_or(0),
                ));
            }
            account_identities.sort_by(|left, right| {
                left.normalized_address
                    .cmp(&right.normalized_address)
                    .then_with(|| left.id.cmp(&right.id))
            });

            let mut account_folders = Vec::new();
            for folder in folders_by_account
                .get(&(source.clone(), account_id.clone()))
                .into_iter()
                .flatten()
            {
                assigned_folder_ids.insert(folder.id.clone());
                account_folders.push(folder_projection(
                    folder,
                    counts_by_folder
                        .get(&(source.clone(), folder.id.clone()))
                        .map(|counts| counts.messages)
                        .unwrap_or(0),
                ));
            }
            account_folders.sort_by(|left, right| {
                left.name
                    .to_ascii_lowercase()
                    .cmp(&right.name.to_ascii_lowercase())
                    .then_with(|| left.id.cmp(&right.id))
            });
            let counts = counts_by_account
                .get(&(source.clone(), account_id.clone()))
                .cloned()
                .unwrap_or_default();
            profile_accounts.push(EmailAccountProjection {
                id: account_id.clone(),
                key: account.account_key.clone(),
                display_name: account.display_name.clone(),
                addresses: account.addresses.clone(),
                server_hostname: account.server_hostname.clone(),
                message_count: counts.messages.to_string(),
                attachment_count: counts.attachments.to_string(),
                identities: account_identities,
                folders: account_folders,
            });
        }
        profile_accounts.sort_by(|left, right| {
            left.display_name
                .as_deref()
                .unwrap_or(&left.key)
                .to_ascii_lowercase()
                .cmp(
                    &right
                        .display_name
                        .as_deref()
                        .unwrap_or(&right.key)
                        .to_ascii_lowercase(),
                )
                .then_with(|| left.id.cmp(&right.id))
        });

        let mut profile_identities = identities_by_profile
            .get(&(source.clone(), profile_id.clone()))
            .into_iter()
            .flatten()
            .filter(|identity| !assigned_identity_ids.contains(identity.id.as_str()))
            .map(|identity| {
                identity_projection(
                    identity,
                    identity_message_counts
                        .get(&(source.clone(), identity.id.clone()))
                        .copied()
                        .unwrap_or(0),
                )
            })
            .collect::<Vec<_>>();
        profile_identities.sort_by(|left, right| {
            left.normalized_address
                .cmp(&right.normalized_address)
                .then_with(|| left.id.cmp(&right.id))
        });
        let mut profile_folders = folders_by_profile
            .get(&(source.clone(), profile_id.clone()))
            .into_iter()
            .flatten()
            .filter(|folder| !assigned_folder_ids.contains(folder.id.as_str()))
            .map(|folder| {
                folder_projection(
                    folder,
                    counts_by_folder
                        .get(&(source.clone(), folder.id.clone()))
                        .map(|counts| counts.messages)
                        .unwrap_or(0),
                )
            })
            .collect::<Vec<_>>();
        profile_folders.sort_by(|left, right| {
            left.name
                .to_ascii_lowercase()
                .cmp(&right.name.to_ascii_lowercase())
                .then_with(|| left.id.cmp(&right.id))
        });
        let counts = counts_by_profile
            .get(&(source.clone(), profile_id.clone()))
            .cloned()
            .unwrap_or_default();
        profiles_by_client
            .entry((source.clone(), client_id))
            .or_default()
            .push(EmailProfileProjection {
                id: profile_id.clone(),
                name: profile.profile_name.clone(),
                path: profile.profile_path.clone(),
                message_count: counts.messages.to_string(),
                attachment_count: counts.attachments.to_string(),
                accounts: profile_accounts,
                identities: profile_identities,
                folders: profile_folders,
            });
    }

    let mut output = Vec::new();
    for ((source, client_id), client) in clients {
        let mut client_profiles = profiles_by_client
            .remove(&(source.clone(), client_id.clone()))
            .unwrap_or_default();
        client_profiles.sort_by(|left, right| {
            left.name
                .to_ascii_lowercase()
                .cmp(&right.name.to_ascii_lowercase())
                .then_with(|| left.id.cmp(&right.id))
        });
        let counts = counts_by_client
            .get(&(source.clone(), client_id.clone()))
            .cloned()
            .unwrap_or_default();
        output.push(EmailClientProjection {
            id: client_id,
            data_source_id: source,
            name: client.client_name.clone(),
            key: client.client_key.clone(),
            message_count: counts.messages.to_string(),
            attachment_count: counts.attachments.to_string(),
            profiles: client_profiles,
        });
    }
    output.sort_by(|left, right| {
        left.name
            .to_ascii_lowercase()
            .cmp(&right.name.to_ascii_lowercase())
            .then_with(|| left.data_source_id.cmp(&right.data_source_id))
            .then_with(|| left.id.cmp(&right.id))
    });

    Ok(EmailClientsResponse {
        schema_version: "1".into(),
        watermark: watermark.to_string(),
        totals: EmailProjectionTotals {
            clients: output.len().to_string(),
            profiles: profiles.len().to_string(),
            accounts: accounts.len().to_string(),
            identities: identities.len().to_string(),
            folders: folders.len().to_string(),
            messages: total_messages.to_string(),
            attachments: total_attachments.to_string(),
        },
        clients: output,
        truncated: entities_truncated || relationships_truncated || aggregates_truncated,
    })
}

fn load_entities(
    connection: &Connection,
    case_id: &str,
    source_id: Option<&str>,
) -> AppResult<(Vec<Entity>, bool)> {
    let mut values = vec![DuckValue::Text(case_id.to_owned())];
    let source_clause = if let Some(source_id) = source_id {
        values.push(DuckValue::Text(source_id.to_owned()));
        " AND data_source_id=?"
    } else {
        ""
    };
    values.push(DuckValue::BigInt((MAX_ENTITY_ROWS + 1) as i64));
    let sql = format!(
        "SELECT data_source_id,artifact_type,details_json FROM artifacts \
         WHERE case_id=? AND {CURRENT_VISIBLE_ARTIFACT_PREDICATE}{source_clause} \
           AND artifact_type IN ('email.client','email.profile','email.account','email.identity','email.folder') \
         ORDER BY data_source_id,artifact_type,id LIMIT ?"
    );
    let mut statement = connection.prepare(&sql)?;
    let rows = statement.query_map(params_from_iter(values), |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ))
    })?;
    let mut entities = Vec::new();
    for row in rows {
        let (data_source_id, artifact_type, details) = row?;
        let value: Value = serde_json::from_str(&details).unwrap_or_default();
        let empty_attributes = serde_json::Map::new();
        let attributes = value
            .get("attributes")
            .and_then(Value::as_object)
            .unwrap_or(&empty_attributes);
        let id = string(&attributes, "entity_id");
        if id.is_empty() {
            continue;
        }
        entities.push(Entity {
            data_source_id,
            id,
            artifact_type,
            client_id: string(&attributes, "client_id"),
            client_name: string(&attributes, "client_name"),
            client_key: string(&attributes, "client_key"),
            profile_id: string(&attributes, "profile_id"),
            profile_name: string(&attributes, "profile_name"),
            profile_path: string(&attributes, "profile_path"),
            account_key: string(&attributes, "account_key"),
            display_name: optional_string(&attributes, "display_name"),
            addresses: string_array(&attributes, "email_addresses"),
            server_hostname: optional_string(&attributes, "server_hostname"),
            address: string(&attributes, "address"),
            normalized_address: string(&attributes, "address_normalized"),
            folder_key: string(&attributes, "folder_key"),
            folder_name: optional_string(&attributes, "folder_name").unwrap_or_default(),
        });
    }
    let truncated = entities.len() > MAX_ENTITY_ROWS;
    entities.truncate(MAX_ENTITY_ROWS);
    Ok((entities, truncated))
}

fn load_relationships(
    connection: &Connection,
    case_id: &str,
    source_id: Option<&str>,
) -> AppResult<(Vec<(String, String, String, String)>, bool)> {
    let mut values = vec![DuckValue::Text(case_id.to_owned())];
    let source_clause = if let Some(source_id) = source_id {
        values.push(DuckValue::Text(source_id.to_owned()));
        " AND data_source_id=?"
    } else {
        ""
    };
    values.push(DuckValue::BigInt((MAX_RELATIONSHIP_ROWS + 1) as i64));
    let sql = format!(
        "SELECT data_source_id,\
                COALESCE(json_extract_string(details_json,'$.attributes.relation'),''),\
                COALESCE(json_extract_string(details_json,'$.attributes.source_entity_id'),''),\
                COALESCE(json_extract_string(details_json,'$.attributes.target_entity_id'),'') \
         FROM artifacts WHERE case_id=? AND {CURRENT_VISIBLE_ARTIFACT_PREDICATE}{source_clause} \
           AND artifact_type='email.relationship' ORDER BY data_source_id,id LIMIT ?"
    );
    let mut statement = connection.prepare(&sql)?;
    let rows = statement.query_map(params_from_iter(values), |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    })?;
    let mut relationships = rows.collect::<Result<Vec<_>, _>>()?;
    let truncated = relationships.len() > MAX_RELATIONSHIP_ROWS;
    relationships.truncate(MAX_RELATIONSHIP_ROWS);
    Ok((relationships, truncated))
}

fn load_message_aggregates(
    connection: &Connection,
    case_id: &str,
    source_id: Option<&str>,
) -> AppResult<(Vec<MessageAggregate>, bool)> {
    let mut values = vec![DuckValue::Text(case_id.to_owned())];
    let source_clause = if let Some(source_id) = source_id {
        values.push(DuckValue::Text(source_id.to_owned()));
        " AND data_source_id=?"
    } else {
        ""
    };
    values.push(DuckValue::BigInt((MAX_AGGREGATE_ROWS + 1) as i64));
    let sql = format!(
        "WITH messages AS (\
           SELECT data_source_id,\
                  COALESCE(json_extract_string(details_json,'$.attributes.entity_id'),id) entity_id,\
                  COALESCE(json_extract_string(details_json,'$.attributes.client_id'),'') client_id,\
                  COALESCE(json_extract_string(details_json,'$.attributes.profile_id'),'') profile_id,\
                  COALESCE(json_extract_string(details_json,'$.attributes.account_id'),'') account_id,\
                  COALESCE(json_extract_string(details_json,'$.attributes.folder_id'),'') folder_id,\
                  MAX(COALESCE(TRY_CAST(json_extract_string(details_json,'$.attributes.attachment_count') AS BIGINT),0)) attachments \
           FROM artifacts WHERE case_id=? AND {CURRENT_VISIBLE_ARTIFACT_PREDICATE}{source_clause} \
             AND artifact_type='email.message' \
           GROUP BY data_source_id,entity_id,client_id,profile_id,account_id,folder_id\
         ) \
         SELECT data_source_id,client_id,profile_id,account_id,folder_id,COUNT(*),SUM(attachments) \
         FROM messages GROUP BY data_source_id,client_id,profile_id,account_id,folder_id \
         ORDER BY data_source_id,client_id,profile_id,account_id,folder_id LIMIT ?"
    );
    let mut statement = connection.prepare(&sql)?;
    let rows = statement.query_map(params_from_iter(values), |row| {
        Ok(MessageAggregate {
            data_source_id: row.get(0)?,
            client_id: row.get(1)?,
            profile_id: row.get(2)?,
            account_id: row.get(3)?,
            folder_id: row.get(4)?,
            messages: row.get::<_, i64>(5)?.max(0) as u64,
            attachments: row.get::<_, Option<i64>>(6)?.unwrap_or(0).max(0) as u64,
        })
    })?;
    let mut aggregates = rows.collect::<Result<Vec<_>, _>>()?;
    let truncated = aggregates.len() > MAX_AGGREGATE_ROWS;
    aggregates.truncate(MAX_AGGREGATE_ROWS);
    Ok((aggregates, truncated))
}

fn load_identity_message_counts(
    connection: &Connection,
    case_id: &str,
    source_id: Option<&str>,
) -> AppResult<HashMap<(String, String), u64>> {
    let mut values = vec![DuckValue::Text(case_id.to_owned())];
    let source_clause = if let Some(source_id) = source_id {
        values.push(DuckValue::Text(source_id.to_owned()));
        " AND data_source_id=?"
    } else {
        ""
    };
    let sql = format!(
        "SELECT data_source_id,\
                COALESCE(json_extract_string(details_json,'$.attributes.target_entity_id'),''),\
                COUNT(DISTINCT COALESCE(json_extract_string(details_json,'$.attributes.source_entity_id'),id)) \
         FROM artifacts WHERE case_id=? AND {CURRENT_VISIBLE_ARTIFACT_PREDICATE}{source_clause} \
           AND artifact_type='email.relationship' \
           AND json_extract_string(details_json,'$.attributes.relation')='message_references_identity' \
         GROUP BY data_source_id,COALESCE(json_extract_string(details_json,'$.attributes.target_entity_id'),'')"
    );
    let mut statement = connection.prepare(&sql)?;
    let rows = statement.query_map(params_from_iter(values), |row| {
        Ok((
            (row.get::<_, String>(0)?, row.get::<_, String>(1)?),
            row.get::<_, i64>(2)?.max(0) as u64,
        ))
    })?;
    Ok(rows.collect::<Result<HashMap<_, _>, _>>()?)
}

fn add_counts(
    target: &mut HashMap<(String, String), Counts>,
    key: (&str, &str),
    messages: u64,
    attachments: u64,
) {
    if key.1.is_empty() {
        return;
    }
    let counts = target
        .entry((key.0.to_owned(), key.1.to_owned()))
        .or_default();
    counts.messages = counts.messages.saturating_add(messages);
    counts.attachments = counts.attachments.saturating_add(attachments);
}

fn identity_projection(entity: &Entity, message_count: u64) -> EmailIdentityProjection {
    EmailIdentityProjection {
        id: entity.id.clone(),
        address: entity.address.clone(),
        normalized_address: if entity.normalized_address.is_empty() {
            entity.address.to_ascii_lowercase()
        } else {
            entity.normalized_address.clone()
        },
        display_name: entity.display_name.clone(),
        message_count: message_count.to_string(),
    }
}

fn folder_projection(entity: &Entity, message_count: u64) -> EmailFolderProjection {
    EmailFolderProjection {
        id: entity.id.clone(),
        name: if entity.folder_name.is_empty() {
            entity.folder_key.clone()
        } else {
            entity.folder_name.clone()
        },
        key: entity.folder_key.clone(),
        message_count: message_count.to_string(),
    }
}

fn string(attributes: &serde_json::Map<String, Value>, key: &str) -> String {
    optional_string(attributes, key).unwrap_or_default()
}

fn optional_string(attributes: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    attributes
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

fn string_array(attributes: &serde_json::Map<String, Value>, key: &str) -> Vec<String> {
    attributes
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_email_connection(
        profile_count: usize,
        accounts_per_profile: usize,
        children_per_account: usize,
    ) -> Connection {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE artifacts (
                   case_id VARCHAR, data_source_id VARCHAR, id VARCHAR, artifact_type VARCHAR,
                   details_json VARCHAR, is_current BOOLEAN, technique_id VARCHAR, parser_id VARCHAR, file_id VARCHAR
                 );",
            )
            .unwrap();
        let account_count = profile_count * accounts_per_profile;
        let child_count = account_count * children_per_account;
        let rows = format!(
            r#"
            INSERT INTO artifacts (case_id,data_source_id,id,artifact_type,details_json,is_current)
            VALUES ('case','source-0','client-row','email.client',
                json_object('attributes',json_object('entity_id','client','client_id','client','client_name','Mail Client')),TRUE);
            INSERT INTO artifacts (case_id,data_source_id,id,artifact_type,details_json,is_current)
            SELECT 'case','source-0',printf('profile-row-%04d',i),'email.profile',
              json_object('attributes',json_object('entity_id',printf('profile-%04d',i),
                'client_id','client','profile_id',printf('profile-%04d',i),
                'profile_name',printf('Profile %04d',i))),TRUE
            FROM range(0,{profile_count}) t(i);
            INSERT INTO artifacts (case_id,data_source_id,id,artifact_type,details_json,is_current)
            SELECT 'case','source-0',printf('account-row-%05d',i),'email.account',
              json_object('attributes',json_object('entity_id',printf('account-%05d',i),
                'client_id','client','profile_id',printf('profile-%04d',floor(i/{accounts_per_profile})::BIGINT),
                'account_key',printf('Account %05d',i))),TRUE
            FROM range(0,{account_count}) t(i);
            INSERT INTO artifacts (case_id,data_source_id,id,artifact_type,details_json,is_current)
            SELECT 'case','source-0',printf('identity-row-%06d',i),'email.identity',
              json_object('attributes',json_object('entity_id',printf('identity-%06d',i),
                'client_id','client','profile_id',CASE WHEN i=0 THEN 'profile-0001' ELSE printf('profile-%04d',floor(i/{children_per_account}/{accounts_per_profile})::BIGINT) END,
                'address',printf('User-%06d@example.test',i),
                'address_normalized',printf('user-%06d@example.test',i))),TRUE
            FROM range(0,{child_count}) t(i);
            INSERT INTO artifacts (case_id,data_source_id,id,artifact_type,details_json,is_current)
            SELECT 'case','source-0',printf('folder-row-%06d',i),'email.folder',
              json_object('attributes',json_object('entity_id',printf('folder-%06d',i),
                'client_id','client','profile_id',printf('profile-%04d',floor(i/{children_per_account}/{accounts_per_profile})::BIGINT),
                'folder_key',printf('Folder %06d',i))),TRUE
            FROM range(0,{child_count}) t(i);
            INSERT INTO artifacts (case_id,data_source_id,id,artifact_type,details_json,is_current)
            SELECT 'case','source-0',printf('relation-id-%06d',i),'email.relationship',
              json_object('attributes',json_object('relation','account_has_identity',
                'source_entity_id',CASE WHEN i=1 THEN 'absent-account' ELSE printf('account-%05d',floor(i/{children_per_account})::BIGINT) END,
                'target_entity_id',printf('identity-%06d',i))),TRUE
            FROM range(0,{child_count}) t(i);
            INSERT INTO artifacts (case_id,data_source_id,id,artifact_type,details_json,is_current)
            SELECT 'case','source-0',printf('relation-folder-%06d',i),'email.relationship',
              json_object('attributes',json_object('relation','account_has_folder',
                'source_entity_id',printf('account-%05d',floor(i/{children_per_account})::BIGINT),
                'target_entity_id',printf('folder-%06d',i))),TRUE
            FROM range(0,{child_count}) t(i);
            INSERT INTO artifacts (case_id,data_source_id,id,artifact_type,details_json,is_current)
            VALUES ('case','source-0','zzz-duplicate-parent','email.relationship',
              json_object('attributes',json_object('relation','account_has_identity',
                'source_entity_id','account-00001','target_entity_id','identity-000000')),TRUE);
            INSERT INTO artifacts (case_id,data_source_id,id,artifact_type,details_json,is_current)
            VALUES
              ('case','source-1','other-client','email.client',json_object('attributes',json_object('entity_id','client','client_id','client','client_name','Other Client')),TRUE),
              ('case','source-1','other-profile','email.profile',json_object('attributes',json_object('entity_id','profile-0000','client_id','client','profile_id','profile-0000','profile_name','Other Profile')),TRUE),
              ('case','source-1','other-account','email.account',json_object('attributes',json_object('entity_id','account-00000','client_id','client','profile_id','profile-0000','account_key','Other Account')),TRUE),
              ('case','source-1','other-identity','email.identity',json_object('attributes',json_object('entity_id','identity-000000','client_id','client','profile_id','profile-0000','address','other@example.test')),TRUE),
              ('case','source-1','other-relation','email.relationship',json_object('attributes',json_object('relation','account_has_identity','source_entity_id','account-00000','target_entity_id','identity-000000')),TRUE);
            "#,
        );
        connection.execute_batch(&rows).unwrap();
        connection
    }

    #[test]
    fn email_projection_keeps_cross_profile_orphans_and_scoped_parent_priority() {
        let connection = synthetic_email_connection(4, 2, 2);
        // The first parent for identity-000001 is absent. A later valid parent
        // must not claim it, even though that would appear less orphaned.
        connection.execute_batch(
            "INSERT INTO artifacts (case_id,data_source_id,id,artifact_type,details_json,is_current)
             VALUES ('case','source-0','zzz-second-parent','email.relationship',
                json_object('attributes',json_object('relation','account_has_identity',
                    'source_entity_id','account-00000','target_entity_id','identity-000001')),TRUE);
             UPDATE artifacts SET details_json=json_object('attributes',json_object(
                'entity_id','folder-000000','client_id','client','profile_id','profile-0001',
                'folder_key','Folder 000000'))
             WHERE data_source_id='source-0' AND id='folder-row-000000';
             INSERT INTO artifacts (case_id,data_source_id,id,artifact_type,details_json,is_current)
             VALUES
               ('case','source-0','message-row','email.message',json_object('attributes',json_object(
                   'entity_id','message-1','client_id','client','profile_id','profile-0000',
                   'account_id','account-00000','folder_id','folder-000000','attachment_count','2')),TRUE),
               ('case','source-0','identity-reference','email.relationship',json_object('attributes',json_object(
                   'relation','message_references_identity','source_entity_id','message-1',
                   'target_entity_id','identity-000000')),TRUE);",
        ).unwrap();
        let result = project_email_clients(&connection, "case", None, 7).unwrap();
        assert_eq!(result.totals.profiles, "5");
        assert_eq!(result.totals.accounts, "9");
        assert_eq!(result.totals.identities, "17");
        assert_eq!(result.totals.folders, "16");
        assert_eq!(result.totals.messages, "1");
        assert_eq!(result.totals.attachments, "2");
        let source = result
            .clients
            .iter()
            .find(|client| client.data_source_id == "source-0")
            .unwrap();
        let first = source
            .profiles
            .iter()
            .find(|profile| profile.id == "profile-0000")
            .unwrap();
        let next = source
            .profiles
            .iter()
            .find(|profile| profile.id == "profile-0001")
            .unwrap();
        let first_account = first
            .accounts
            .iter()
            .find(|account| account.id == "account-00000")
            .unwrap();
        let second_account = first
            .accounts
            .iter()
            .find(|account| account.id == "account-00001")
            .unwrap();
        assert!(
            first_account
                .identities
                .iter()
                .any(|identity| identity.id == "identity-000000")
        );
        assert!(
            !second_account
                .identities
                .iter()
                .any(|identity| identity.id == "identity-000000")
        );
        assert!(
            first
                .identities
                .iter()
                .any(|identity| identity.id == "identity-000001")
        );
        assert!(
            !first_account
                .identities
                .iter()
                .any(|identity| identity.id == "identity-000001")
        );
        assert!(
            next.identities
                .iter()
                .any(|identity| identity.id == "identity-000000")
        );
        assert!(
            first_account
                .folders
                .iter()
                .any(|folder| folder.id == "folder-000000" && folder.message_count == "1")
        );
        assert!(
            next.folders
                .iter()
                .any(|folder| folder.id == "folder-000000")
        );
        assert_eq!(
            first_account
                .identities
                .iter()
                .find(|identity| identity.id == "identity-000000")
                .unwrap()
                .message_count,
            "1"
        );
        assert_eq!(first_account.message_count, "1");
        assert_eq!(first_account.attachment_count, "2");
        assert_eq!(first.message_count, "1");
        assert_eq!(source.message_count, "1");
        let other = result
            .clients
            .iter()
            .find(|client| client.data_source_id == "source-1")
            .unwrap();
        assert_eq!(
            other.profiles[0].accounts[0].identities[0].address,
            "other@example.test"
        );
        let scoped = project_email_clients(&connection, "case", Some("source-1"), 7).unwrap();
        assert_eq!(scoped.clients.len(), 1);
        assert_eq!(scoped.clients[0].data_source_id, "source-1");
        assert_eq!(scoped.totals.identities, "1");
    }

    #[test]
    fn email_projection_keeps_context_fallback_and_relationship_profile_parent() {
        let connection = synthetic_email_connection(2, 1, 1);
        connection.execute_batch(
            "INSERT INTO artifacts (case_id,data_source_id,id,artifact_type,details_json,is_current)
             VALUES
               ('case','source-0','orphan-identity','email.identity',json_object('attributes',json_object(
                   'entity_id','orphan','client_id','fallback-client','client_name','Fallback Client',
                   'profile_id','fallback-profile','profile_name','Fallback Profile',
                   'profile_path','/fallback','address','orphan@example.test')),TRUE),
               ('case','source-0','unparented-profile','email.profile',json_object('attributes',json_object(
                   'entity_id','linked-profile','profile_id','linked-profile',
                   'profile_name','Relationship Profile')),TRUE),
               ('case','source-0','linked-profile-relation','email.relationship',json_object('attributes',json_object(
                   'relation','client_has_profile','source_entity_id','client',
                   'target_entity_id','linked-profile')),TRUE);",
        ).unwrap();
        let result = project_email_clients(&connection, "case", None, 7).unwrap();
        let fallback = result
            .clients
            .iter()
            .find(|client| client.id == "fallback-client")
            .unwrap();
        assert_eq!(fallback.name, "Fallback Client");
        assert_eq!(fallback.profiles.len(), 1);
        assert_eq!(fallback.profiles[0].name, "Fallback Profile");
        assert_eq!(fallback.profiles[0].path, "/fallback");
        assert_eq!(fallback.profiles[0].identities[0].id, "orphan");
        let client = result
            .clients
            .iter()
            .find(|client| client.id == "client" && client.data_source_id == "source-0")
            .unwrap();
        assert!(
            client
                .profiles
                .iter()
                .any(|profile| profile.id == "linked-profile")
        );
        assert!(!result.truncated);
    }

    #[test]
    #[ignore = "large synthetic projection profile; run explicitly"]
    fn benchmark_email_projection() {
        use sha2::{Digest, Sha256};
        let connection = synthetic_email_connection(100, 10, 5);
        for iteration in 0..3 {
            let started = std::time::Instant::now();
            let result = project_email_clients(&connection, "case", None, 7).unwrap();
            let elapsed = started.elapsed();
            let json = serde_json::to_vec(&result).unwrap();
            println!(
                "email projection run={iteration} ms={:.3} sha256={:x} clients={} profiles={} accounts={} identities={} folders={}",
                elapsed.as_secs_f64() * 1_000.,
                Sha256::digest(&json),
                result.totals.clients,
                result.totals.profiles,
                result.totals.accounts,
                result.totals.identities,
                result.totals.folders
            );
        }
    }

    #[test]
    fn header_only_metadata_never_counts_as_full_messages_or_attachments() {
        let connection = synthetic_email_connection(1, 1, 1);
        let baseline = project_email_clients(&connection, "case", Some("source-0"), 7).unwrap();
        assert_eq!(baseline.totals.messages, "0");
        assert_eq!(baseline.totals.attachments, "0");
        // Spoof every full-message context field, including a large attachment
        // count. Classification must follow the exact semantic type, not shape.
        connection.execute_batch(
            "INSERT INTO artifacts (case_id,data_source_id,id,artifact_type,details_json,is_current)
             VALUES ('case','source-0','header-row','email.message_headers',
                json_object('attributes',json_object(
                    'entity_id','message-1','client_id','client','profile_id','profile-0000',
                    'account_id','account-00000','folder_id','folder-000000',
                    'attachment_count','999999','body_emitted',FALSE)),TRUE);",
        ).unwrap();
        let headers_only = project_email_clients(&connection, "case", Some("source-0"), 7).unwrap();
        assert_eq!(
            serde_json::to_value(&headers_only).unwrap(),
            serde_json::to_value(&baseline).unwrap()
        );
        // A genuine full-message row with the same entity ID is counted once,
        // with its own attachment metadata rather than the spoofed header value.
        connection.execute_batch(
            "INSERT INTO artifacts (case_id,data_source_id,id,artifact_type,details_json,is_current)
             VALUES ('case','source-0','message-row','email.message',
                json_object('attributes',json_object(
                    'entity_id','message-1','client_id','client','profile_id','profile-0000',
                    'account_id','account-00000','folder_id','folder-000000',
                    'attachment_count','2')),TRUE);",
        ).unwrap();
        let mixed = project_email_clients(&connection, "case", Some("source-0"), 7).unwrap();
        assert_eq!(mixed.totals.messages, "1");
        assert_eq!(mixed.totals.attachments, "2");
        assert_eq!(mixed.clients.len(), 1);
        assert_eq!(mixed.clients[0].message_count, "1");
        assert_eq!(mixed.clients[0].attachment_count, "2");
    }

    #[test]
    fn counts_saturate_and_skip_empty_ids() {
        let mut values = HashMap::new();
        add_counts(&mut values, ("source", ""), 1, 2);
        assert!(values.is_empty());
        add_counts(&mut values, ("source", "account"), u64::MAX, 1);
        add_counts(&mut values, ("source", "account"), 1, u64::MAX);
        let counts = values.get(&("source".into(), "account".into())).unwrap();
        assert_eq!(counts.messages, u64::MAX);
        assert_eq!(counts.attachments, u64::MAX);
    }
}
