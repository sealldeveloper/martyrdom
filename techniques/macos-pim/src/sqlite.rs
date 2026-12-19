use std::{
    collections::HashSet,
    ffi::OsString,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags, params, types::ValueRef};
use serde_json::{Map, Number, Value, json};

use crate::{
    model::{InputMessage, ParseConfig, ParseStats, PluginError},
    parser::{
        ArtifactSink, artifact, check_cancelled, emit_artifact, emit_warning, safe_text, see_record,
    },
};

mod metadata;

const APPLE_UNIX_EPOCH_DELTA: f64 = 978_307_200.0;

pub fn parse_store(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let (_temporary, connection, bytes_read) = open_readonly_store(input, config, cancelled)?;
    connection.execute_batch(
        "PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=OFF;",
    )?;
    let tables = table_names(&connection)?;
    let mut stats = ParseStats {
        bytes_read,
        ..ParseStats::default()
    };
    if tables.contains("ZABCDRECORD") {
        parse_contacts(
            &connection,
            &tables,
            input,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    } else if tables.contains("ZCALENDARITEM")
        && tables.contains("ZATTENDEE")
        && tables.contains("ZALARM")
    {
        parse_calendar(
            &connection,
            &tables,
            input,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    } else {
        metadata::parse(
            &connection,
            &tables,
            input,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    }
    Ok(stats)
}

fn parse_contacts(
    connection: &Connection,
    tables: &HashSet<String>,
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let record_columns = columns(connection, "ZABCDRECORD")?;
    require_columns(&record_columns, &["Z_PK", "Z_ENT"], "ZABCDRECORD")?;
    let entities = entity_hierarchy(connection, tables)?;
    let contact_ids = descendant_entities(&entities, &["ABCDContact"]);
    if contact_ids.is_empty() {
        return Err(PluginError::Malformed(
            "AddressBook schema has no ABCDContact entity in Z_PRIMARYKEY".into(),
        ));
    }
    let wanted = [
        "Z_PK",
        "Z_ENT",
        "ZUNIQUEID",
        "ZFIRSTNAME",
        "ZMIDDLENAME",
        "ZLASTNAME",
        "ZNICKNAME",
        "ZORGANIZATION",
        "ZDEPARTMENT",
        "ZJOBTITLE",
        "ZTITLE",
        "ZSUFFIX",
        "ZCREATIONDATE",
        "ZMODIFICATIONDATE",
        "ZBIRTHDAY",
        "ZEXTERNALUUID",
        "ZNOTE",
    ];
    let selected = existing(&record_columns, &wanted);
    let mut related_queries = Vec::with_capacity(6);
    if let Some(q) = PreparedRelated::prepare(
        connection,
        tables,
        "ZABCDEMAILADDRESS",
        &[
            "ZADDRESS",
            "ZLABEL",
            "ZISPRIMARY",
            "ZISPRIVATE",
            "ZORDERINGINDEX",
            "ZUNIQUEID",
        ],
        "email_addresses",
    )? {
        related_queries.push(q);
    }
    if let Some(q) = PreparedRelated::prepare(
        connection,
        tables,
        "ZABCDPHONENUMBER",
        &[
            "ZFULLNUMBER",
            "ZLABEL",
            "ZISPRIMARY",
            "ZISPRIVATE",
            "ZCOUNTRYCODE",
            "ZEXTENSION",
            "ZORDERINGINDEX",
            "ZUNIQUEID",
        ],
        "phone_numbers",
    )? {
        related_queries.push(q);
    }
    if let Some(q) = PreparedRelated::prepare(
        connection,
        tables,
        "ZABCDURLADDRESS",
        &[
            "ZURL",
            "ZLABEL",
            "ZISPRIMARY",
            "ZISPRIVATE",
            "ZORDERINGINDEX",
            "ZUNIQUEID",
        ],
        "urls",
    )? {
        related_queries.push(q);
    }
    if config.include_contact_addresses {
        if let Some(q) = PreparedRelated::prepare(
            connection,
            tables,
            "ZABCDPOSTALADDRESS",
            &[
                "ZSTREET",
                "ZCITY",
                "ZSUBLOCALITY",
                "ZSTATE",
                "ZREGION",
                "ZZIPCODE",
                "ZCOUNTRYNAME",
                "ZCOUNTRYCODE",
                "ZLABEL",
                "ZISPRIMARY",
                "ZISPRIVATE",
                "ZORDERINGINDEX",
                "ZUNIQUEID",
            ],
            "postal_addresses",
        )? {
            related_queries.push(q);
        }
    }
    if let Some(q) = PreparedRelated::prepare(
        connection,
        tables,
        "ZABCDSOCIALPROFILE",
        &[
            "ZSERVICENAME",
            "ZUSERNAME",
            "ZUSERIDENTIFIER",
            "ZDISPLAYNAME",
            "ZURLSTRING",
            "ZLABEL",
            "ZISPRIMARY",
            "ZISPRIVATE",
            "ZORDERINGINDEX",
            "ZUNIQUEID",
        ],
        "social_profiles",
    )? {
        related_queries.push(q);
    }
    if let Some(q) = PreparedRelated::prepare_by_foreign_key(
        connection,
        tables,
        "ZABCDNOTE",
        &["ZTEXT", "ZUNIQUEID"],
        "notes",
        |name| {
            name == "ZCONTACT"
                || name.ends_with("_CONTACT")
                || name == "ZOWNER"
                || name.ends_with("_OWNER")
        },
    )? {
        related_queries.push(q);
    }

    let sql = format!(
        "SELECT {} FROM \"ZABCDRECORD\" WHERE \"Z_ENT\" IN ({}) ORDER BY \"Z_PK\"",
        select_list(&selected),
        id_list(&contact_ids)
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        see_record(config, stats)?;
        let values = row_map(row, &selected, config.max_text_bytes)?;
        let Some(pk) = integer(&values, "Z_PK") else {
            continue;
        };
        let mut attrs = base_attrs("addressbook_contact");
        transfer_strings(
            &values,
            &mut attrs,
            &[
                ("ZUNIQUEID", "unique_id"),
                ("ZFIRSTNAME", "first_name"),
                ("ZMIDDLENAME", "middle_name"),
                ("ZLASTNAME", "last_name"),
                ("ZNICKNAME", "nickname"),
                ("ZORGANIZATION", "organization"),
                ("ZDEPARTMENT", "department"),
                ("ZJOBTITLE", "job_title"),
                ("ZTITLE", "name_prefix"),
                ("ZSUFFIX", "name_suffix"),
                ("ZEXTERNALUUID", "external_uuid"),
                ("ZNOTE", "note"),
            ],
        );
        add_apple_timestamp(&values, &mut attrs, "ZCREATIONDATE", "creation_time");
        let modified = add_apple_timestamp(
            &values,
            &mut attrs,
            "ZMODIFICATIONDATE",
            "modification_time",
        );
        add_apple_timestamp(&values, &mut attrs, "ZBIRTHDAY", "birthday_time");

        for related in &mut related_queries {
            related.add_to_attrs(pk, config, cancelled, stats, &mut attrs)?;
        }
        attrs.insert("omitted_sensitive_fields".into(), json!([]));
        attrs.insert("field_provenance".into(), json!({"identity":"ZABCDRECORD", "emails":"ZABCDEMAILADDRESS", "phones":"ZABCDPHONENUMBER", "postal_addresses":"ZABCDPOSTALADDRESS", "urls":"ZABCDURLADDRESS", "social_profiles":"ZABCDSOCIALPROFILE", "notes":"ZABCDNOTE"}));
        emit_artifact(
            artifact(
                input,
                "communications.contact",
                "communications",
                modified,
                attrs,
                "sqlite/apple-addressbook-coredata",
                format!("ZABCDRECORD.Z_PK={pk}"),
            ),
            config,
            stats,
            sink,
        )?;
        progress_if_due(config, stats, sink, "parsing macOS contacts")?;
    }
    Ok(())
}

fn parse_calendar(
    connection: &Connection,
    tables: &HashSet<String>,
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let item_columns = columns(connection, "ZCALENDARITEM")?;
    require_columns(&item_columns, &["Z_PK", "Z_ENT"], "ZCALENDARITEM")?;
    let entities = entity_hierarchy(connection, tables)?;
    let event_ids = descendant_entities(&entities, &["Event"]);
    if event_ids.is_empty() {
        return Err(PluginError::Malformed(
            "Calendar schema has no Event entity in Z_PRIMARYKEY".into(),
        ));
    }
    let mut calendar_node_query = PreparedOneMap::prepare(
        connection,
        tables,
        "ZNODE",
        "Z_PK",
        &[
            "Z_PK",
            "ZTITLE",
            "ZUID",
            "ZCOLORSTRING",
            "ZSYMBOLICCOLORNAME",
            "ZTIMEZONESTRING",
            "ZOWNERDISPLAYNAME",
            "ZISEVENTCONTAINER",
            "ZISENABLED",
        ],
    )?;
    let mut location_query = PreparedOneMap::prepare(
        connection,
        tables,
        "ZLOCATION",
        "Z_PK",
        &[
            "Z_PK",
            "ZADDRESS",
            "ZDISPLAYNAME",
            "ZGEOURLSTRING",
            "ZTITLE",
            "ZROUTETYPE",
            "ZRADIUS",
            "ZUUID",
            "ZABURLSTRING",
        ],
    )?;
    let mut attendees_query = PreparedAttendees::prepare(connection)?;
    let mut alarms_query = PreparedAlarms::prepare(connection)?;

    let wanted = [
        "Z_PK",
        "Z_ENT",
        "ZCALENDAR",
        "ZTITLE",
        "ZNOTES",
        "ZSTARTDATE",
        "ZENDDATE",
        "ZCREATIONDATE",
        "ZLASTMODIFIEDDATE",
        "ZDATESTAMP",
        "ZTIMEZONE",
        "ZENDTIMEZONE",
        "ZISALLDAY",
        "ZSTATUS",
        "ZLOCALUID",
        "ZUNIVERSALIDENTIFIER",
        "ZITEMID",
        "ZSHAREDUID",
        "ZRECURRENCERULE",
        "ZURLSTRING",
        "ZORGANIZERADDRESSSTRING",
        "ZORGANIZERCOMMONNAME",
        "ZORGANIZEREMAILADDRESS",
        "ZORGANIZERPHONENUMBER",
        "ZPRIORITY",
        "ZSEQUENCE",
        "ZSTRUCTUREDLOCATION",
        "ZENDLOCATION",
        "ZRECURRENCEENDDATE",
    ];
    let selected = existing(&item_columns, &wanted);
    let sql = format!(
        "SELECT {} FROM \"ZCALENDARITEM\" WHERE \"Z_ENT\" IN ({}) ORDER BY \"Z_PK\"",
        select_list(&selected),
        id_list(&event_ids)
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        see_record(config, stats)?;
        let values = row_map(row, &selected, config.max_text_bytes)?;
        let Some(pk) = integer(&values, "Z_PK") else {
            continue;
        };
        let mut attrs = base_attrs("calendar_event");
        transfer_strings(
            &values,
            &mut attrs,
            &[
                ("ZTITLE", "title"),
                ("ZSTATUS", "status"),
                ("ZLOCALUID", "local_uid"),
                ("ZUNIVERSALIDENTIFIER", "universal_identifier"),
                ("ZITEMID", "item_id"),
                ("ZSHAREDUID", "shared_uid"),
                ("ZRECURRENCERULE", "recurrence_rule"),
                ("ZURLSTRING", "url"),
                ("ZTIMEZONE", "start_timezone"),
                ("ZENDTIMEZONE", "end_timezone"),
                ("ZORGANIZERADDRESSSTRING", "organizer_address"),
                ("ZORGANIZERCOMMONNAME", "organizer_name"),
                ("ZORGANIZEREMAILADDRESS", "organizer_email"),
                ("ZORGANIZERPHONENUMBER", "organizer_phone"),
            ],
        );
        if config.include_event_notes {
            transfer_strings(&values, &mut attrs, &[("ZNOTES", "notes")]);
        }
        transfer_values(
            &values,
            &mut attrs,
            &[
                ("ZISALLDAY", "is_all_day"),
                ("ZPRIORITY", "priority"),
                ("ZSEQUENCE", "sequence"),
            ],
        );
        let start = add_apple_timestamp(&values, &mut attrs, "ZSTARTDATE", "start_time");
        add_apple_timestamp(&values, &mut attrs, "ZENDDATE", "end_time");
        add_apple_timestamp(&values, &mut attrs, "ZCREATIONDATE", "creation_time");
        add_apple_timestamp(
            &values,
            &mut attrs,
            "ZLASTMODIFIEDDATE",
            "modification_time",
        );
        add_apple_timestamp(&values, &mut attrs, "ZDATESTAMP", "date_stamp");
        add_apple_timestamp(
            &values,
            &mut attrs,
            "ZRECURRENCEENDDATE",
            "recurrence_end_time",
        );
        attrs.insert("time_interpretation".into(), json!({"storage_epoch":"Apple absolute seconds since 2001-01-01T00:00:00Z", "normalized_zone":"UTC", "display_zone":"preserved only when the source ZTIMEZONE/ZENDTIMEZONE field is present", "all_day":"ZISALLDAY is preserved; UTC instants are not relabelled as local midnight"}));
        if let (Some(calendar_pk), Some(query)) =
            (integer(&values, "ZCALENDAR"), calendar_node_query.as_mut())
        {
            if let Some(calendar) = query.query_one(calendar_pk, config.max_text_bytes)? {
                attrs.insert("calendar".into(), Value::Object(calendar));
            }
        }
        if let (Some(location_pk), Some(query)) = (
            integer(&values, "ZSTRUCTUREDLOCATION"),
            location_query.as_mut(),
        ) {
            if let Some(location) = query.query_one(location_pk, config.max_text_bytes)? {
                attrs.insert("location".into(), Value::Object(location));
            }
        }
        if let (Some(location_pk), Some(query)) =
            (integer(&values, "ZENDLOCATION"), location_query.as_mut())
        {
            if let Some(location) = query.query_one(location_pk, config.max_text_bytes)? {
                attrs.insert("end_location".into(), Value::Object(location));
            }
        }
        attrs.insert("field_provenance".into(), json!({"event":"ZCALENDARITEM", "calendar":"ZNODE via ZCALENDAR", "location":"ZLOCATION via ZSTRUCTUREDLOCATION/ZENDLOCATION"}));
        emit_artifact(
            artifact(
                input,
                "calendar.event",
                "calendar",
                start,
                attrs,
                "sqlite/apple-calendar-coredata",
                format!("ZCALENDARITEM.Z_PK={pk}"),
            ),
            config,
            stats,
            sink,
        )?;
        if let Some(query) = attendees_query.as_mut() {
            query.parse_for_event(input, pk, config, cancelled, sink, stats)?;
        }
        if let Some(query) = alarms_query.as_mut() {
            query.parse_for_event(input, pk, config, cancelled, sink, stats)?;
        }
        progress_if_due(config, stats, sink, "parsing macOS calendar events")?;
    }
    Ok(())
}

struct PreparedAttendees<'a> {
    selected: Vec<String>,
    statement: rusqlite::Statement<'a>,
}

impl<'a> PreparedAttendees<'a> {
    fn prepare(connection: &'a Connection) -> Result<Option<Self>, PluginError> {
        let cols = columns(connection, "ZATTENDEE")?;
        if !cols.contains("ZEVENT") || !cols.contains("Z_PK") {
            return Ok(None);
        }
        let wanted = [
            "Z_PK",
            "ZADDRESSSTRING",
            "ZCOMMONNAME",
            "ZEMAIL",
            "ZPHONENUMBER",
            "ZROLE",
            "ZSTATUS",
            "ZRSVP",
            "ZTYPE",
            "ZISSELFINVITED",
            "ZINVITERNAME",
            "ZPROPOSALSTATUS",
            "ZPROPOSALSTARTDATE",
            "ZPROPOSALENDDATE",
            "ZSTATUSMODIFIEDDATE",
            "ZSCHEDULEAGENT",
            "ZSCHEDULESTATUS",
        ];
        let selected = existing(&cols, &wanted);
        let sql = format!(
            "SELECT {} FROM \"ZATTENDEE\" WHERE \"ZEVENT\"=?1 ORDER BY \"Z_PK\" LIMIT ?2",
            select_list(&selected)
        );
        let statement = connection.prepare(&sql)?;
        Ok(Some(Self {
            selected,
            statement,
        }))
    }

    fn parse_for_event(
        &mut self,
        input: &InputMessage,
        event_pk: i64,
        config: ParseConfig,
        cancelled: &AtomicBool,
        sink: &mut dyn ArtifactSink,
        stats: &mut ParseStats,
    ) -> Result<(), PluginError> {
        let mut rows = self.statement.query(params![
            event_pk,
            (config.max_related_per_record + 1) as i64
        ])?;
        let mut emitted = 0_u64;
        while let Some(row) = rows.next()? {
            check_cancelled(cancelled)?;
            if emitted >= config.max_related_per_record {
                emit_warning(
                    "RELATED_RECORD_LIMIT",
                    format!(
                        "event {event_pk} has more than {} attendees; remaining attendees were not emitted",
                        config.max_related_per_record
                    ),
                    stats,
                    sink,
                )?;
                break;
            }
            see_record(config, stats)?;
            emitted += 1;
            let values = row_map(row, &self.selected, config.max_text_bytes)?;
            let attendee_pk = integer(&values, "Z_PK").unwrap_or_default();
            let mut attrs = base_attrs("calendar_attendee");
            attrs.insert("event_record_id".into(), Value::from(event_pk));
            transfer_strings(
                &values,
                &mut attrs,
                &[
                    ("ZADDRESSSTRING", "address"),
                    ("ZCOMMONNAME", "common_name"),
                    ("ZEMAIL", "email"),
                    ("ZPHONENUMBER", "phone"),
                    ("ZROLE", "role"),
                    ("ZSTATUS", "status"),
                    ("ZINVITERNAME", "inviter_name"),
                    ("ZPROPOSALSTATUS", "proposal_status"),
                    ("ZSCHEDULEAGENT", "schedule_agent"),
                    ("ZSCHEDULESTATUS", "schedule_status"),
                ],
            );
            transfer_values(
                &values,
                &mut attrs,
                &[
                    ("ZRSVP", "rsvp"),
                    ("ZTYPE", "attendee_type"),
                    ("ZISSELFINVITED", "is_self_invited"),
                ],
            );
            let timestamp = add_apple_timestamp(
                &values,
                &mut attrs,
                "ZSTATUSMODIFIEDDATE",
                "status_modification_time",
            );
            add_apple_timestamp(
                &values,
                &mut attrs,
                "ZPROPOSALSTARTDATE",
                "proposal_start_time",
            );
            add_apple_timestamp(&values, &mut attrs, "ZPROPOSALENDDATE", "proposal_end_time");
            emit_artifact(
                artifact(
                    input,
                    "calendar.attendee",
                    "calendar",
                    timestamp,
                    attrs,
                    "sqlite/apple-calendar-coredata",
                    format!("ZATTENDEE.Z_PK={attendee_pk};ZEVENT={event_pk}"),
                ),
                config,
                stats,
                sink,
            )?;
        }
        Ok(())
    }
}

struct PreparedAlarms<'a> {
    selected: Vec<String>,
    statement: rusqlite::Statement<'a>,
}

impl<'a> PreparedAlarms<'a> {
    fn prepare(connection: &'a Connection) -> Result<Option<Self>, PluginError> {
        let cols = columns(connection, "ZALARM")?;
        if !cols.contains("Z_PK") {
            return Ok(None);
        }
        let relation_columns: Vec<_> = [
            "ZITEMCUSTOMALARM",
            "Z4_ITEMCUSTOMALARM",
            "ZITEMLOCALDEFAULTALARM",
            "Z4_ITEMLOCALDEFAULTALARM",
            "ZITEMSERVERDEFAULTALARM",
            "Z4_ITEMSERVERDEFAULTALARM",
        ]
        .into_iter()
        .filter(|name| cols.contains(*name))
        .collect();
        if relation_columns.is_empty() {
            return Ok(None);
        }
        let wanted = [
            "Z_PK",
            "ZABSOLUTETRIGGER",
            "ZRELATIVETRIGGER",
            "ZACKNOWLEDGED",
            "ZACTION",
            "ZEMAILADDRESS",
            "ZMESSAGE",
            "ZPROXIMITY",
            "ZRELATEDTO",
            "ZSOUND",
            "ZSUBJECT",
            "ZUID",
            "ZURLSTRING",
            "ZISDEFAULTALARM",
            "ZISTIMETOLEAVEALARM",
            "ZTIMETOLEAVEDATE",
            "ZTIMETOLEAVEESTIMATEDTRAVELTIME",
            "ZTIMETOLEAVETRANSPORTTYPE",
        ];
        let selected = existing(&cols, &wanted);
        let predicates = relation_columns
            .iter()
            .map(|name| format!("{}=?1", quote_identifier(name)))
            .collect::<Vec<_>>()
            .join(" OR ");
        let sql = format!(
            "SELECT {} FROM \"ZALARM\" WHERE {predicates} ORDER BY \"Z_PK\" LIMIT ?2",
            select_list(&selected)
        );
        let statement = connection.prepare(&sql)?;
        Ok(Some(Self {
            selected,
            statement,
        }))
    }

    fn parse_for_event(
        &mut self,
        input: &InputMessage,
        event_pk: i64,
        config: ParseConfig,
        cancelled: &AtomicBool,
        sink: &mut dyn ArtifactSink,
        stats: &mut ParseStats,
    ) -> Result<(), PluginError> {
        let mut rows = self.statement.query(params![
            event_pk,
            (config.max_related_per_record + 1) as i64
        ])?;
        let mut emitted = 0_u64;
        while let Some(row) = rows.next()? {
            check_cancelled(cancelled)?;
            if emitted >= config.max_related_per_record {
                emit_warning(
                    "RELATED_RECORD_LIMIT",
                    format!(
                        "event {event_pk} has more than {} alarms; remaining alarms were not emitted",
                        config.max_related_per_record
                    ),
                    stats,
                    sink,
                )?;
                break;
            }
            see_record(config, stats)?;
            emitted += 1;
            let values = row_map(row, &self.selected, config.max_text_bytes)?;
            let alarm_pk = integer(&values, "Z_PK").unwrap_or_default();
            let mut attrs = base_attrs("calendar_alarm");
            attrs.insert("event_record_id".into(), Value::from(event_pk));
            transfer_strings(
                &values,
                &mut attrs,
                &[
                    ("ZACTION", "action"),
                    ("ZEMAILADDRESS", "email"),
                    ("ZMESSAGE", "message"),
                    ("ZPROXIMITY", "proximity"),
                    ("ZRELATEDTO", "related_to"),
                    ("ZSOUND", "sound"),
                    ("ZSUBJECT", "subject"),
                    ("ZUID", "uid"),
                    ("ZURLSTRING", "url"),
                ],
            );
            transfer_values(
                &values,
                &mut attrs,
                &[
                    ("ZRELATIVETRIGGER", "relative_trigger_seconds"),
                    ("ZISDEFAULTALARM", "is_default"),
                    ("ZISTIMETOLEAVEALARM", "is_time_to_leave"),
                    (
                        "ZTIMETOLEAVEESTIMATEDTRAVELTIME",
                        "estimated_travel_seconds",
                    ),
                    ("ZTIMETOLEAVETRANSPORTTYPE", "transport_type"),
                ],
            );
            let timestamp = add_apple_timestamp(
                &values,
                &mut attrs,
                "ZABSOLUTETRIGGER",
                "absolute_trigger_time",
            );
            add_apple_timestamp(&values, &mut attrs, "ZACKNOWLEDGED", "acknowledged_time");
            add_apple_timestamp(
                &values,
                &mut attrs,
                "ZTIMETOLEAVEDATE",
                "time_to_leave_time",
            );
            emit_artifact(
                artifact(
                    input,
                    "calendar.alarm",
                    "calendar",
                    timestamp,
                    attrs,
                    "sqlite/apple-calendar-coredata",
                    format!("ZALARM.Z_PK={alarm_pk};event={event_pk}"),
                ),
                config,
                stats,
                sink,
            )?;
        }
        Ok(())
    }
}

struct PreparedRelated<'a> {
    output_key: &'static str,
    truncated_key: String,
    normalized_keys: Vec<String>,
    statement: rusqlite::Statement<'a>,
}

impl<'a> PreparedRelated<'a> {
    fn prepare(
        connection: &'a Connection,
        tables: &HashSet<String>,
        table: &str,
        wanted: &[&str],
        output_key: &'static str,
    ) -> Result<Option<Self>, PluginError> {
        Self::prepare_by_foreign_key(connection, tables, table, wanted, output_key, |name| {
            name == "ZOWNER" || name.ends_with("_OWNER")
        })
    }

    fn prepare_by_foreign_key(
        connection: &'a Connection,
        tables: &HashSet<String>,
        table: &str,
        wanted: &[&str],
        output_key: &'static str,
        matches_fk: impl Fn(&str) -> bool,
    ) -> Result<Option<Self>, PluginError> {
        if !tables.contains(table) {
            return Ok(None);
        }
        let cols = columns(connection, table)?;
        let owner_columns: Vec<_> = cols
            .iter()
            .filter(|name| matches_fk(name))
            .cloned()
            .collect();
        if owner_columns.is_empty() {
            return Ok(None);
        }
        let selected = existing(&cols, wanted);
        if selected.is_empty() {
            return Ok(None);
        }
        let predicates = owner_columns
            .iter()
            .map(|name| format!("{}=?1", quote_identifier(name)))
            .collect::<Vec<_>>()
            .join(" OR ");
        let order = if cols.contains("ZORDERINGINDEX") {
            " ORDER BY \"ZORDERINGINDEX\", \"Z_PK\""
        } else if cols.contains("Z_PK") {
            " ORDER BY \"Z_PK\""
        } else {
            ""
        };
        let sql = format!(
            "SELECT {} FROM {} WHERE {predicates}{order} LIMIT ?2",
            select_list(&selected),
            quote_identifier(table)
        );
        let statement = connection.prepare(&sql)?;
        let normalized_keys = selected
            .iter()
            .map(|key| key.trim_start_matches('Z').to_ascii_lowercase())
            .collect();
        Ok(Some(Self {
            output_key,
            truncated_key: format!("{output_key}_truncated"),
            normalized_keys,
            statement,
        }))
    }

    fn add_to_attrs(
        &mut self,
        owner_pk: i64,
        config: ParseConfig,
        cancelled: &AtomicBool,
        stats: &mut ParseStats,
        attrs: &mut Map<String, Value>,
    ) -> Result<(), PluginError> {
        let mut rows = self.statement.query(params![
            owner_pk,
            (config.max_related_per_record + 1) as i64
        ])?;
        let mut values = Vec::new();
        let mut truncated = false;
        while let Some(row) = rows.next()? {
            check_cancelled(cancelled)?;
            if values.len() as u64 >= config.max_related_per_record {
                truncated = true;
                break;
            }
            see_record(config, stats)?;
            let normalized = row_map(row, &self.normalized_keys, config.max_text_bytes)?;
            if !normalized.is_empty() {
                values.push(Value::Object(normalized));
            }
        }
        if !values.is_empty() {
            attrs.insert(self.output_key.into(), Value::Array(values));
        }
        if truncated {
            attrs.insert(self.truncated_key.clone(), Value::Bool(true));
        }
        Ok(())
    }
}

struct PreparedOneMap<'a> {
    normalized_keys: Vec<String>,
    statement: rusqlite::Statement<'a>,
}

impl<'a> PreparedOneMap<'a> {
    fn prepare(
        connection: &'a Connection,
        tables: &HashSet<String>,
        table: &str,
        key: &str,
        wanted: &[&str],
    ) -> Result<Option<Self>, PluginError> {
        if !tables.contains(table) {
            return Ok(None);
        }
        let cols = columns(connection, table)?;
        if !cols.contains(key) {
            return Ok(None);
        }
        let selected = existing(&cols, wanted);
        if selected.is_empty() {
            return Ok(None);
        }
        let sql = format!(
            "SELECT {} FROM {} WHERE {}=?1 LIMIT 1",
            select_list(&selected),
            quote_identifier(table),
            quote_identifier(key)
        );
        let statement = connection.prepare(&sql)?;
        let normalized_keys = selected
            .iter()
            .map(|name| name.trim_start_matches('Z').to_ascii_lowercase())
            .collect();
        Ok(Some(Self {
            normalized_keys,
            statement,
        }))
    }

    fn query_one(
        &mut self,
        pk: i64,
        max_text: usize,
    ) -> Result<Option<Map<String, Value>>, PluginError> {
        let mut rows = self.statement.query([pk])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        Ok(Some(row_map(row, &self.normalized_keys, max_text)?))
    }
}

fn progress_if_due(
    config: ParseConfig,
    stats: &ParseStats,
    sink: &mut dyn ArtifactSink,
    message: &str,
) -> Result<(), PluginError> {
    if stats.records_seen % config.progress_interval == 0 {
        sink.progress(stats.records_seen, None, message)?;
    }
    Ok(())
}

fn base_attrs(kind: &str) -> Map<String, Value> {
    let mut attrs = Map::new();
    attrs.insert("platform".into(), Value::String("macos".into()));
    attrs.insert("evidence_kind".into(), Value::String(kind.into()));
    attrs
}

fn transfer_strings(
    values: &Map<String, Value>,
    attrs: &mut Map<String, Value>,
    mapping: &[(&str, &str)],
) {
    for (source, target) in mapping {
        if let Some(value) = values.get(*source).and_then(Value::as_str) {
            attrs.insert((*target).into(), Value::String(value.into()));
        }
    }
}

fn transfer_values(
    values: &Map<String, Value>,
    attrs: &mut Map<String, Value>,
    mapping: &[(&str, &str)],
) {
    for (source, target) in mapping {
        if let Some(value) = values.get(*source) {
            attrs.insert((*target).into(), value.clone());
        }
    }
}

fn add_apple_timestamp(
    values: &Map<String, Value>,
    attrs: &mut Map<String, Value>,
    source: &str,
    target: &str,
) -> Option<String> {
    let raw = values.get(source)?.as_f64()?;
    let raw_key = format!("{target}_raw_apple_seconds");
    attrs.insert(raw_key, number_value(raw));
    let normalized = apple_time(raw)?;
    attrs.insert(format!("{target}_utc"), Value::String(normalized.clone()));
    Some(normalized)
}

fn apple_time(raw: f64) -> Option<String> {
    if !raw.is_finite() {
        return None;
    }
    let unix = raw + APPLE_UNIX_EPOCH_DELTA;
    let seconds = unix.floor();
    if seconds < i64::MIN as f64 || seconds > i64::MAX as f64 {
        return None;
    }
    let nanos = ((unix - seconds) * 1_000_000_000.0)
        .round()
        .clamp(0.0, 999_999_999.0) as u32;
    DateTime::<Utc>::from_timestamp(seconds as i64, nanos).map(|value| value.to_rfc3339())
}

fn number_value(value: f64) -> Value {
    Number::from_f64(value)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

fn integer(values: &Map<String, Value>, key: &str) -> Option<i64> {
    values.get(key)?.as_i64()
}

fn row_map(
    row: &rusqlite::Row<'_>,
    selected: &[String],
    max_text: usize,
) -> Result<Map<String, Value>, PluginError> {
    let mut map = Map::new();
    for (index, name) in selected.iter().enumerate() {
        if let Some(value) = sqlite_value(row.get_ref(index)?, max_text) {
            map.insert(name.clone(), value);
        }
    }
    Ok(map)
}

fn sqlite_value(value: ValueRef<'_>, max_text: usize) -> Option<Value> {
    match value {
        ValueRef::Null | ValueRef::Blob(_) => None,
        ValueRef::Integer(value) => Some(Value::from(value)),
        ValueRef::Real(value) if value.is_finite() => Some(number_value(value)),
        ValueRef::Real(_) => None,
        ValueRef::Text(value) => std::str::from_utf8(value)
            .ok()
            .and_then(|value| safe_text(value, max_text))
            .map(Value::String),
    }
}

#[derive(Debug, Clone)]
struct Entity {
    id: i64,
    name: String,
    parent: i64,
}

fn entity_hierarchy(
    connection: &Connection,
    tables: &HashSet<String>,
) -> Result<Vec<Entity>, PluginError> {
    if !tables.contains("Z_PRIMARYKEY") {
        return Ok(Vec::new());
    }
    let mut statement =
        connection.prepare("SELECT Z_ENT,Z_NAME,COALESCE(Z_SUPER,0) FROM Z_PRIMARYKEY")?;
    let entities = statement
        .query_map([], |row| {
            Ok(Entity {
                id: row.get(0)?,
                name: row.get(1)?,
                parent: row.get(2)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(entities)
}

fn descendant_entities(entities: &[Entity], roots: &[&str]) -> Vec<i64> {
    let mut selected: HashSet<i64> = entities
        .iter()
        .filter(|entity| {
            roots
                .iter()
                .any(|root| entity.name.eq_ignore_ascii_case(root))
        })
        .map(|entity| entity.id)
        .collect();
    loop {
        let before = selected.len();
        for entity in entities {
            if selected.contains(&entity.parent) {
                selected.insert(entity.id);
            }
        }
        if selected.len() == before {
            break;
        }
    }
    let mut ids: Vec<_> = selected.into_iter().collect();
    ids.sort_unstable();
    ids
}

fn existing(columns: &HashSet<String>, wanted: &[&str]) -> Vec<String> {
    wanted
        .iter()
        .filter(|name| columns.contains(**name))
        .map(|name| (*name).to_owned())
        .collect()
}
fn select_list(selected: &[String]) -> String {
    selected
        .iter()
        .map(|name| quote_identifier(name))
        .collect::<Vec<_>>()
        .join(",")
}
fn id_list(ids: &[i64]) -> String {
    ids.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}
fn quote_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn require_columns(
    columns: &HashSet<String>,
    required: &[&str],
    table: &str,
) -> Result<(), PluginError> {
    let missing: Vec<_> = required
        .iter()
        .filter(|name| !columns.contains(**name))
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(PluginError::Malformed(format!(
            "{table} is missing required columns: {}",
            missing.into_iter().copied().collect::<Vec<_>>().join(", ")
        )))
    }
}

fn table_names(connection: &Connection) -> Result<HashSet<String>, rusqlite::Error> {
    let mut statement = connection.prepare("SELECT name FROM sqlite_master WHERE type='table'")?;
    statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect()
}

fn columns(connection: &Connection, table: &str) -> Result<HashSet<String>, rusqlite::Error> {
    let sql = format!("PRAGMA table_info({})", quote_identifier(table));
    let mut statement = connection.prepare(&sql)?;
    statement
        .query_map([], |row| row.get::<_, String>(1))?
        .collect()
}

fn validate_sqlite_header(path: &Path) -> Result<(), PluginError> {
    let mut file = fs::File::open(path)?;
    let mut header = [0_u8; 16];
    file.read_exact(&mut header)
        .map_err(|_| PluginError::Malformed("input is shorter than a SQLite header".into()))?;
    if &header != b"SQLite format 3\0" {
        return Err(PluginError::Malformed(
            "input does not have a SQLite 3 header".into(),
        ));
    }
    Ok(())
}

fn open_readonly_store(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<(Option<tempfile::TempDir>, Connection, u64), PluginError> {
    let metadata = fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::Malformed(format!(
            "SQLite component {} is not a regular non-symlink file",
            input.staged_path.display()
        )));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }
    validate_sqlite_header(&input.staged_path)?;
    let companions = discover_wal_shm_companions(input, cancelled)?;
    if companions.is_empty() {
        if let Some(uri) = sqlite_immutable_uri(&input.staged_path) {
            let connection = Connection::open_with_flags(
                &uri,
                OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX
                    | OpenFlags::SQLITE_OPEN_URI,
            )?;
            return Ok((None, connection, metadata.len()));
        }
    }
    let temporary = tempfile::Builder::new()
        .prefix("martyrdom-macos-pim-")
        .tempdir()?;
    let (database_path, bytes_read) =
        prepare_sqlite_copy(input, &companions, temporary.path(), config, cancelled)?;
    let connection = Connection::open_with_flags(
        &database_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    Ok((Some(temporary), connection, bytes_read))
}

fn sqlite_immutable_uri(path: &Path) -> Option<String> {
    let canonical = path.canonicalize().ok()?;
    let text = canonical.to_str()?;
    let mut uri = String::with_capacity(text.len() + 32);
    uri.push_str("file:");
    for ch in text.chars() {
        match ch {
            '%' => uri.push_str("%25"),
            '?' => uri.push_str("%3F"),
            '#' => uri.push_str("%23"),
            '\\' if cfg!(windows) => uri.push('/'),
            _ => uri.push(ch),
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    Some(uri)
}

fn discover_wal_shm_companions(
    input: &InputMessage,
    cancelled: &AtomicBool,
) -> Result<Vec<(PathBuf, &'static str)>, PluginError> {
    let mut candidates = input.companions.clone();
    for suffix in ["-wal", "-shm"] {
        let mut path: OsString = input.staged_path.as_os_str().to_owned();
        path.push(suffix);
        candidates.push(PathBuf::from(path));
    }
    let staged_canonical = input.staged_path.canonicalize().ok();
    let mut seen = HashSet::new();
    let mut companions = Vec::new();
    for candidate in candidates {
        check_cancelled(cancelled)?;
        let Ok(canonical) = candidate.canonicalize() else {
            continue;
        };
        if !seen.insert(canonical.clone()) {
            continue;
        }
        if staged_canonical.as_ref() == Some(&canonical) {
            continue;
        }
        let name = candidate
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let target_name = if name.ends_with("-wal") {
            "store.sqlite-wal"
        } else if name.ends_with("-shm") {
            "store.sqlite-shm"
        } else {
            continue;
        };
        companions.push((candidate, target_name));
    }
    Ok(companions)
}

fn prepare_sqlite_copy(
    input: &InputMessage,
    companions: &[(PathBuf, &'static str)],
    directory: &Path,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<(PathBuf, u64), PluginError> {
    let target = directory.join("store.sqlite");
    let mut total = copy_bounded(
        &input.staged_path,
        &target,
        config.max_input_bytes,
        cancelled,
    )?;
    for (candidate, target_name) in companions {
        check_cancelled(cancelled)?;
        let remaining =
            config
                .max_input_bytes
                .checked_sub(total)
                .ok_or(PluginError::InputTooLarge {
                    actual: total,
                    limit: config.max_input_bytes,
                })?;
        total += copy_bounded(
            candidate,
            &directory.join(target_name),
            remaining,
            cancelled,
        )?;
    }
    Ok((target, total))
}

fn copy_bounded(
    source: &Path,
    target: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<u64, PluginError> {
    let metadata = fs::symlink_metadata(source)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::Malformed(format!(
            "SQLite component {} is not a regular non-symlink file",
            source.display()
        )));
    }
    if metadata.len() > limit {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit,
        });
    }
    let mut reader = fs::File::open(source)?;
    let mut writer = fs::File::create(target)?;
    let mut buffer = vec![0_u8; 1024 * 1024];
    let mut copied = 0_u64;
    loop {
        check_cancelled(cancelled)?;
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        copied += count as u64;
        if copied > limit {
            return Err(PluginError::InputTooLarge {
                actual: copied,
                limit,
            });
        }
        writer.write_all(&buffer[..count])?;
    }
    writer.flush()?;
    Ok(copied)
}
