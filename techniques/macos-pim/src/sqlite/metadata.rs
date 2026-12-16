//! Scalar-only projections. Never select payloads, URLs, account data or arbitrary columns.
use super::*;

struct Store {
    kind: &'static str,
    table: &'static str,
    required: &'static [&'static str],
    numbers: &'static [&'static str],
    text: &'static [&'static str],
    // First date is the artifact timestamp. Preserve distinct Core Data suffixes.
    dates: &'static [&'static str],
}

const STORES: &[Store] = &[
    Store {
        kind: "message",
        table: "message",
        required: &["guid", "date", "is_from_me", "handle_id"],
        numbers: &[
            "handle_id",
            "is_from_me",
            "is_read",
            "is_sent",
            "is_delivered",
            "cache_has_attachments",
            "item_type",
            "associated_message_type",
        ],
        text: &["guid", "service"],
        dates: &["date", "date_read", "date_delivered"],
    },
    Store {
        kind: "facetime_call",
        table: "ZCALLRECORD",
        required: &["ZDATE", "ZCALLTYPE", "ZDURATION"],
        numbers: &[
            "ZCALLTYPE",
            "ZDURATION",
            "ZORIGINATED",
            "ZANSWERED",
            "ZDISCONNECTEDCAUSE",
        ],
        text: &["ZUNIQUE_ID", "ZSERVICE_PROVIDER", "ZADDRESS"],
        dates: &["ZDATE"],
    },
    Store {
        kind: "mail_message",
        table: "messages",
        required: &["mailbox", "date_received", "sender", "subject"],
        numbers: &[
            "message_id",
            "mailbox",
            "sender",
            "subject",
            "conversation_id",
            "flags",
            "read",
            "deleted",
            "flagged",
            "size",
        ],
        text: &[],
        dates: &["date_received", "date_sent"],
    },
    Store {
        kind: "note",
        table: "ZICCLOUDSYNCINGOBJECT",
        required: &[
            "ZNOTEDATA",
            "ZIDENTIFIER",
            "ZMODIFICATIONDATE1|ZMODIFICATIONDATE",
        ],
        numbers: &[
            "ZNOTEDATA",
            "ZFOLDER",
            "ZISPASSWORDPROTECTED",
            "ZMARKEDFORDELETION",
        ],
        text: &["ZIDENTIFIER"],
        dates: &[
            "ZMODIFICATIONDATE1",
            "ZMODIFICATIONDATE",
            "ZCREATIONDATE1",
            "ZCREATIONDATE2",
            "ZCREATIONDATE3",
            "ZCREATIONDATE",
        ],
    },
    Store {
        kind: "note",
        table: "ZNOTE",
        required: &["ZBODY", "ZCREATIONDATE", "ZMODIFICATIONDATE"],
        numbers: &["ZBODY", "ZSTORE"],
        text: &["ZGUID"],
        dates: &["ZMODIFICATIONDATE", "ZCREATIONDATE"],
    },
    Store {
        kind: "reminder",
        table: "ZREMCDREMINDER",
        required: &["ZCOMPLETED", "ZLIST", "ZCREATIONDATE|ZDUEDATE"],
        numbers: &[
            "ZLIST",
            "ZCOMPLETED",
            "ZPRIORITY",
            "ZFLAGGED",
            "ZALLDAY",
            "ZMARKEDFORDELETION",
        ],
        text: &["ZTIMEZONE"],
        dates: &[
            "ZCREATIONDATE",
            "ZLASTMODIFIEDDATE",
            "ZDUEDATE",
            "ZCOMPLETIONDATE",
        ],
    },
    Store {
        kind: "photo_asset",
        table: "ZASSET",
        required: &["ZDATECREATED", "ZFILENAME", "ZUUID"],
        numbers: &[
            "ZKIND",
            "ZKINDSUBTYPE",
            "ZWIDTH",
            "ZHEIGHT",
            "ZDURATION",
            "ZLATITUDE",
            "ZLONGITUDE",
            "ZFAVORITE",
            "ZHIDDEN",
            "ZTRASHEDSTATE",
        ],
        text: &["ZUUID", "ZFILENAME", "ZDIRECTORY"],
        dates: &[
            "ZDATECREATED",
            "ZADDEDDATE",
            "ZMODIFICATIONDATE",
            "ZTRASHEDDATE",
        ],
    },
    Store {
        kind: "voice_memo",
        table: "ZCLOUDRECORDING",
        required: &["ZDATE", "ZDURATION", "ZUNIQUEID|ZPATH"],
        numbers: &["ZDURATION", "ZFAVORITE", "ZFLAGS"],
        text: &["ZUNIQUEID"],
        dates: &["ZDATE", "ZMODIFICATIONDATE", "ZEVICTIONDATE"],
    },
    Store {
        kind: "maps_history",
        table: "ZHISTORYITEM",
        required: &[
            "ZCREATETIME",
            "ZMODIFICATIONTIME",
            "ZQUERY|ZMAPITEM|ZLATITUDE",
        ],
        numbers: &["Z_ENT", "ZMAPITEM", "ZLATITUDE", "ZLONGITUDE"],
        text: &[],
        dates: &["ZCREATETIME", "ZMODIFICATIONTIME"],
    },
    Store {
        kind: "airdrop_quarantine",
        table: "LSQuarantineEvent",
        required: &[
            "LSQuarantineTimeStamp",
            "LSQuarantineEventIdentifier",
            "LSQuarantineAgentName",
        ],
        numbers: &["LSQuarantineTypeNumber"],
        text: &["LSQuarantineAgentName", "LSQuarantineEventIdentifier"],
        dates: &["LSQuarantineTimeStamp"],
    },
];

fn matches_row(store: &Store, values: &Map<String, Value>) -> bool {
    match store.table {
        "ZICCLOUDSYNCINGOBJECT" => integer(values, "ZNOTEDATA").is_some_and(|id| id > 0),
        "ZCALLRECORD" => {
            matches!(integer(values, "ZCALLTYPE"), Some(8 | 16))
                || values
                    .get("ZSERVICE_PROVIDER")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("com.apple.FaceTime"))
        }
        "LSQuarantineEvent" => values
            .get("LSQuarantineAgentName")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("AirDrop")),
        _ => true,
    }
}

fn normalize(kind: &str, raw: &Value) -> Option<(&'static str, String)> {
    let n = raw.as_f64()?;
    if kind == "message" && n.abs() >= 1e16 {
        let ns = raw.as_i64()?;
        let date = DateTime::<Utc>::from_timestamp(
            ns.div_euclid(1_000_000_000) + 978_307_200,
            ns.rem_euclid(1_000_000_000) as u32,
        )?;
        return Some(("apple_ns", date.to_rfc3339()));
    }
    if n.abs() > 1e10 || (n == 0.0 && matches!(kind, "message" | "mail_message")) {
        return None;
    }
    if kind == "mail_message" {
        Some(("unix_s", apple_time(n - APPLE_UNIX_EPOCH_DELTA)?))
    } else {
        Some(("apple_s", apple_time(n)?))
    }
}

pub(super) fn parse(
    db: &Connection,
    tables: &HashSet<String>,
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    for store in STORES {
        let Some(table) = tables.iter().find(|t| {
            t.eq_ignore_ascii_case(store.table)
                || (store.table == "ZASSET" && t.eq_ignore_ascii_case("ZGENERICASSET"))
        }) else {
            continue;
        };
        let cols = columns(db, table)?;
        let has = |name: &str| cols.iter().any(|c| c.eq_ignore_ascii_case(name));
        let key = if store.table.starts_with('Z') {
            "Z_PK"
        } else {
            "ROWID"
        };
        if (key == "Z_PK" && !has(key)) || !store.required.iter().all(|r| r.split('|').any(has)) {
            continue;
        }
        let selected: Vec<String> = std::iter::once(key)
            .chain(
                store
                    .numbers
                    .iter()
                    .chain(store.text)
                    .chain(store.dates)
                    .copied()
                    .filter(|c| has(c)),
            )
            .map(str::to_owned)
            .collect();
        let sql = format!(
            "SELECT {} FROM {}",
            select_list(&selected),
            quote_identifier(table)
        );
        let mut stmt = db.prepare(&sql)?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            check_cancelled(cancelled)?;
            see_record(config, stats)?;
            progress_if_due(config, stats, sink, "parsing macOS metadata")?;
            let mut values = row_map(row, &selected, config.max_text_bytes)?;
            values.retain(|k, v| {
                if store.text.contains(&k.as_str()) {
                    v.is_string()
                } else {
                    v.is_number()
                }
            });
            let Some(id) = integer(&values, key) else {
                continue;
            };
            if !matches_row(store, &values) {
                continue;
            }
            let mut attrs = base_attrs(store.kind);
            let mut timestamp = None;
            let mut times = Map::new();
            for &col in store.dates {
                if let Some((unit, utc)) = values.get(col).and_then(|v| normalize(store.kind, v)) {
                    if col == store.dates[0]
                        || (store.kind == "note"
                            && col == "ZMODIFICATIONDATE"
                            && timestamp.is_none())
                    {
                        timestamp = Some(utc.clone());
                    }
                    times.insert(col.into(), json!({"unit":unit,"utc":utc}));
                }
            }
            attrs.insert("times".into(), Value::Object(times));
            attrs.insert("fields".into(), Value::Object(values));
            emit_artifact(
                artifact(
                    input,
                    &format!("macos.{}", store.kind),
                    "macos",
                    timestamp,
                    attrs,
                    "sqlite/apple-pim-metadata",
                    format!("{table}.{key}={id}"),
                ),
                config,
                stats,
                sink,
            )?;
        }
        return Ok(());
    }
    Err(PluginError::UnsupportedInput(
        "unrecognized macOS PIM schema".into(),
    ))
}
