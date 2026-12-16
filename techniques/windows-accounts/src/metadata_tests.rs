//! Synthetic in-memory records only. No hive files, credentials, or API jobs.
use super::*;

const OPAQUE_SENTINEL: &str = "DO_NOT_EMIT_OPAQUE_SENTINEL";
const ANSWER_SENTINEL: &str = "DO_NOT_EMIT_ANSWER_SENTINEL";

fn emit_user(reset: Option<CellValue>, fixed: Option<CellValue>, config: ParseConfig) -> Artifact {
    emit_user_with_context(reset, fixed, config, |_| {})
}
fn emit_user_with_context<F: FnOnce(&mut AccountRun)>(
    reset: Option<CellValue>,
    fixed: Option<CellValue>,
    config: ParseConfig,
    amend: F,
) -> Artifact {
    let input = InputMessage {
        input_id: "synthetic-sam".into(),
        object_id: Some(json!("synthetic-object")),
        staged_path: PathBuf::from("/synthetic-not-opened/SAM"),
        companions: vec![],
        metadata: Map::from_iter([("source_path".into(), json!("/Windows/System32/config/SAM"))]),
    };
    let key = CellKeyNode::default();
    let mut v = include_bytes!("../fixtures/sam-user-v.bin").to_vec();
    v.extend_from_slice(OPAQUE_SENTINEL.as_bytes()); // Unselected opaque area, not credential data.
    let mut values = HashMap::from([("V".into(), (CellValue::Binary(v), 0x100))]);
    if let Some(fixed) = fixed {
        values.insert("F".into(), (fixed, 0x200));
    }
    if let Some(reset) = reset {
        values.insert("ResetData".into(), (reset, 0x300));
    }
    let user = parse_sam_user(
        &input,
        &key,
        r"SAM\Domains\Account\Users\000003E9",
        1001,
        &values,
        config,
    )
    .unwrap()
    .unwrap();
    let mut run = AccountRun::new(config, Arc::new(AtomicBool::new(false)));
    run.sam.source_input = Some(input);
    run.sam.users.push(user);
    amend(&mut run);
    let mut sink = CollectingSink::default();
    run.finish(&mut sink).unwrap();
    assert!(sink.warnings.is_empty());
    let artifacts: Vec<_> = sink
        .artifacts
        .into_iter()
        .filter(|(_, a)| a.artifact_type == "os.account" && a.attributes["account_type"] == "user")
        .collect();
    assert_eq!(artifacts.len(), 1);
    let artifact = artifacts.into_iter().next().unwrap().1;
    assert_policy(&artifact);
    artifact
}
fn valid_fixed() -> CellValue {
    CellValue::Binary(include_bytes!("../fixtures/sam-user-f.bin").to_vec())
}
fn json_reset(text: &str) -> CellValue {
    CellValue::Binary(text.as_bytes().to_vec())
}
fn assert_policy(artifact: &Artifact) {
    let attrs = &artifact.attributes;
    assert_eq!(attrs["credential_processing_state"], "NOT_EXTRACTED");
    assert_eq!(attrs["password_hashes_emitted"], false);
    assert_eq!(attrs["security_answers_emitted"], false);
    assert_eq!(artifact.sensitivity, "private");
    for key in [
        "ntlm_hash",
        "nt_hash",
        "lm_hash",
        "password_hash",
        "password_hint",
        "security_answer",
        "security_answers",
        "raw_reset_data",
        "supplemental_credentials",
    ] {
        assert!(!attrs.contains_key(key));
    }
    let serialized = serde_json::to_string(artifact).unwrap();
    assert!(!serialized.contains(OPAQUE_SENTINEL));
    assert!(!serialized.contains(ANSWER_SENTINEL));
    assert!(!serialized.contains("NEVER-EMIT"));
}
fn assert_unknown(artifact: &Artifact, state: &str, present: bool) {
    let attrs = &artifact.attributes;
    assert_eq!(attrs["security_question_processing_state"], state);
    assert_eq!(attrs["reset_data_present"], present);
    assert_eq!(attrs["security_question_count_known"], false);
    assert!(!attrs.contains_key("security_question_count"));
    assert!(!attrs.contains_key("security_questions"));
}

#[test]
fn absent_reset_value_is_unknown_not_an_observed_zero_count() {
    let artifact = emit_user(None, Some(valid_fixed()), ParseConfig::default());
    assert_unknown(&artifact, "NOT_PRESENT_IN_SELECTED_RECORD", false);
    assert!(
        artifact.attributes["source_fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|field| field["role"] == "security_question_count_known"
                && field["registry_value"].is_null())
    );
}

#[test]
fn fully_parsed_empty_array_is_the_only_observed_zero_question_count() {
    let artifact = emit_user(
        Some(json_reset(
            r#"{"questions":[],"answer":"DO_NOT_EMIT_ANSWER_SENTINEL"}"#,
        )),
        Some(valid_fixed()),
        ParseConfig::default(),
    );
    assert_eq!(
        artifact.attributes["security_question_processing_state"],
        "PARSED"
    );
    assert_eq!(artifact.attributes["security_question_count_known"], true);
    assert_eq!(artifact.attributes["security_question_count"], "0");
    assert!(!artifact.attributes.contains_key("security_questions"));
}

#[test]
fn question_only_metadata_serializes_with_provenance_and_existing_valid_f_fields() {
    let artifact = emit_user(
        Some(CellValue::Binary(
            include_bytes!("../fixtures/reset-data.json").to_vec(),
        )),
        Some(valid_fixed()),
        ParseConfig::default(),
    );
    let expected: Value =
        serde_json::from_str(include_str!("../expected/synthetic-account.json")).unwrap();
    for (key, value) in expected.as_object().unwrap() {
        assert_eq!(&artifact.attributes[key], value);
    }
    let fields = artifact.attributes["source_fields"].as_array().unwrap();
    assert!(
        fields
            .iter()
            .any(|field| field["role"] == "security_questions"
                && field["registry_value"] == "ResetData"
                && field["byte_offset"] == 0x300)
    );
    let fixed = include_bytes!("../fixtures/sam-user-f.bin");
    for (role, offset) in [
        ("last_login", 8),
        ("password_set", 24),
        ("account_expiry", 32),
        ("bad_password_time", 40),
    ] {
        assert_eq!(
            artifact.attributes["timestamps"][role]["raw"],
            le_u64(fixed, offset).to_string()
        );
        assert_eq!(
            artifact.attributes["timestamps"][role]["encoding"],
            "windows-filetime"
        );
        assert_eq!(
            artifact.attributes["timestamps"][role]["source"]["registry_value"],
            "F"
        );
        assert_eq!(
            artifact.attributes["timestamps"][role]["source"]["byte_offset"],
            0x200
        );
    }
    assert_eq!(
        artifact.provenance.source_object_id,
        Some(json!("synthetic-object"))
    );
}

#[test]
fn unknown_answer_fields_are_ignored_while_questions_are_preserved() {
    let text = r#"{"unknown":{"answer":"DO_NOT_EMIT_ANSWER_SENTINEL"},"questions":[{"question":"Synthetic question?","answer":{"value":"DO_NOT_EMIT_ANSWER_SENTINEL"},"hint":"DO_NOT_EMIT_ANSWER_SENTINEL"}]}"#;
    for value in [
        json_reset(text),
        CellValue::String(text.to_owned()),
        json_reset(&(text.to_owned() + "\0")),
    ] {
        let artifact = emit_user(Some(value), Some(valid_fixed()), ParseConfig::default());
        assert_eq!(artifact.attributes["security_question_count"], "1");
        assert_eq!(
            artifact.attributes["security_questions"],
            json!(["Synthetic question?"])
        );
    }
}

#[test]
fn unsupported_opaque_malformed_and_invalid_schemas_never_claim_absence_or_zero() {
    let cases = [
        (CellValue::U32(1), "UNSUPPORTED_VALUE_TYPE"),
        (
            CellValue::Binary(vec![0xff, 0xfe, 1, 2, 3]),
            "UNPARSED_FORMAT",
        ),
        (json_reset("not-json"), "UNPARSED_FORMAT"),
        (json_reset(r#"{"questions":["#), "UNPARSED_FORMAT"),
        (json_reset(r#"{"questions":[]}trailing"#), "UNPARSED_FORMAT"),
        (json_reset(r#"{}"#), "INVALID_QUESTION_SCHEMA"),
        (
            json_reset(r#"{"questions":null}"#),
            "INVALID_QUESTION_SCHEMA",
        ),
        (
            json_reset(r#"{"questions":[{"answer":"DO_NOT_EMIT_ANSWER_SENTINEL"}]}"#),
            "INVALID_QUESTION_SCHEMA",
        ),
        (
            json_reset(r#"{"questions":[{"question":"   "}]}"#),
            "INVALID_QUESTION_SCHEMA",
        ),
        (
            json_reset(r#"{"questions":[{"question":null}]}"#),
            "INVALID_QUESTION_SCHEMA",
        ),
        (json_reset(r#"[[]]"#), "INVALID_QUESTION_SCHEMA"),
        (
            json_reset(r#"{"questions":[["not-an-object"]]}"#),
            "INVALID_QUESTION_SCHEMA",
        ),
        (
            json_reset(r#"{"questions":[],"questions":[]}"#),
            "INVALID_QUESTION_SCHEMA",
        ),
    ];
    for (value, state) in cases {
        let artifact = emit_user(Some(value), Some(valid_fixed()), ParseConfig::default());
        assert_unknown(&artifact, state, true);
    }
}

#[test]
fn byte_depth_and_question_count_bounds_are_explicit_unknown_states() {
    let default = ParseConfig::default();
    let artifact = emit_user(
        Some(CellValue::Binary(vec![b'x'; 257])),
        Some(valid_fixed()),
        ParseConfig {
            max_text_bytes: 256,
            ..default
        },
    );
    assert_unknown(&artifact, "LIMIT_EXCEEDED", true);
    let nested = format!(
        r#"{{"questions":[],"ignored":{}0{}}}"#,
        "[".repeat(33),
        "]".repeat(33)
    );
    let artifact = emit_user(Some(json_reset(&nested)), Some(valid_fixed()), default);
    assert_unknown(&artifact, "LIMIT_EXCEEDED", true);
    let two = r#"{"questions":[{"question":"One?"},{"question":"Two?"}]}"#;
    let artifact = emit_user(
        Some(json_reset(two)),
        Some(valid_fixed()),
        ParseConfig {
            max_records: 1,
            ..default
        },
    );
    assert_unknown(&artifact, "LIMIT_EXCEEDED", true);
    let many = serde_json::json!({"questions": (0..65).map(|_| serde_json::json!({"question":"Synthetic?"})).collect::<Vec<_>>()});
    let artifact = emit_user(
        Some(json_reset(&many.to_string())),
        Some(valid_fixed()),
        default,
    );
    assert_unknown(&artifact, "LIMIT_EXCEEDED", true);
    // Literal brackets within question strings are not structural nesting.
    let brackets = serde_json::json!({"questions":[{"question":"[".repeat(40)}]});
    let artifact = emit_user(
        Some(json_reset(&brackets.to_string())),
        Some(valid_fixed()),
        default,
    );
    assert_eq!(artifact.attributes["security_question_count"], "1");
}

#[test]
fn missing_truncated_or_wrong_type_fixed_record_has_unknown_status_and_omits_zero_defaults() {
    for (fixed, state) in [
        (None, "MISSING"),
        (Some(CellValue::Binary(vec![])), "TRUNCATED"),
        (Some(CellValue::Binary(vec![0; 48])), "TRUNCATED"),
        (Some(CellValue::Binary(vec![0; 67])), "TRUNCATED"),
        (Some(CellValue::U32(1)), "UNSUPPORTED_VALUE_TYPE"),
        (
            Some(CellValue::String(OPAQUE_SENTINEL.into())),
            "UNSUPPORTED_VALUE_TYPE",
        ),
    ] {
        let artifact = emit_user(None, fixed, ParseConfig::default());
        let attrs = &artifact.attributes;
        assert_eq!(attrs["fixed_record_processing_state"], state);
        assert_eq!(attrs["fixed_record_known"], false);
        assert_eq!(attrs["account_control_known"], false);
        assert_eq!(attrs["status"], "unknown");
        for key in [
            "account_control_raw",
            "flags",
            "login_count",
            "bad_password_count",
            "country_code_raw",
            "code_page_raw",
            "embedded_rid",
            "rid_consistent",
            "timestamps",
        ] {
            assert!(!attrs.contains_key(key));
        }
        assert_eq!(attrs["username"], "Fixture User");
        assert_eq!(attrs["rid"], "1001");
    }
}

#[test]
fn missing_or_truncated_fixed_record_does_not_invent_password_expiry_from_domain_policy() {
    let age = -864_000_000_000_i64; // One synthetic day in FILETIME ticks.
    for fixed in [None, Some(CellValue::Binary(vec![0; 67]))] {
        let artifact = emit_user_with_context(None, fixed, ParseConfig::default(), |run| {
            run.sam.domain_max_password_age_ticks = Some(age);
        });
        assert_eq!(artifact.attributes["status"], "unknown");
        assert_eq!(artifact.attributes["account_control_known"], false);
        assert!(
            artifact
                .attributes
                .get("timestamps")
                .and_then(|v| v.get("password_expiry"))
                .is_none()
        );
    }
    let set = 116_444_736_000_000_000_u64 + age.unsigned_abs();
    // Guard-focused model case: an independently supplied timestamp cannot stand
    // in for missing account-control evidence. No additional field is parsed.
    let unknown = emit_user_with_context(None, None, ParseConfig::default(), |run| {
        run.sam.domain_max_password_age_ticks = Some(age);
        run.sam.users[0]
            .timestamps
            .insert("password_set".into(), filetime_timestamp(set, None));
    });
    assert_eq!(
        unknown.attributes["timestamps"]["password_set"]["raw"],
        set.to_string()
    );
    assert!(
        unknown.attributes["timestamps"]
            .get("password_expiry")
            .is_none()
    );
    let known = emit_user_with_context(None, Some(valid_fixed()), ParseConfig::default(), |run| {
        run.sam.domain_max_password_age_ticks = Some(age);
        run.sam.users[0]
            .timestamps
            .insert("password_set".into(), filetime_timestamp(set, None));
    });
    assert_eq!(known.attributes["account_control_known"], true);
    assert_eq!(
        known.attributes["timestamps"]["password_expiry"]["raw"],
        (set + age.unsigned_abs()).to_string()
    );
    assert_eq!(
        known.attributes["timestamps"]["password_expiry"]["derived"],
        true
    );
}

#[test]
fn every_supported_known_count_matches_its_emitted_text_list() {
    for count in 0..=64 {
        let document = serde_json::json!({"questions": (0..count).map(|_| serde_json::json!({"question":"Synthetic question?"})).collect::<Vec<_>>()});
        let artifact = emit_user(
            Some(json_reset(&document.to_string())),
            Some(valid_fixed()),
            ParseConfig::default(),
        );
        assert_eq!(artifact.attributes["security_question_count_known"], true);
        assert_eq!(
            artifact.attributes["security_question_count"],
            count.to_string()
        );
        if count == 0 {
            assert!(!artifact.attributes.contains_key("security_questions"));
        } else {
            assert_eq!(
                artifact.attributes["security_questions"]
                    .as_array()
                    .unwrap()
                    .len(),
                count
            );
        }
    }
}

#[test]
fn valid_fixed_record_zero_counters_are_observed_zeros_not_unknown() {
    let artifact = emit_user(
        None,
        Some(CellValue::Binary(vec![0; 68])),
        ParseConfig::default(),
    );
    assert_eq!(artifact.attributes["fixed_record_known"], true);
    assert_eq!(artifact.attributes["account_control_known"], true);
    assert_eq!(
        artifact.attributes["fixed_record_processing_state"],
        "PARSED"
    );
    assert_eq!(artifact.attributes["status"], "active");
    assert_eq!(artifact.attributes["account_control_raw"], "0");
    assert_eq!(artifact.attributes["login_count"], "0");
    assert_eq!(artifact.attributes["bad_password_count"], "0");
    assert_eq!(artifact.attributes["timestamps"]["last_login"]["raw"], "0");
}

fn profile_pair(raw: u64, unload: bool) -> ProfileTimeSnapshot {
    let (high, low, offset) = if unload {
        (PROFILE_TIME_NAMES[2], PROFILE_TIME_NAMES[3], 0x3000)
    } else {
        (PROFILE_TIME_NAMES[0], PROFILE_TIME_NAMES[1], 0x2000)
    };
    [
        (high, (raw >> 32) as u32, offset),
        (low, raw as u32, offset + 0x100),
    ]
    .into_iter()
    .map(|(name, value, offset)| {
        (
            name,
            ProfileTimeValue {
                value_name: name.into(),
                value_offset: offset,
                data_type_raw: CellKeyValueDataTypes::REG_DWORD as u32,
                data_size_raw: 0x8000_0004,
                bytes_len: Some(4),
                decoded_dword: Some(value),
                duplicate: false,
            },
        )
    })
    .collect()
}

fn emit_profile(times: &ProfileTimeSnapshot, attach_account: bool) -> Artifact {
    let input = InputMessage {
        input_id: "synthetic-software".into(),
        object_id: Some(json!("synthetic-profile-object")),
        staged_path: PathBuf::from("/synthetic-not-opened/SOFTWARE"),
        companions: vec![],
        metadata: Map::from_iter([(
            "source_path".into(),
            json!("/Windows/System32/config/SOFTWARE"),
        )]),
    };
    let mut key = CellKeyNode::default();
    key.file_offset_absolute = 0x1100;
    let sid = "S-1-5-21-1-2-3-1001";
    let path = format!(r"Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}");
    let values = HashMap::from([
        (
            "ProfileImagePath".into(),
            (
                CellValue::String(r"%SystemDrive%\Users\Profile Fixture".into()),
                0x1200,
            ),
        ),
        ("Flags".into(), (CellValue::U32(1), 0x1300)),
        ("State".into(), (CellValue::U32(2), 0x1400)),
        ("RefCount".into(), (CellValue::U32(3), 0x1500)),
    ]);
    let profile = profile_from_values(
        &input,
        &key,
        &path,
        sid.into(),
        &values,
        times,
        ParseConfig::default(),
    );
    let primary = timestamp_role(&profile.timestamps, "profile_key_last_write");
    let mut run = AccountRun::new(ParseConfig::default(), Arc::new(AtomicBool::new(false)));
    run.software.source_input = Some(input.clone());
    run.software.profiles.push(profile);
    if attach_account {
        let account_source = SourceRef {
            input_id: "synthetic-sam".into(),
            object_id: None,
            source: "/synthetic/SAM".into(),
            hive: "SAM".into(),
            key: r"SAM\Domains\Account\Users\000003E9".into(),
            value: Some("V".into()),
            key_offset: 0x4000,
            value_offset: Some(0x4100),
        };
        run.sam.machine_sid = Some("S-1-5-21-1-2-3".into());
        run.sam.machine_sid_source = Some(account_source.clone());
        run.sam.users.push(SamUser {
            rid: 1001,
            username: "Synthetic profile user".into(),
            source: Some(account_source),
            ..Default::default()
        });
    }
    let mut sink = CollectingSink::default();
    run.finish(&mut sink).unwrap();
    let profiles: Vec<_> = sink
        .artifacts
        .iter()
        .filter(|(_, a)| a.artifact_type == "os.user_profile")
        .collect();
    assert_eq!(profiles.len(), 1);
    let artifact = profiles[0].1.clone();
    assert_eq!(artifact.timestamp, primary); // Never replace key last-write with load/unload.
    assert_eq!(artifact.attributes["sid"], sid);
    assert_eq!(
        artifact.attributes["path_raw"],
        r"%SystemDrive%\Users\Profile Fixture"
    );
    assert_eq!(
        artifact.attributes["path"],
        "%SystemDrive%/Users/Profile Fixture"
    );
    assert_eq!(artifact.attributes["flags_raw"], "1");
    assert_eq!(artifact.attributes["state_raw"], "2");
    assert_eq!(artifact.attributes["ref_count_raw"], "3");
    assert_eq!(
        artifact.attributes["profile_time_semantics"],
        PROFILE_TIME_SEMANTICS
    );
    assert_eq!(
        artifact.attributes["timestamps"]["profile_key_last_write"]["source"]["byte_offset"],
        0x1100
    );
    assert!(
        artifact.attributes["timestamps"]["profile_key_last_write"]["source"]["registry_value"]
            .is_null()
    );
    if attach_account {
        let account = sink
            .artifacts
            .iter()
            .find(|(_, a)| {
                a.artifact_type == "os.account" && a.attributes["account_type"] == "user"
            })
            .unwrap();
        assert_eq!(
            artifact.attributes["account_id"],
            "windows:sid:S-1-5-21-1-2-3-1001"
        );
        assert!(
            account.1.attributes["profile_ids"]
                .as_array()
                .unwrap()
                .contains(&artifact.attributes["id"])
        );
    } else {
        assert!(!artifact.attributes.contains_key("account_id"));
        assert!(
            !sink
                .artifacts
                .iter()
                .any(|(_, a)| a.artifact_type == "os.account")
        );
    }
    for key in [
        "logon_time",
        "logoff_time",
        "session_duration",
        "password_hash",
        "ntlm_hash",
        "security_answers",
    ] {
        assert!(!artifact.attributes.contains_key(key));
    }
    artifact
}

#[test]
fn profile_load_and_unload_retain_exact_raw_values_component_offsets_and_links() {
    let raw = 133_444_736_000_000_000_u64;
    let mut times = profile_pair(raw, false);
    times.extend(profile_pair(raw + 600_000_000, true));
    let artifact = emit_profile(&times, true);
    for (role, value, high, low, offset) in [
        (
            "profile_load",
            raw,
            PROFILE_TIME_NAMES[0],
            PROFILE_TIME_NAMES[1],
            0x2000,
        ),
        (
            "profile_unload",
            raw + 600_000_000,
            PROFILE_TIME_NAMES[2],
            PROFILE_TIME_NAMES[3],
            0x3000,
        ),
    ] {
        assert_eq!(
            artifact.attributes[format!("{role}_time_state").as_str()],
            "COMPLETE_RAW"
        );
        assert_eq!(
            artifact.attributes[format!("{role}_time_raw_known").as_str()],
            true
        );
        assert_eq!(
            artifact.attributes["timestamps"][role]["raw"],
            value.to_string()
        );
        assert_eq!(
            artifact.attributes["timestamps"][role]["encoding"],
            "windows-filetime"
        );
        let fields = artifact.attributes["source_fields"].as_array().unwrap();
        for (part, name, location) in [("high", high, offset), ("low", low, offset + 0x100)] {
            assert!(fields.iter().any(|f| f["role"] == format!("{role}_{part}")
                && f["registry_value"] == name
                && f["byte_offset"] == location
                && f["hive"] == "SOFTWARE"));
        }
    }
    assert_eq!(
        artifact.attributes["timestamps"]["profile_load"]["normalized"],
        "2023-11-14T22:13:20.000000000Z"
    );
    assert_eq!(
        artifact.attributes["timestamps"]["profile_unload"]["normalized"],
        "2023-11-14T22:14:20.000000000Z"
    );
}

#[test]
fn absent_or_incomplete_profile_pairs_are_unknown_not_zero_or_never_used() {
    let absent = emit_profile(&ProfileTimeSnapshot::new(), false);
    for role in ["profile_load", "profile_unload"] {
        assert_eq!(
            absent.attributes[format!("{role}_time_state").as_str()],
            "NOT_PRESENT_IN_SELECTED_RECORD"
        );
        assert_eq!(
            absent.attributes[format!("{role}_time_raw_known").as_str()],
            false
        );
        assert!(absent.attributes["timestamps"].get(role).is_none());
    }
    for missing in [PROFILE_TIME_NAMES[0], PROFILE_TIME_NAMES[1]] {
        let mut times = profile_pair(133_444_736_000_000_000, false);
        times.remove(missing);
        times.extend(profile_pair(133_444_736_600_000_000, true));
        let artifact = emit_profile(&times, false);
        assert_eq!(
            artifact.attributes["profile_load_time_state"],
            "INCOMPLETE_PAIR"
        );
        assert_eq!(artifact.attributes["profile_load_time_raw_known"], false);
        assert!(
            artifact.attributes["timestamps"]
                .get("profile_load")
                .is_none()
        );
        assert_eq!(artifact.attributes["profile_unload_time_raw_known"], true);
    }
}

#[test]
fn profile_time_halves_require_native_dword_exact_length_and_decoded_u32() {
    let mutations: Vec<fn(&mut ProfileTimeValue)> = vec![
        |v| v.data_type_raw = CellKeyValueDataTypes::REG_DWORD_BIG_ENDIAN as u32,
        |v| v.data_type_raw = CellKeyValueDataTypes::REG_QWORD as u32,
        |v| v.data_type_raw = CellKeyValueDataTypes::REG_SZ as u32,
        |v| v.data_type_raw = 0x1_0004, // notatin's masked type alone must not pass.
        |v| v.data_size_raw = 0x8000_0008, // decoded first four bytes are insufficient.
        |v| v.data_size_raw = 0x8000_0003,
        |v| v.bytes_len = None,
        |v| v.bytes_len = Some(3),
        |v| v.bytes_len = Some(8),
        |v| v.decoded_dword = None,
        |v| v.duplicate = true,
    ];
    for mutation in mutations {
        let mut times = profile_pair(133_444_736_000_000_000, false);
        mutation(times.get_mut(PROFILE_TIME_NAMES[0]).unwrap());
        let artifact = emit_profile(&times, false);
        assert_eq!(
            artifact.attributes["profile_load_time_state"],
            "UNSUPPORTED_COMPONENT"
        );
        assert_eq!(artifact.attributes["profile_load_time_raw_known"], false);
        assert!(
            artifact.attributes["timestamps"]
                .get("profile_load")
                .is_none()
        );
    }
    // Valid nonresident four-byte storage is accepted as well as resident DWORDs.
    let mut valid = profile_pair(133_444_736_000_000_000, false);
    valid.get_mut(PROFILE_TIME_NAMES[0]).unwrap().data_size_raw = 4;
    assert_eq!(
        emit_profile(&valid, false).attributes["profile_load_time_raw_known"],
        true
    );
}

#[test]
fn complete_profile_raw_sentinels_and_out_of_range_values_do_not_invent_utc() {
    for raw in [0_u64, u64::MAX, u64::MAX - 1] {
        let mut times = profile_pair(raw, false);
        times.extend(profile_pair(raw, true));
        let artifact = emit_profile(&times, false);
        for role in ["profile_load", "profile_unload"] {
            assert_eq!(
                artifact.attributes[format!("{role}_time_state").as_str()],
                "COMPLETE_RAW"
            );
            assert_eq!(
                artifact.attributes[format!("{role}_time_raw_known").as_str()],
                true
            );
            assert_eq!(
                artifact.attributes["timestamps"][role]["raw"],
                raw.to_string()
            );
            assert!(
                artifact.attributes["timestamps"][role]
                    .get("normalized")
                    .is_none()
            );
        }
    }
}
