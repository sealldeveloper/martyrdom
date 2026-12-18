use martyrdom_windows_wmi_repository::{
    AnalysisConfig, CollectingSink, InputMessage, PluginError, analyze_input,
    mapping::{UNMAPPED_PAGE, build_mapping_bytes},
    sid::encode_sid,
    wmi::{
        PAGE_SIZE, StructuredProp, TOC_ENTRY_SIZE, WmiClass, build_objects_page,
        build_structured_cim_record, build_wbem_instance_record,
    },
};
use serde_json::{Map, Value, json};
use std::{
    fs,
    io::Write,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tempfile::tempdir;

fn run_worker(messages: &[Value]) -> (Vec<Value>, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-windows-wmi-repository"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for m in messages {
            serde_json::to_writer(&mut *stdin, m).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "stderr: {stderr}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let frames = stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (frames, stdout, stderr)
}

#[test]
fn logical_page_reordering_with_highest_generation_mapping_and_correlation() {
    let dir = tempdir().unwrap();
    let system_sid = encode_sid("S-1-5-18").unwrap();
    let admin_sid = encode_sid("S-1-5-21-3623811015-3361044348-30300820-500").unwrap();
    let ft = 133_536_836_967_890_000u64; // 2024-02-29T12:34:56.789Z

    // Record 1: __EventFilter (Win10 SHA-256 WBEM instance)
    let filter_rec = build_wbem_instance_record(
        WmiClass::EventFilter,
        true,
        ft,
        None,
        &[
            (r"root\cimv2", false),
            ("LogonTriggerFilter", true),
            (
                "SELECT * FROM __InstanceCreationEvent WITHIN 30 WHERE TargetInstance ISA 'Win32_LogonSession'",
                false,
            ),
            ("WQL", false),
        ],
        Some(&system_sid),
    );

    // Record 2: CommandLineEventConsumer (Win7 MD5 WBEM instance)
    let cmd_rec = build_wbem_instance_record(
        WmiClass::CommandLineEventConsumer,
        false,
        ft,
        Some(false),
        &[
            ("BeaconCmdConsumer", false),
            (
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                false,
            ),
            (
                "powershell.exe -NoP -NonI -W Hidden -Enc SQBFAFgA",
                true,
            ),
            (r"C:\Windows\Temp", false),
        ],
        Some(&admin_sid),
    );

    // Record 3: ActiveScriptEventConsumer (structured CIM record with ScriptText + ScriptFileName)
    let script_rec = build_structured_cim_record(
        WmiClass::ActiveScriptEventConsumer,
        ft,
        &[
            ("Name", StructuredProp::Utf8("JScriptPersistence")),
            ("ScriptingEngine", StructuredProp::Utf8("JScript")),
            (
                "ScriptText",
                StructuredProp::Utf8(
                    "var s = new ActiveXObject('WScript.Shell'); s.Run('cmd.exe /c whoami', 0);",
                ),
            ),
            (
                "ScriptFileName",
                StructuredProp::Utf8(r"C:\ProgramData\update.js"),
            ),
            ("Namespace", StructuredProp::Utf8(r"root\subscription")),
            ("CreatorSID", StructuredProp::Sid(&admin_sid)),
        ],
    );

    // Record 4 & 5: __FilterToConsumerBinding linking LogonTriggerFilter -> both consumers
    let binding_cmd = build_wbem_instance_record(
        WmiClass::FilterToConsumerBinding,
        true,
        ft,
        None,
        &[
            (
                r#"\\.\root\subscription:__EventFilter.Name="LogonTriggerFilter""#,
                false,
            ),
            (
                r#"CommandLineEventConsumer.Name="BeaconCmdConsumer""#,
                false,
            ),
        ],
        Some(&system_sid),
    );
    let binding_script = build_structured_cim_record(
        WmiClass::FilterToConsumerBinding,
        ft,
        &[
            (
                "Filter",
                StructuredProp::Utf8(r#"__EventFilter.Name="LogonTriggerFilter""#),
            ),
            (
                "Consumer",
                StructuredProp::Utf8(r#"ActiveScriptEventConsumer.Name="JScriptPersistence""#),
            ),
            ("CreatorSID", StructuredProp::Sid(&admin_sid)),
        ],
    );

    // Benign CIM record on physical page 1
    let benign_rec = b"\x00Win32_Process\x00\x00svchost.exe\x00";

    // Physical layout (intentionally scrambled relative to logical order!):
    //   phys 0: binding_cmd (id=401) + binding_script (id=402)   <- logical page 3
    //   phys 1: benign record (id=999)                            <- logical page 1
    //   phys 2: script_rec (id=301)                               <- logical page 2
    //   phys 3: filter_rec (id=101) + cmd_rec (id=201)            <- logical page 0
    //   phys 4: stale/deleted filter that is NOT mapped in MAPPING2.MAP (only in old MAPPING1.MAP!)
    let stale_filter = build_structured_cim_record(
        WmiClass::EventFilter,
        ft,
        &[
            ("Name", StructuredProp::Utf8("DeletedOldFilter")),
            ("QueryLanguage", StructuredProp::Utf8("WQL")),
            ("Query", StructuredProp::Utf8("SELECT * FROM Win32_Process")),
            ("EventNamespace", StructuredProp::Utf8(r"root\cimv2")),
        ],
    );

    let phys0 = build_objects_page(&[(401, &binding_cmd), (402, &binding_script)]);
    let phys1 = build_objects_page(&[(999, benign_rec)]);
    let phys2 = build_objects_page(&[(301, &script_rec)]);
    let phys3 = build_objects_page(&[(101, &filter_rec), (201, &cmd_rec)]);
    let phys4 = build_objects_page(&[(555, &stale_filter)]);

    let mut objects_bytes = Vec::with_capacity(PAGE_SIZE * 5);
    objects_bytes.extend_from_slice(&phys0);
    objects_bytes.extend_from_slice(&phys1);
    objects_bytes.extend_from_slice(&phys2);
    objects_bytes.extend_from_slice(&phys3);
    objects_bytes.extend_from_slice(&phys4);

    let objects_path = dir.path().join("OBJECTS.DATA");
    fs::write(&objects_path, &objects_bytes).unwrap();

    // MAPPING1.MAP: older generation (10), maps phys 4 (stale)
    let map1_path = dir.path().join("MAPPING1.MAP");
    fs::write(&map1_path, build_mapping_bytes(10, &[4], true)).unwrap();

    // MAPPING2.MAP: highest generation (42), maps logical [0..5] -> phys [3, 1, 2, 0, UNMAPPED]
    let map2_path = dir.path().join("MAPPING2.MAP");
    fs::write(
        &map2_path,
        build_mapping_bytes(42, &[3, 1, 2, 0, UNMAPPED_PAGE], true),
    )
    .unwrap();

    // MAPPING3.MAP: intermediate generation (21)
    let map3_path = dir.path().join("MAPPING3.MAP");
    fs::write(&map3_path, build_mapping_bytes(21, &[0, 1], false)).unwrap();

    // INDEX.BTR: optional same-directory companion accepted cleanly
    let index_path = dir.path().join("INDEX.BTR");
    fs::write(&index_path, vec![0u8; 256]).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({
            "type": "start",
            "protocol": "martyrdom.plugin/v1",
            "run_id": "run-mapped",
            "config": {}
        }),
        json!({
            "type": "input",
            "input_id": "in-mapped",
            "staged_path": objects_path,
            "companions": [map1_path, map2_path, map3_path, index_path],
            "metadata": {
                "source_path": r"C:\Windows\System32\wbem\Repository\OBJECTS.DATA",
                "companion_source_paths": {
                    "MAPPING1.MAP": r"C:\Windows\System32\wbem\Repository\MAPPING1.MAP",
                    "MAPPING2.MAP": r"C:\Windows\System32\wbem\Repository\MAPPING2.MAP",
                    "MAPPING3.MAP": r"C:\Windows\System32\wbem\Repository\MAPPING3.MAP",
                    "INDEX.BTR": r"C:\Windows\System32\wbem\Repository\INDEX.BTR"
                }
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert_eq!(frames[0]["type"], "ready");
    assert_eq!(frames[0]["capabilities"]["logical_page_mapping"], true);
    assert_eq!(frames[0]["capabilities"]["binding_cross_correlation"], true);

    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    // Expect 5 persistence records (stale phys4 is unmapped in MAPPING2.MAP; benign phys1 ignored)
    assert_eq!(artifacts.len(), 5);

    // 1. Logical page 0 (phys 3): __EventFilter
    let a0 = &artifacts[0]["artifact"];
    assert_eq!(a0["type"], "windows.wmi_persistence");
    assert_eq!(a0["category"], "persistence");
    assert_eq!(a0["sensitivity"], "private");
    assert_eq!(a0["timestamp"], "2024-02-29T12:34:56.789Z");
    assert_eq!(a0["attributes"]["wmi_class"], "__EventFilter");
    assert_eq!(a0["attributes"]["name"], "LogonTriggerFilter");
    assert_eq!(a0["attributes"]["namespace"], r"root\subscription");
    assert_eq!(a0["attributes"]["query_language"], "WQL");
    assert!(
        a0["attributes"]["query"]
            .as_str()
            .unwrap()
            .contains("Win32_LogonSession")
    );
    assert_eq!(a0["attributes"]["event_namespace"], r"root\cimv2");
    assert_eq!(a0["attributes"]["creator_sid"], "S-1-5-18");
    assert_eq!(a0["attributes"]["page_index"], 0);
    assert_eq!(a0["attributes"]["physical_page_index"], 3);
    assert_eq!(a0["attributes"]["record_id"], 101);
    assert_eq!(
        a0["attributes"]["byte_offset"],
        3 * PAGE_SIZE as u64 + 3 * TOC_ENTRY_SIZE as u64
    );
    assert_eq!(a0["attributes"]["crc32_valid"], true);
    assert_eq!(a0["attributes"]["mapping_used"], "MAPPING2.MAP");
    assert_eq!(a0["attributes"]["physical_fallback"], false);
    assert_eq!(a0["attributes"]["binding_resolved"], true);
    assert_eq!(
        a0["attributes"]["bound_consumer"]["name"],
        "BeaconCmdConsumer"
    );
    assert_eq!(
        a0["provenance"]["parser"],
        "org.martyrdom.windows.wmi-repository"
    );

    // 2. Logical page 0 (phys 3): CommandLineEventConsumer
    let a1 = &artifacts[1]["artifact"];
    assert_eq!(a1["attributes"]["wmi_class"], "CommandLineEventConsumer");
    assert_eq!(a1["attributes"]["name"], "BeaconCmdConsumer");
    assert_eq!(
        a1["attributes"]["executable_path"],
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    );
    assert_eq!(
        a1["attributes"]["command_line_template"],
        "powershell.exe -NoP -NonI -W Hidden -Enc SQBFAFgA"
    );
    assert_eq!(a1["attributes"]["working_directory"], r"C:\Windows\Temp");
    assert_eq!(a1["attributes"]["run_interactively"], false);
    assert_eq!(
        a1["attributes"]["creator_sid"],
        "S-1-5-21-3623811015-3361044348-30300820-500"
    );
    assert_eq!(a1["attributes"]["page_index"], 0);
    assert_eq!(a1["attributes"]["physical_page_index"], 3);
    assert_eq!(a1["attributes"]["record_id"], 201);
    assert_eq!(a1["attributes"]["binding_resolved"], true);
    assert_eq!(
        a1["attributes"]["bound_filter"]["name"],
        "LogonTriggerFilter"
    );

    // 3. Logical page 2 (phys 2): ActiveScriptEventConsumer
    let a2 = &artifacts[2]["artifact"];
    assert_eq!(a2["attributes"]["wmi_class"], "ActiveScriptEventConsumer");
    assert_eq!(a2["attributes"]["name"], "JScriptPersistence");
    assert_eq!(a2["attributes"]["scripting_engine"], "JScript");
    assert!(
        a2["attributes"]["script_text"]
            .as_str()
            .unwrap()
            .contains("ActiveXObject")
    );
    assert_eq!(
        a2["attributes"]["script_file_name"],
        r"C:\ProgramData\update.js"
    );
    assert_eq!(a2["attributes"]["page_index"], 2);
    assert_eq!(a2["attributes"]["physical_page_index"], 2);
    assert_eq!(a2["attributes"]["record_id"], 301);
    assert_eq!(a2["attributes"]["binding_resolved"], true);

    // 4 & 5. Logical page 3 (phys 0): __FilterToConsumerBinding records
    let a3 = &artifacts[3]["artifact"];
    assert_eq!(a3["attributes"]["wmi_class"], "__FilterToConsumerBinding");
    assert_eq!(a3["attributes"]["page_index"], 3);
    assert_eq!(a3["attributes"]["physical_page_index"], 0);
    assert_eq!(a3["attributes"]["record_id"], 401);
    assert_eq!(a3["attributes"]["binding_resolved"], true);
    assert_eq!(
        a3["attributes"]["bound_filter"]["name"],
        "LogonTriggerFilter"
    );
    assert_eq!(a3["attributes"]["bound_filter"]["page_index"], 0);
    assert_eq!(
        a3["attributes"]["bound_consumer"]["wmi_class"],
        "CommandLineEventConsumer"
    );
    assert_eq!(
        a3["attributes"]["bound_consumer"]["name"],
        "BeaconCmdConsumer"
    );

    let a4 = &artifacts[4]["artifact"];
    assert_eq!(a4["attributes"]["wmi_class"], "__FilterToConsumerBinding");
    assert_eq!(a4["attributes"]["record_id"], 402);
    assert_eq!(a4["attributes"]["binding_resolved"], true);
    assert_eq!(
        a4["attributes"]["bound_consumer"]["wmi_class"],
        "ActiveScriptEventConsumer"
    );
    assert_eq!(
        a4["attributes"]["bound_consumer"]["name"],
        "JScriptPersistence"
    );

    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["artifacts"], 5);
    assert_eq!(complete["stats"]["warnings"], 0);
    assert_eq!(complete["stats"]["pages_scanned"], 4);
    assert_eq!(complete["stats"]["bindings_correlated"], 2);
    assert_eq!(complete["stats"]["physical_fallback"], false);
}

#[test]
fn multi_page_record_reassembled_across_reordered_logical_pages() {
    let dir = tempdir().unwrap();
    let sid = encode_sid("S-1-5-18").unwrap();
    let long_script = format!(
        "Dim x\n{}\nCreateObject(\"WScript.Shell\").Run \"calc.exe\"",
        "x = x + 1\n".repeat(900)
    );
    assert!(long_script.len() > PAGE_SIZE);

    let record = build_structured_cim_record(
        WmiClass::ActiveScriptEventConsumer,
        133_536_836_967_890_000,
        &[
            ("Name", StructuredProp::Utf8("MultiPageVbs")),
            ("ScriptingEngine", StructuredProp::Utf8("VBScript")),
            ("ScriptText", StructuredProp::Utf8(&long_script)),
            ("CreatorSID", StructuredProp::Sid(&sid)),
        ],
    );
    assert!(record.len() > PAGE_SIZE);

    // Split across logical page 0 (phys 1) and logical page 1 (phys 0)
    let first_offset = 2 * TOC_ENTRY_SIZE;
    let first_cap = PAGE_SIZE - first_offset;
    let crc = crc32fast::hash(&record);

    let mut phys1 = [0u8; PAGE_SIZE];
    phys1[0..4].copy_from_slice(&777u32.to_le_bytes());
    phys1[4..8].copy_from_slice(&(first_offset as u32).to_le_bytes());
    phys1[8..12].copy_from_slice(&(record.len() as u32).to_le_bytes());
    phys1[12..16].copy_from_slice(&crc.to_le_bytes());
    phys1[first_offset..PAGE_SIZE].copy_from_slice(&record[..first_cap]);

    let mut phys0 = [0u8; PAGE_SIZE];
    let rem = record.len() - first_cap;
    phys0[..rem].copy_from_slice(&record[first_cap..]);

    let mut objects = Vec::with_capacity(PAGE_SIZE * 2);
    objects.extend_from_slice(&phys0);
    objects.extend_from_slice(&phys1);

    let obj_path = dir.path().join("OBJECTS.DATA");
    let map_path = dir.path().join("MAPPING1.MAP");
    fs::write(&obj_path, &objects).unwrap();
    // Logical 0 -> phys 1, Logical 1 -> phys 0
    fs::write(&map_path, build_mapping_bytes(3, &[1, 0], false)).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "run-mp", "config": {}}),
        json!({
            "type": "input",
            "input_id": "in-mp",
            "staged_path": obj_path,
            "companions": [map_path],
            "metadata": {
                "source_path": "wbem/Repository/OBJECTS.DATA",
                "companion_source_paths": ["wbem/Repository/MAPPING1.MAP"]
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 1);
    let attrs = &artifacts[0]["artifact"]["attributes"];
    assert_eq!(attrs["wmi_class"], "ActiveScriptEventConsumer");
    assert_eq!(attrs["name"], "MultiPageVbs");
    assert_eq!(attrs["scripting_engine"], "VBScript");
    assert_eq!(attrs["script_text"], long_script);
    assert_eq!(attrs["crc32_valid"], true);
    assert_eq!(attrs["page_index"], 0);
    assert_eq!(attrs["physical_page_index"], 1);
    assert_eq!(attrs["mapping_used"], "MAPPING1.MAP");
}

#[test]
fn physical_page_fallback_without_map_companion() {
    let dir = tempdir().unwrap();
    let sid = encode_sid("S-1-5-18").unwrap();
    let ft = 133_536_836_967_890_000u64;

    let filter = build_structured_cim_record(
        WmiClass::EventFilter,
        ft,
        &[
            ("Name", StructuredProp::Utf8("StartupFilter")),
            ("QueryLanguage", StructuredProp::Utf8("WQL")),
            (
                "Query",
                StructuredProp::Utf8(
                    "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'",
                ),
            ),
            ("EventNamespace", StructuredProp::Utf8(r"root\cimv2")),
            ("CreatorSID", StructuredProp::Sid(&sid)),
        ],
    );
    let consumer = build_structured_cim_record(
        WmiClass::CommandLineEventConsumer,
        ft,
        &[
            ("Name", StructuredProp::Utf8("StartupCmd")),
            ("ExecutablePath", StructuredProp::Utf8(r"C:\Windows\System32\cmd.exe")),
            ("CommandLineTemplate", StructuredProp::Utf8("cmd.exe /c echo persist")),
            ("RunInteractively", StructuredProp::Bool(true)),
            ("CreatorSID", StructuredProp::Sid(&sid)),
        ],
    );
    let binding = build_structured_cim_record(
        WmiClass::FilterToConsumerBinding,
        ft,
        &[
            ("Filter", StructuredProp::Utf8(r#"__EventFilter.Name="StartupFilter""#)),
            (
                "Consumer",
                StructuredProp::Utf8(r#"CommandLineEventConsumer.Name="StartupCmd""#),
            ),
            ("CreatorSID", StructuredProp::Sid(&sid)),
        ],
    );

    let p0 = build_objects_page(&[(1, &filter)]);
    let p1 = build_objects_page(&[(2, &consumer), (3, &binding)]);

    let mut data = Vec::with_capacity(PAGE_SIZE * 2);
    data.extend_from_slice(&p0);
    data.extend_from_slice(&p1);
    let obj_path = dir.path().join("OBJECTS.DATA");
    fs::write(&obj_path, &data).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "run-fb", "config": {}}),
        json!({
            "type": "input",
            "input_id": "in-fb",
            "staged_path": obj_path,
            "metadata": {
                "source_path": "OBJECTS.DATA"
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert_eq!(artifacts.len(), 3);
    for a in &artifacts {
        assert_eq!(a["artifact"]["attributes"]["physical_fallback"], true);
        assert!(a["artifact"]["attributes"]["mapping_used"].is_null());
    }
    let bind = &artifacts[2]["artifact"]["attributes"];
    assert_eq!(bind["wmi_class"], "__FilterToConsumerBinding");
    assert_eq!(bind["binding_resolved"], true);
    assert_eq!(bind["bound_filter"]["name"], "StartupFilter");
    assert_eq!(bind["bound_consumer"]["name"], "StartupCmd");

    let complete = frames.iter().find(|f| f["type"] == "complete").unwrap();
    assert_eq!(complete["stats"]["physical_fallback"], true);
    assert_eq!(complete["stats"]["artifacts"], 3);
    assert_eq!(complete["stats"]["bindings_correlated"], 1);
}

#[test]
fn empty_and_benign_objects_data_yield_zero_artifacts_cleanly() {
    let dir = tempdir().unwrap();

    // 1. 0-byte OBJECTS.DATA
    let empty_path = dir.path().join("empty_OBJECTS.DATA");
    fs::write(&empty_path, b"").unwrap();

    // 2. Benign 2-page OBJECTS.DATA (zero page + benign Win32_Process + class definition schema)
    let zero_page = [0u8; PAGE_SIZE];
    let benign_proc = b"\x00Win32_Process\x00\x00explorer.exe\x00\x00C:\\Windows\\explorer.exe\x00";
    let mut class_def = Vec::new();
    for s in [
        "__EventFilter",
        "QueryLanguage",
        "EventNamespace",
        "EventAccess",
        "CommandLineTemplate",
    ] {
        class_def.push(0x00);
        class_def.extend_from_slice(s.as_bytes());
        class_def.push(0x00);
    }
    let benign_page = build_objects_page(&[(10, benign_proc), (11, &class_def)]);
    let mut benign_data = Vec::with_capacity(PAGE_SIZE * 2);
    benign_data.extend_from_slice(&zero_page);
    benign_data.extend_from_slice(&benign_page);
    let benign_path = dir.path().join("benign_OBJECTS.DATA");
    fs::write(&benign_path, &benign_data).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "run-clean", "config": {}}),
        json!({
            "type": "input",
            "input_id": "in-empty",
            "staged_path": empty_path,
            "metadata": {"source_path": r"C:\Windows\System32\wbem\Repository\OBJECTS.DATA"}
        }),
        json!({
            "type": "input",
            "input_id": "in-benign",
            "staged_path": benign_path,
            "metadata": {"source_path": r"C:\Windows\System32\wbem\Repository\OBJECTS.DATA"}
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    let artifacts: Vec<&Value> = frames.iter().filter(|f| f["type"] == "artifact").collect();
    assert!(artifacts.is_empty());

    let c_empty = frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "in-empty")
        .unwrap();
    assert_eq!(c_empty["stats"]["artifacts"], 0);
    assert_eq!(c_empty["stats"]["warnings"], 0);

    let c_benign = frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "in-benign")
        .unwrap();
    assert_eq!(c_benign["stats"]["artifacts"], 0);
    assert_eq!(c_benign["stats"]["warnings"], 0);
    assert_eq!(c_benign["stats"]["pages_scanned"], 2);
}

#[test]
fn handles_corrupt_truncated_pages_and_corrupt_mapping_gracefully() {
    let dir = tempdir().unwrap();

    // 1. Truncated file (< 8 KiB)
    let trunc_path = dir.path().join("trunc_OBJECTS.DATA");
    fs::write(&trunc_path, vec![0xAAu8; 500]).unwrap();

    // 2. Corrupt page 0 (unterminated TOC filled with 0xFF) + valid page 1 with
    //    one out-of-bounds TOC entry and one valid __EventFilter + trailing 100 bytes
    let corrupt_page0 = [0xFFu8; PAGE_SIZE];
    let filter_rec = build_structured_cim_record(
        WmiClass::EventFilter,
        0,
        &[
            ("Name", StructuredProp::Utf8("RecoveredFilter")),
            ("QueryLanguage", StructuredProp::Utf8("WQL")),
            ("Query", StructuredProp::Utf8("SELECT * FROM Win32_ProcessStartTrace")),
            ("EventNamespace", StructuredProp::Utf8(r"root\cimv2")),
        ],
    );
    let mut mixed_page1 = [0u8; PAGE_SIZE];
    // Entry 0: invalid offset < toc_end (corrupt)
    mixed_page1[0..4].copy_from_slice(&1u32.to_le_bytes());
    mixed_page1[4..8].copy_from_slice(&4u32.to_le_bytes());
    mixed_page1[8..12].copy_from_slice(&32u32.to_le_bytes());
    // Entry 1: valid filter_rec at offset 64
    let off = 64usize;
    let crc = crc32fast::hash(&filter_rec);
    mixed_page1[16..20].copy_from_slice(&2u32.to_le_bytes());
    mixed_page1[20..24].copy_from_slice(&(off as u32).to_le_bytes());
    mixed_page1[24..28].copy_from_slice(&(filter_rec.len() as u32).to_le_bytes());
    mixed_page1[28..32].copy_from_slice(&crc.to_le_bytes());
    // Entry 2 at 32..48 is all zeros (TOC sentinel)
    mixed_page1[off..off + filter_rec.len()].copy_from_slice(&filter_rec);

    let mut mixed_bytes = Vec::new();
    mixed_bytes.extend_from_slice(&corrupt_page0);
    mixed_bytes.extend_from_slice(&mixed_page1);
    mixed_bytes.extend_from_slice(&[0x55u8; 100]); // trailing partial page
    let mixed_path = dir.path().join("mixed_OBJECTS.DATA");
    fs::write(&mixed_path, &mixed_bytes).unwrap();

    // Corrupt MAPPING1.MAP -> should trigger warning and fall back to physical scan
    let bad_map = dir.path().join("MAPPING1.MAP");
    fs::write(&bad_map, b"NOT_A_VALID_MAPPING_FILE").unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "run-corrupt", "config": {}}),
        json!({
            "type": "input",
            "input_id": "in-trunc",
            "staged_path": trunc_path,
            "metadata": {"source_path": "wbem/Repository/OBJECTS.DATA"}
        }),
        json!({
            "type": "input",
            "input_id": "in-mixed",
            "staged_path": mixed_path,
            "companions": [bad_map],
            "metadata": {
                "source_path": "wbem/Repository/OBJECTS.DATA",
                "companion_source_paths": {
                    "MAPPING1.MAP": "wbem/Repository/MAPPING1.MAP"
                }
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    let c_trunc = frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "in-trunc")
        .unwrap();
    assert_eq!(c_trunc["stats"]["artifacts"], 0);
    assert!(c_trunc["stats"]["warnings"].as_u64().unwrap() >= 1);

    let mixed_arts: Vec<&Value> = frames
        .iter()
        .filter(|f| f["type"] == "artifact" && f["input_id"] == "in-mixed")
        .collect();
    assert_eq!(mixed_arts.len(), 1);
    assert_eq!(
        mixed_arts[0]["artifact"]["attributes"]["name"],
        "RecoveredFilter"
    );
    assert_eq!(
        mixed_arts[0]["artifact"]["attributes"]["physical_fallback"],
        true
    );
    let c_mixed = frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "in-mixed")
        .unwrap();
    // Warnings for: bad mapping + trailing partial bytes + corrupt page 0 + bad TOC entry in page 1
    assert!(c_mixed["stats"]["warnings"].as_u64().unwrap() >= 4);
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_and_cross_directory_companions() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let real_obj = dir.path().join("OBJECTS.DATA");
    fs::write(&real_obj, vec![0u8; PAGE_SIZE]).unwrap();
    let link_obj = dir.path().join("link_OBJECTS.DATA");
    symlink(&real_obj, &link_obj).unwrap();

    let real_map = dir.path().join("real.map");
    fs::write(&real_map, build_mapping_bytes(1, &[0], true)).unwrap();
    let link_map = dir.path().join("MAPPING1.MAP");
    symlink(&real_map, &link_map).unwrap();

    let real_idx = dir.path().join("real.btr");
    fs::write(&real_idx, b"idx").unwrap();
    let link_idx = dir.path().join("INDEX.BTR");
    symlink(&real_idx, &link_idx).unwrap();

    let (frames, _, stderr) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "run-sec", "config": {}}),
        // 1. Primary symlink rejected
        json!({
            "type": "input",
            "input_id": "in-sym-obj",
            "staged_path": link_obj,
            "metadata": {"source_path": "C:/Windows/System32/wbem/Repository/OBJECTS.DATA"}
        }),
        // 2. Companion MAPPING1.MAP symlink rejected
        json!({
            "type": "input",
            "input_id": "in-sym-map",
            "staged_path": real_obj,
            "companions": [link_map],
            "metadata": {
                "source_path": "C:/Windows/System32/wbem/Repository/OBJECTS.DATA",
                "companion_source_paths": {
                    "MAPPING1.MAP": "C:/Windows/System32/wbem/Repository/MAPPING1.MAP"
                }
            }
        }),
        // 3. Companion INDEX.BTR symlink rejected
        json!({
            "type": "input",
            "input_id": "in-sym-idx",
            "staged_path": real_obj,
            "companions": [link_idx],
            "metadata": {
                "source_path": "C:/Windows/System32/wbem/Repository/OBJECTS.DATA",
                "companion_source_paths": {
                    "INDEX.BTR": "C:/Windows/System32/wbem/Repository/INDEX.BTR"
                }
            }
        }),
        // 4. Cross-directory companion rejected
        json!({
            "type": "input",
            "input_id": "in-cross-dir",
            "staged_path": real_obj,
            "companions": [real_map],
            "metadata": {
                "source_path": "C:/Windows/System32/wbem/Repository/OBJECTS.DATA",
                "companion_source_paths": [
                    "C:/Windows/Temp/MAPPING1.MAP"
                ]
            }
        }),
        // 5. Missing companion_source_paths rejected
        json!({
            "type": "input",
            "input_id": "in-no-comp-meta",
            "staged_path": real_obj,
            "companions": [real_map],
            "metadata": {
                "source_path": "C:/Windows/System32/wbem/Repository/OBJECTS.DATA"
            }
        }),
        // 6. Wrong source basename rejected
        json!({
            "type": "input",
            "input_id": "in-wrong-name",
            "staged_path": real_obj,
            "metadata": {
                "source_path": "C:/Windows/System32/wbem/Repository/NOT_OBJECTS.BIN"
            }
        }),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    let err_for = |id: &str| {
        frames
            .iter()
            .find(|f| f["type"] == "error" && f["input_id"] == id)
            .unwrap()["code"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(err_for("in-sym-obj"), "INPUT_LIMIT");
    assert_eq!(err_for("in-sym-map"), "INPUT_LIMIT");
    assert_eq!(err_for("in-sym-idx"), "INPUT_LIMIT");
    assert_eq!(err_for("in-cross-dir"), "INVALID_CONTEXT");
    assert_eq!(err_for("in-no-comp-meta"), "INVALID_CONTEXT");
    assert_eq!(err_for("in-wrong-name"), "INVALID_CONTEXT");
}

#[test]
fn cancellation_and_protocol_errors() {
    let dir = tempdir().unwrap();
    let obj_path = dir.path().join("OBJECTS.DATA");
    let rec = build_structured_cim_record(
        WmiClass::EventFilter,
        0,
        &[
            ("Name", StructuredProp::Utf8("CancelFilter")),
            ("QueryLanguage", StructuredProp::Utf8("WQL")),
            ("Query", StructuredProp::Utf8("SELECT * FROM Win32_Process")),
        ],
    );
    fs::write(&obj_path, build_objects_page(&[(1, &rec)])).unwrap();

    // 1. Direct library cancellation
    let mut meta = Map::new();
    meta.insert(
        "source_path".into(),
        json!(r"C:\Windows\System32\wbem\Repository\OBJECTS.DATA"),
    );
    let input = InputMessage {
        input_id: "in-cancel".into(),
        object_id: None,
        staged_path: obj_path.clone(),
        companions: vec![],
        metadata: meta,
    };
    let config = AnalysisConfig::default();
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut sink = CollectingSink::default();
    let err = analyze_input(&input, &config, cancelled.clone(), &mut sink).unwrap_err();
    assert!(matches!(err, PluginError::Cancelled));
    assert!(sink.artifacts.is_empty());
    cancelled.store(false, Ordering::Relaxed);

    // 2. Protocol-level errors and cancellation
    let (frames, _, stderr) = run_worker(&[
        json!({"type": "start", "protocol": "martyrdom.plugin/v99", "run_id": "r1", "config": {}}),
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r2", "config": {"unknownKey": 123}}),
        json!({"type": "input", "input_id": "no-start", "staged_path": obj_path, "metadata": {"source_path": "OBJECTS.DATA"}}),
        json!({"type": "start", "protocol": "martyrdom.plugin/v1", "run_id": "r3", "config": {}}),
        json!({"type": "cancel"}),
        json!({"type": "input", "input_id": "cancelled-in", "staged_path": obj_path, "metadata": {"source_path": "OBJECTS.DATA"}}),
        json!({"type": "finish"}),
    ]);

    assert!(stderr.is_empty());
    assert_eq!(frames[0]["type"], "error");
    assert_eq!(frames[0]["code"], "PROTOCOL_ERROR");
    assert_eq!(frames[1]["type"], "error");
    assert_eq!(frames[1]["code"], "INVALID_CONFIG");
    assert_eq!(frames[2]["type"], "error");
    assert_eq!(frames[2]["code"], "INVALID_CONFIG");
    assert_eq!(frames[2]["input_id"], "no-start");
    assert_eq!(frames[3]["type"], "ready");

    let cancel_err = frames
        .iter()
        .find(|f| f["type"] == "error" && f["input_id"] == "cancelled-in")
        .unwrap();
    assert_eq!(cancel_err["code"], "CANCELLED");
    let cancel_complete = frames
        .iter()
        .find(|f| f["type"] == "complete" && f["input_id"] == "cancelled-in")
        .unwrap();
    assert_eq!(cancel_complete["stats"]["cancelled"], true);
}
