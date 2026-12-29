use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
fn run(config: Value, kind: &str, cancel: bool) -> Vec<Value> {
    run_with_path(config, kind, cancel, None)
}
fn run_with_path(
    config: Value,
    kind: &str,
    cancel: bool,
    path: Option<&std::path::Path>,
) -> Vec<Value> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_martyrdom-volatility"));
    if let Some(path) = path {
        command.env("PATH", path);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut writer = child.stdin.take().unwrap();
    writeln!(
        writer,
        "{}",
        json!({"type":"start","protocol":"martyrdom.plugin/v1","run_id":"test","config":config})
    )
    .unwrap();
    if cancel {
        writeln!(writer, "{}", json!({"type":"cancel"})).unwrap()
    }
    writeln!(writer,"{}",json!({"type":"input","input_id":"mem","staged_path":concat!(env!("CARGO_MANIFEST_DIR"),"/fixtures/fake-volatility.jsonl"),"metadata":{"source_kind":kind}})).unwrap();
    drop(writer);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains("NOT_EXPORTED"));
    text.lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect()
}
fn fake() -> Value {
    json!({"backend":"fake","allowTestBackend":true})
}
#[test]
fn defaults_to_three_windows_families() {
    let frames = run(fake(), "memory-dump", false);
    let manifest: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(manifest["network"], false);
    assert_eq!(manifest["mode"], "data-source");
    assert_eq!(manifest["outputs"].as_array().unwrap().len(), 5);
    for name in ["memory.process", "memory.module", "memory.network"] {
        assert!(
            manifest["outputs"]
                .as_array()
                .unwrap()
                .contains(&json!(name))
        );
        assert!(frames.iter().any(|f|f["artifact"]["type"]==name && f["artifact"]["sensitivity"]=="private"))
    }
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 3);
}
#[test]
fn v3_additional_inventories() {
    let cases = [
        (
            "linux.pslist.PsList",
            "memory.process",
            json!({"process_name":"example","pid":32,"ppid":1,"create_time":"2024-02-03T12:00:00+00:00"}),
        ),
        (
            "mac.pslist.PsList",
            "memory.process",
            json!({"process_name":"example","pid":32,"ppid":1,"create_time":"2024-02-03T12:00:00+00:00"}),
        ),
        (
            "linux.lsmod.Lsmod",
            "memory.module",
            json!({"module_name":"example.ko","offset":256,"code_size":512}),
        ),
        (
            "mac.lsmod.Lsmod",
            "memory.module",
            json!({"module_name":"example.kext","offset":128,"size":64}),
        ),
        (
            "windows.svcscan.SvcScan",
            "memory.service",
            json!({"pid":123,"service_name":"example","display_name":"Example service","service_type":"shared","start_type":"manual","state":"running"}),
        ),
        (
            "windows.registry.hivelist.HiveList",
            "memory.hive",
            json!({"hive_path":"example.hive","offset":1234}),
        ),
    ];
    for (plugin, kind, attributes) in cases {
        let mut config = fake();
        config["plugins"] = json!([plugin]);
        let frames = run(config, "memory-dump", false);
        assert_eq!(
            frames.last().unwrap()["stats"]["artifacts"],
            1,
            "{frames:?}"
        );
        let artifact = &frames.iter().find(|f| f["type"] == "artifact").unwrap()["artifact"];
        assert_eq!(artifact["type"], kind);
        let mut inventory = artifact["attributes"].as_object().unwrap().clone();
        assert_eq!(inventory.remove("engine_version"), Some(json!(3)));
        for key in ["test_only", "backend", "volatility_version"] {
            inventory.remove(key).unwrap();
        }
        assert_eq!(Value::Object(inventory), attributes);
        assert_eq!(artifact["sensitivity"], "private");
    }
}

#[test]
fn combined_requires_windows_profile_and_matching_inventory() {
    for mut config in [
        json!({}),
        json!({"profile":"Win bad"}),
        json!({"profile":"Win7SP1x64","volatilityVersion":2}),
        json!({"profile":"Win7SP1x64","plugins":["linux.pslist.PsList"]}),
        json!({"profile":"Win7SP1x64","plugins":["windows.svcscan.SvcScan"]}),
    ] {
        config["includeVolatility2"] = json!(true);
        assert!(martyrdom_volatility::VolatilityConfig::from_json(&config).is_err());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn combined_keeps_engines_separate_and_survives_missing_tools() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let install = |name: &str, script: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    };
    let run = || {
        run_with_path(
            json!({"backend":"external","volatilityVersion":3,"includeVolatility2":true,"profile":"Win7SP1x64","plugins":["windows.pslist.PsList","windows.svcscan.SvcScan"]}),
            "memory-dump",
            false,
            Some(dir.path()),
        )
    };
    install(
        "vol2",
        r#"#!/bin/sh
if [ "$1" = -h ]; then
 echo 'Volatility Foundation Volatility Framework 2.6.1'
 echo '--filename --profile --output pslist'
 exit 0
fi
[ "$3 $4 $5" = '--profile=Win7SP1x64 --output=json pslist' ] || exit 1
echo '{"columns":["Name","Pid"],"rows":[["System",4]]}'
"#,
    );
    let frames = run();
    assert_eq!(
        frames.last().unwrap()["stats"]["plugins_failed"],
        2,
        "{frames:?}"
    );
    assert!(
        frames
            .iter()
            .any(|f| f["artifact"]["attributes"]["engine_version"] == 2)
    );
    install(
        "vol",
        r#"#!/bin/sh
if [ "$1" = -h ]; then
 echo 'Volatility 3 Framework 2.28.3'
 echo '--offline --cache-path --renderer --file jsonl windows.pslist.PsList windows.svcscan.SvcScan'
 exit 0
fi
[ "$3 ${11}" = '--offline windows.pslist.PsList' ] || exit 1
echo '{"PID":4,"ImageFileName":"System"}'
"#,
    );
    let frames = run();
    assert_eq!(
        frames[0]["capability"]["selected_plugins"],
        json!(["windows.pslist.PsList", "windows.svcscan.SvcScan", "pslist"])
    );
    assert_eq!(
        frames.last().unwrap()["stats"]["plugins_failed"],
        1,
        "{frames:?}"
    );
    let rows: Vec<_> = frames.iter().filter_map(|f| f.get("artifact")).collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["attributes"]["engine_version"], 3);
    assert_eq!(rows[1]["attributes"]["engine_version"], 2);
    assert_eq!(rows[1]["provenance"]["profile"], "Win7SP1x64");
    assert!(rows[0]["provenance"]["profile"].is_null());
    std::fs::remove_file(dir.path().join("vol2")).unwrap();
    let frames = run();
    assert_eq!(frames.last().unwrap()["stats"]["plugins_failed"], 2);
    assert!(
        frames
            .iter()
            .any(|f| f["artifact"]["attributes"]["engine_version"] == 3)
    );
}

#[test]
fn rejects_cross_platform_and_v2_extensions() {
    for config in [
        json!({"plugins":["mac.pslist.PsList","linux.lsmod.Lsmod"]}),
        json!({"plugins":["windows.svcscan.SvcScan","windows.svcscan.SvcScan"]}),
        json!({"volatilityVersion":2,"profile":"Win7SP1x64","plugins":["windows.registry.hivelist.HiveList"]}),
    ] {
        assert!(martyrdom_volatility::VolatilityConfig::from_json(&config).is_err());
    }
}

#[cfg(unix)]
#[test]
fn missing_symbols_sanitized_and_other_plugins_continue() {
    let frames = external(
        r#"#!/bin/sh
if [ "$1" = -h ]; then
 echo 'Volatility 3 Framework 2.28.3'
 echo '--offline --cache-path --renderer --file jsonl linux.pslist.PsList linux.lsmod.Lsmod'
 exit 0
fi
[ "$3" = --offline ] && [ "$#" = 11 ] || exit 1
case "${11}" in
linux.pslist.PsList) echo 'Unsatisfied requirement plugins.PsList.kernel.symbol_table_name: NOT_EXPORTED'; exit 1 ;;
linux.lsmod.Lsmod) echo '{"Module Name":"example","Load Arguments":"NOT_EXPORTED"}' ;;
esac
"#,
        json!({"plugins":["linux.pslist.PsList","linux.lsmod.Lsmod"]}),
    );
    assert!(
        frames
            .iter()
            .any(|f| f["code"] == "VOLATILITY_SYMBOLS_UNAVAILABLE")
    );
    assert_eq!(frames.last().unwrap()["stats"]["plugins_failed"], 1);
    assert_eq!(frames.last().unwrap()["stats"]["artifacts"], 1);
}

#[test]
fn wrong_kind_and_cancel_rejected() {
    for (kind, cancel, code) in [
        ("image", false, "UNSUPPORTED_INPUT"),
        ("memory-dump", true, "CANCELLED"),
    ] {
        let frames = run(fake(), kind, cancel);
        assert!(frames.iter().any(|f| f["code"] == code));
        assert!(frames.iter().all(|f| f["type"] != "artifact"))
    }
}
#[test]
fn closed_config() {
    use martyrdom_volatility::VolatilityConfig;
    assert!(VolatilityConfig::from_json(&json!({})).is_ok());
    for config in [
        json!({"plugins":["windows.unlisted.FakePlugin"]}),
        json!({"plugins":["windows.pslist.Other"]}),
        json!({"plugins":[{"name":"windows.pslist.PsList","arguments":["--dump"]}]}),
        json!({"arguments":["--dump"]}),
        json!({"volatilityModule":"anything"}),
        json!({"volatilityVersion":2}),
        json!({"volatilityVersion":2,"profile":"Win7 --dump"}),
        json!({"volatilityVersion":2,"profile":"Win7SP1x64","plugins":["hashdump"]}),
        json!({"backend":"fake"}),
    ] {
        assert!(VolatilityConfig::from_json(&config).is_err(), "{config}")
    }
}
#[test]
fn missing_dependency() {
    let frames = run(
        json!({"backend":"external","volatilityPath":std::env::temp_dir().join("definitely-not-installed-volatility")}),
        "memory-dump",
        false,
    );
    assert_eq!(frames[0]["code"], "DEPENDENCY_UNAVAILABLE")
}
#[cfg(unix)]
fn external(script: &str, mut config: Value) -> Vec<Value> {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let tool = dir.path().join("local tool");
    std::fs::write(&tool, script).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
    config["backend"] = json!("external");
    config["volatilityPath"] = json!(tool);
    let frames = run(config, "memory-dump", false);
    assert_eq!(
        frames[0]["capability"]["offline_enforced"], true,
        "{frames:?}"
    );
    frames
}
#[test]
#[cfg(unix)]
fn external_v3() {
    let frames = external(
        r#"#!/bin/sh
if [ "$1" = -h ]; then
 echo 'Volatility 3 Framework 2.29.0'
 echo '--offline --cache-path --renderer --file jsonl windows.pslist.PsList'
 exit 0
fi
[ "$3 $4 $5 $6 $7 $9 ${11}" = '--offline -q -r jsonl --cache-path -o windows.pslist.PsList' ] || exit 1
printf '%s\n' '{"PID":321,"ImageFileName":"test.exe","CommandLine":"NOT_EXPORTED"}'
"#,
        json!({"plugins":["windows.pslist.PsList"]}),
    );
    assert!(
        frames
            .iter()
            .any(|f| f["artifact"]["attributes"]["pid"] == 321),
        "{frames:?}"
    );
}
#[test]
#[cfg(target_os = "linux")]
fn external_v2() {
    let frames = external(
        r#"#!/bin/sh
if [ "$1" = -h ]; then
 echo 'Volatility Foundation Volatility Framework 2.6.1' >&2
 echo '--filename --profile --output pslist modules netscan'
 exit 0
fi
[ "$1 $3 $4 $#" = '-f --profile=Win7SP1x64 --output=json 5' ] || exit 1
case "$5" in
pslist) echo '{"columns":["Name","Pid","Time created","CommandLine"],"rows":[["System",4,"2024-01-01 00:00:00 UTC+0000","NOT_EXPORTED"]]}' ;;
modules) echo '{"columns":["Name","Base"],"rows":[["example.sys",4096]]}' ;;
netscan) echo '{"columns":["Local Address","Foreign Address","Proto"],"rows":[["[::1]:123","192.0.2.1:443","TCP"]]}' ;;
esac
"#,
        json!({"volatilityVersion":2,"profile":"Win7SP1x64"}),
    );
    assert_eq!(
        frames.last().unwrap()["stats"]["artifacts"],
        3,
        "{frames:?}"
    );
    assert!(
        frames
            .iter()
            .any(|f| f["artifact"]["attributes"]["remote_port"] == 443)
    );
    assert!(
        frames
            .iter()
            .any(|f| f["artifact"]["attributes"]["timestamp"] == "2024-01-01T00:00:00.000000Z"
                || f["artifact"]["timestamp"] == "2024-01-01T00:00:00.000000Z")
    );
}

#[cfg(unix)]
#[test]
fn auto_discovers_local_isf_cache_and_passes_symbol_dirs_or_warns_with_banner() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let dump = dir.path().join("ubuntu.raw");
    let mut img = vec![0u8; 4096];
    let banner = b"Linux version 6.8.0-49-generic (buildd@lcy02-amd64-042) (x86_64-linux-gnu-gcc-13)\0";
    img[128..128 + banner.len()].copy_from_slice(banner);
    std::fs::write(&dump, &img).unwrap();

    // Case 1: Matching ISF exists in XDG_CACHE_HOME/volatility3/symbols/linux/
    let cache_root = dir.path().join("xdg_cache");
    let linux_syms = cache_root.join("volatility3").join("symbols").join("linux");
    std::fs::create_dir_all(&linux_syms).unwrap();
    let isf_file = linux_syms.join("Ubuntu_6.8.0-49-generic_amd64.json.xz");
    std::fs::write(&isf_file, b"stub-isf").unwrap();

    let tool = dir.path().join("vol_isf_check");
    let script = r#"#!/bin/sh
if [ "$1" = -h ]; then
 echo 'Volatility 3 Framework 2.29.0'
 echo '--offline --cache-path --renderer --file --symbol-dirs jsonl linux.pslist.PsList'
 exit 0
fi
found_sd=0
for arg in "$@"; do
  if [ "$arg" = "--symbol-dirs" ]; then found_sd=1; fi
done
if [ "$found_sd" = 1 ]; then
  echo '{"PID":1,"COMM":"systemd"}'
  exit 0
fi
echo 'Unsatisfied requirement plugins.PsList.kernel.symbol_table_name: missing'
exit 1
"#;
    std::fs::write(&tool, script).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();

    let run_case = |xdg: &std::path::Path| -> Vec<Value> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_martyrdom-volatility"))
            .env("XDG_CACHE_HOME", xdg)
            .env("HOME", dir.path().join("empty_home"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut writer = child.stdin.take().unwrap();
        writeln!(
            writer,
            "{}",
            json!({
                "type":"start",
                "protocol":"martyrdom.plugin/v1",
                "run_id":"isf-test",
                "config":{"backend":"external","volatilityPath":tool,"plugins":["linux.pslist.PsList"]}
            })
        )
        .unwrap();
        writeln!(
            writer,
            "{}",
            json!({
                "type":"input",
                "input_id":"mem",
                "staged_path":dump,
                "metadata":{"source_kind":"memory-dump"}
            })
        )
        .unwrap();
        drop(writer);
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect()
    };

    // With matching ISF in local cache: --symbol-dirs is passed automatically and plugin succeeds!
    let frames_ok = run_case(&cache_root);
    assert!(
        frames_ok
            .iter()
            .any(|f| f["artifact"]["attributes"]["process_name"] == "systemd"),
        "expected systemd artifact when matching ISF was auto-discovered: {frames_ok:?}"
    );

    // Case 2: Empty cache -> Volatility fails with SymbolsUnavailable, warning MUST include exact kernel banner!
    let empty_cache = dir.path().join("empty_xdg_cache");
    std::fs::create_dir_all(&empty_cache).unwrap();
    let frames_miss = run_case(&empty_cache);
    let warn = frames_miss
        .iter()
        .find(|f| f["type"] == "warning" && f["code"] == "VOLATILITY_SYMBOLS_UNAVAILABLE")
        .expect("expected VOLATILITY_SYMBOLS_UNAVAILABLE warning");
    let msg = warn["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("Linux version 6.8.0-49-generic"),
        "expected exact kernel banner in warning, got: {msg}"
    );
}
