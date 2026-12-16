use martyrdom_recovery::{Result, run};
use notatin::{cell_value::CellValue, parser::ParserIterator, parser_builder::ParserBuilder};
use serde_json::json;
use std::io::Read;
fn main() -> Result {
    run(|i| {
        let file = i
            .path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        let len = i.path.metadata()?.len();
        if file == "ext4.vhdx" {
            let mut sig = [0; 8];
            std::fs::File::open(&i.path)?.read_exact(&mut sig)?;
            if &sig != b"vhdxfile" {
                return Err("Invalid VHDX signature".into());
            }
            return i.record(
                "wsl.disk",
                "Windows",
                None,
                json!({"bytes":len,"format":"VHDX","candidate":true}),
                json!({"byte_offset":0}),
            );
        }
        if file == "ntuser.dat" {
            if len > 128 << 20 {
                return Err("Large registry hive".into());
            }
            let parser = ParserBuilder::from_path(i.path.clone())
                .build()
                .map_err(|e| e.to_string())?;
            for key in ParserIterator::new(&parser) {
                i.check()?;
                if !key
                    .path
                    .to_ascii_lowercase()
                    .contains(r"\software\microsoft\windows\currentversion\lxss\")
                {
                    continue;
                }
                let mut attrs = json!({});
                for name in [
                    "DistributionName",
                    "BasePath",
                    "Version",
                    "DefaultUid",
                    "Flags",
                    "PackageFamilyName",
                    "VhdFileName",
                ] {
                    if let Some(v) = key.get_value(name) {
                        match v.get_content().0 {
                            CellValue::String(s) => attrs[name] = json!(s),
                            CellValue::U32(n) => attrs[name] = json!(n),
                            _ => (),
                        }
                    }
                }
                if attrs["DistributionName"].is_string() {
                    i.record(
                        "wsl.distribution",
                        "Windows",
                        None,
                        attrs,
                        json!({"registry_key":key.path}),
                    )?
                }
            }
            return Ok(());
        }
        if len > 1 << 20 {
            return Err("Oversized WSL configuration".into());
        }
        let text = std::fs::read_to_string(&i.path)?;
        let mut section = "";
        for (n, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let s = line.trim();
            if s.starts_with(['#', ';']) {
                continue;
            }
            if s.starts_with('[') && s.ends_with(']') {
                section = s.trim_matches(['[', ']']);
                continue;
            }
            if let Some((key, val)) = s.split_once('=') {
                i.record(
                    "wsl.config",
                    "Windows",
                    None,
                    json!({"section":section,"key":key.trim(),"value":val.trim()}),
                    json!({"line":n+1}),
                )?
            }
        }
        Ok(())
    })
}
