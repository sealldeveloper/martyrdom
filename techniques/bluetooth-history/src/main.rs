use martyrdom_recovery::{Result, run};
use notatin::{cell_value::CellValue, parser::ParserIterator, parser_builder::ParserBuilder};
use serde_json::json;
fn address(s: &str) -> Option<String> {
    let id = s.replace([':', '-'], "").to_ascii_uppercase();
    if id.len() != 12 || !id.bytes().all(|x| x.is_ascii_hexdigit()) {
        return None;
    }
    Some(
        (0..12)
            .step_by(2)
            .map(|n| &id[n..n + 2])
            .collect::<Vec<_>>()
            .join(":"),
    )
}
fn main() -> Result {
    run(|i| {
        let file = i
            .path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        let len = i.path.metadata()?.len();
        if file == "system" {
            if len > 128 << 20 {
                return Err("Large SYSTEM hive".into());
            }
            let parser = ParserBuilder::from_path(i.path.clone())
                .build()
                .map_err(|e| e.to_string())?;
            for key in ParserIterator::new(&parser) {
                i.check()?;
                let path = key.path.to_ascii_lowercase();
                let Some((_, id)) = path.split_once(r"\services\bthport\parameters\devices\")
                else {
                    continue;
                };
                let Some(addr) = address(id) else { continue };
                let mut attrs = json!({"address":addr,"platform":"Windows"});
                let mut time = None;
                for name in ["Name", "Class", "Manufacturer", "LastConnected", "LastSeen"] {
                    if let Some(v) = key.get_value(name) {
                        match v.get_content().0 {
                            CellValue::Binary(b) if name == "Name" => {
                                attrs[name] =
                                    json!(String::from_utf8_lossy(&b).trim_end_matches('\0'))
                            }
                            CellValue::String(s) => attrs[name] = json!(s),
                            CellValue::U32(n) => attrs[name] = json!(n),
                            CellValue::U64(n) => {
                                attrs[name] = json!(n);
                                if name == "LastConnected" && n > 116444736000000000 {
                                    time = chrono::DateTime::from_timestamp_millis(
                                        (n / 10000) as i64 - 11644473600000,
                                    )
                                    .map(|v| v.to_rfc3339())
                                }
                            }
                            _ => (),
                        }
                    }
                }
                i.record(
                    "bluetooth.device",
                    "Recent Activity",
                    time,
                    attrs,
                    json!({"registry_key":key.path}),
                )?
            }
            return Ok(());
        }
        if len > 8 << 20 {
            return Err("Oversized Bluetooth settings".into());
        }
        if file == "info" {
            let source = i.source.replace('\\', "/");
            let mut parts = source.rsplit('/').skip(1);
            let addr = parts
                .next()
                .and_then(address)
                .ok_or("Invalid BlueZ device address")?;
            let mut attrs =
                json!({"platform":"BlueZ","address":addr,"adapter":parts.next().and_then(address)});
            let mut section = "";
            let text = std::fs::read_to_string(&i.path)?;
            for line in text.lines() {
                if line.starts_with('[') {
                    section = line.trim();
                    continue;
                }
                if let Some((k, v)) = line.split_once('=')
                    && matches!(
                        (section, k),
                        (
                            "[General]",
                            "Name" | "Class" | "Alias" | "Trusted" | "AddressType" | "Appearance"
                        ) | ("[DeviceID]", "Vendor" | "Product")
                    )
                {
                    attrs[k] = json!(v)
                }
            }
            i.record(
                "bluetooth.device",
                "Recent Activity",
                None,
                attrs,
                json!({"section":"General"}),
            )?;
        } else {
            let data = plist::Value::from_file(&i.path)?;
            let devices = data
                .as_dictionary()
                .and_then(|r| r.get("DeviceCache"))
                .and_then(|d| d.as_dictionary())
                .ok_or("No DeviceCache")?;
            for (id, v) in devices {
                let (Some(addr), Some(d)) = (address(id), v.as_dictionary()) else {
                    continue;
                };
                let mut attrs = json!({"platform":"macOS","address":addr});
                for name in ["Name", "ClassOfDevice", "VendorID", "ProductID"] {
                    if let Some(v) = d.get(name) {
                        attrs[name] = json!(v)
                    }
                }
                let time = d
                    .get("LastSeenTime")
                    .and_then(|v| v.as_date())
                    .map(|v| v.to_xml_format());
                i.record(
                    "bluetooth.device",
                    "Recent Activity",
                    time,
                    attrs,
                    json!({"key":id}),
                )?
            }
        }
        Ok(())
    })
}
