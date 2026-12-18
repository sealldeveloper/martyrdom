use martyrdom_browser_storage::{InputMessage, ParseConfig, parse_history};
use martyrdom_recovery::{CANCEL, Input, Result, hex, run};
use serde_json::json;
fn main() -> Result {
    run(|i: &mut Input| {
        let input = InputMessage {
            input_id: "history".into(),
            object_id: None,
            staged_path: i.path.clone(),
            companions: vec![],
            metadata: Default::default(),
        };
        let history = parse_history(
            &input,
            ParseConfig {
                max_collected_bytes: 32 << 20,
                max_artifacts: (i64::MAX - 1) as u64,
                ..Default::default()
            },
            &CANCEL,
        )?;
        for w in history.warnings {
            i.warn(&w.message)
        }
        for r in history.entries {
            i.emit("leveldb.version",r.byte_offset,json!({"sequence":r.sequence,"operation":if r.deleted{"delete"}else{"put"},"key_hex":hex(&r.key),"value_hex":hex(&r.value),"value_bytes":r.value_bytes,"truncated":r.value_truncated,"entry_index":r.entry_index,"text_preview":std::str::from_utf8(&r.value).ok()}))?;
        }
        Ok(())
    })
}
