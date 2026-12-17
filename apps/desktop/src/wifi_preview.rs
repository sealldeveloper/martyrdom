//! Resolve old Wi-Fi records by unique metadata, never by a parser-supplied path.
use super::{FileRecord, NativeCore, Result, document::Document};
#[allow(unused_imports)]
pub use martyrdom_workbench::wifi_preview::{Target, WifiPreview, WifiPreviewLine};

pub fn load(core: &NativeCore, file: &FileRecord, cap: u64, target: Target) -> Result<Document> {
    let preview = martyrdom_workbench::wifi_preview::load(core, file, cap, target)?;
    Ok(Document::Wifi(preview.into_pairs()))
}
