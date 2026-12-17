use crate::{FileRecord, NativeCore, Result, document::Document};
#[allow(unused_imports)]
pub use martyrdom_workbench::structured::{
    StructuredKind, StructuredPreview, kind, parse_plist, supports,
};

pub fn load(core: &NativeCore, file: &FileRecord, cap: u64) -> Result<Document> {
    let preview = martyrdom_workbench::structured::load(core, file, cap)?;
    match preview.kind {
        StructuredKind::DirectoryIndex => Document::directory_index(preview.value),
        _ => Document::tree(&preview.label, &preview.value),
    }
}
