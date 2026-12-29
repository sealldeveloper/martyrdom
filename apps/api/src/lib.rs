mod ad1;
pub mod analytics;
#[cfg(feature = "http")]
pub mod api;
pub(crate) mod archive_image;
pub(crate) mod artifact_secrets;
pub(crate) mod bitlocker;
mod commands;
pub mod config;
mod content;
pub mod control;
pub mod compare;
pub mod cypher;
pub mod deletion;
pub(crate) mod direct_image;
pub mod email;
pub mod error;
pub mod events;
pub mod favicon;
pub mod hierarchy;
pub mod image;
pub mod image_content;
pub mod image_representation;
pub mod ingest;
pub mod inline_container;
mod kape_detection;
pub(crate) mod luks;

/// Ingest helpers communicate over pipes, not an interactive console.
fn background_command(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    configure_background_child(&mut command);
    command
}

fn configure_background_child(_command: &mut std::process::Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        _command.creation_flags(CREATE_NO_WINDOW);
    }
}
pub mod models;
pub mod native;
pub mod plugins;
pub mod portability;
pub mod registry;
pub mod registry_catalog;
mod state;
pub mod strings;
pub(crate) mod virtual_disk;
pub mod windows;
pub(crate) mod zip_image;

#[cfg(feature = "http")]
pub use api::router;
pub use commands::PortableImportResult;
pub use config::Config;
pub use content::ContentSlice;
pub use error::{AppError, AppResult};
pub use hierarchy::{file_children, source_file_roots, source_summary};
pub use inline_container::InlineContainerEntry;
pub use native::{
    EventStreamNext, HealthSnapshot, NativeCore, NativeEventStream, NativeEventSubscription,
    NativeService, OptionalToolsDiagnostics, RuntimeDiagnostics,
};
pub use state::AppState;

/// Bounded zlib decompression helper shared with native desktop document previews.
pub fn inflate_zlib(data: &[u8], max_bytes: usize) -> std::result::Result<Vec<u8>, String> {
    use std::io::Read;
    let dec = flate2::read::ZlibDecoder::new(data);
    let mut out = Vec::new();
    let cap = max_bytes.saturating_add(1) as u64;
    dec.take(cap)
        .read_to_end(&mut out)
        .map_err(|e| format!("zlib inflate failed: {e}"))?;
    if out.len() > max_bytes {
        out.truncate(max_bytes);
    }
    Ok(out)
}
