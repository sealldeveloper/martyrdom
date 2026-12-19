//! Headless forensic workbench engines shared by Martyrdom Desktop and the
//! `libmartyrdom` C ABI. Deliberately free of any GUI or HTTP dependencies.

pub mod application_dispatch;
pub mod artifact_taxonomy;
pub mod biography;
pub mod bmp_preflight;
pub mod coverage;
pub mod error;
pub mod evidence_links;
pub mod extract;
pub mod finder_preview;
pub mod firmware;
pub mod full_file_reader;
pub mod gallery;
pub mod geolocation;
pub mod hex_search;
pub mod html_document;
pub mod i30;
pub mod investigation;
pub mod lab;
pub mod linux_snapshot;
pub mod memory;
pub mod safe_preview;
pub mod session_dispatch;
pub mod session_ipc;
pub mod sessions;
pub mod snapshots;
pub mod sqlite_preview;
pub mod structured;
pub mod technique_selection;
pub mod tiff_preflight;
pub mod wifi_preview;

pub use error::{WorkbenchError, WorkbenchErrorKind};
pub type WorkbenchResult<T> = std::result::Result<T, String>;
