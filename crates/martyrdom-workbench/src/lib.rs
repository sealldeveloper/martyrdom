//! Headless forensic workbench engines shared by Martyrdom Desktop and the
//! `libmartyrdom` C ABI. Deliberately free of any GUI or HTTP dependencies.

pub mod application_dispatch;
pub mod biography;
pub mod bmp_preflight;
pub mod coverage;
pub mod evidence_links;
pub mod extract;
pub mod finder_preview;
pub mod firmware;
pub mod full_file_reader;
pub mod gallery;
pub mod geolocation;
pub mod hex_search;
pub mod i30;
pub mod investigation;
pub mod lab;
pub mod linux_snapshot;
pub mod memory;
pub mod safe_preview;
pub mod sessions;
pub mod snapshots;
pub mod sqlite_preview;
pub mod structured;
pub mod tiff_preflight;
pub mod wifi_preview;

pub type WorkbenchResult<T> = std::result::Result<T, String>;
