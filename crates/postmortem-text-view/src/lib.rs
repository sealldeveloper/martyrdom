//! Storage-neutral, bounded Indexed Text paging and literal search.
//!
//! The crate models Autopsy's distinction between text indexed for an associated
//! file and text indexed for an analysis result. It does not own authoritative
//! evidence and does not depend on Postmortem's API or search crate. API code can
//! adapt the existing extracted-text projection through [`IndexedTextStore`].

mod cancellation;
mod error;
mod model;
mod service;
mod store;

pub use cancellation::CancellationToken;
pub use error::{Result, TextViewError};
pub use model::*;
pub use service::TextViewService;
pub use store::{IndexedTextStore, MemoryIndexedTextStore};
