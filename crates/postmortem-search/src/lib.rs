//! Rebuildable, non-authoritative search and review-domain boundary for Postmortem.
//!
//! Search indexes are disposable derivations of committed analytical rows. Mutable
//! examiner review state remains behind [`ReviewStore`] and belongs in the control
//! store, not Tantivy.

mod domain;
mod error;
mod index;
mod review;

pub use domain::*;
pub use error::{Result, SearchError};
pub use index::{SearchIndex, TantivySearchIndex};
pub use review::*;
