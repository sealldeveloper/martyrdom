//! Privacy-aware, local cross-case correlation for Postmortem.
//!
//! The repository stores keyed canonical property identifiers, occurrences by
//! case/data source, one versioned assessment per property, and immutable
//! assessment history. Ingest batches are transactional and idempotent. Search
//! cursors are authenticated and bound to their query.
//!
//! This crate is intentionally an isolated core. It does not read evidence,
//! mutate case databases, expose an HTTP API, or silently send identifiers to a
//! remote service. Callers must supply a stable random [`RepositoryKey`] and
//! explicitly choose any plaintext/PII retention beyond conservative defaults.

mod canonical;
mod cursor;
mod error;
mod model;
mod privacy;
mod schema;
mod store;

pub use error::{CorrelationError, Result};
pub use model::*;
pub use privacy::*;
pub use store::{CorrelationStore, Repository};
