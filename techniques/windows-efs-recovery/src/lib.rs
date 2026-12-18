//! Opt-in bounded Windows EFS recovery worker.
mod model;
mod pfx;
mod recovery;
mod safety;
pub use model::*;
pub use recovery::{ArtifactSink, CollectingSink, recover_input};
