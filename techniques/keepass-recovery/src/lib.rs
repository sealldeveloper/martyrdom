//! Opt-in, authenticated offline KeePass KDBX 3.1/4.x recovery.
//! No network access, credential guessing, brute force, or plaintext derived files.
mod model;
mod preflight;
mod protocol;
mod recovery;

pub use model::*;
pub use protocol::run_protocol;
pub use recovery::{ArtifactSink, recover_input};
