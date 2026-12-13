const BINARY: &str = env!("CARGO_BIN_EXE_postmortem-android-packages");
const MODE: postmortem_android_analyzer::AndroidDispatch = postmortem_android_analyzer::AndroidDispatch::Packages;
#[path="../../android-analyzer/tests/support/dispatch_protocol.rs"]
mod contract;
