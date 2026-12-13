const BINARY: &str = env!("CARGO_BIN_EXE_postmortem-android-notification-policy");
const MODE: postmortem_android_analyzer::AndroidDispatch = postmortem_android_analyzer::AndroidDispatch::NotificationPolicy;
#[path="../../android-analyzer/tests/support/dispatch_protocol.rs"]
mod contract;
