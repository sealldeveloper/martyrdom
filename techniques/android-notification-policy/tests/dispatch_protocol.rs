const BINARY: &str = env!("CARGO_BIN_EXE_martyrdom-android-notification-policy");
const MODE: martyrdom_android_analyzer::AndroidDispatch =
    martyrdom_android_analyzer::AndroidDispatch::NotificationPolicy;
#[path = "../../android-analyzer/tests/support/dispatch_protocol.rs"]
mod contract;
