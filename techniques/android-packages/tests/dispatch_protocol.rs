const BINARY: &str = env!("CARGO_BIN_EXE_martyrdom-android-packages");
const MODE: martyrdom_android_analyzer::AndroidDispatch =
    martyrdom_android_analyzer::AndroidDispatch::Packages;
#[path = "../../android-analyzer/tests/support/dispatch_protocol.rs"]
mod contract;
