//! Explicit notification-policy dispatch; implementation lives in android-analyzer.
fn main() {
    if let Err(error) = martyrdom_android_analyzer::run_notification_policy_protocol() {
        eprintln!("martyrdom-android-notification-policy: {}", error.code());
        std::process::exit(1);
    }
}
