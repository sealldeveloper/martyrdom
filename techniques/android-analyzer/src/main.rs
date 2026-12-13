//! Core identity; the protocol engine is shared with explicit opt-in dispatchers.
fn main() {
    if let Err(error) = postmortem_android_analyzer::run_core_protocol() {
        // Fixed codes only: never source values or raw IO/SQL diagnostics.
        eprintln!("postmortem-android-analyzer: {}", error.code());
        std::process::exit(1);
    }
}
