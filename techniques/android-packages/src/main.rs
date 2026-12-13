//! Explicit package-file dispatch; implementation lives in android-analyzer.
fn main() {
    if let Err(error) = postmortem_android_analyzer::run_packages_protocol() {
        eprintln!("postmortem-android-packages: {}", error.code());
        std::process::exit(1);
    }
}
