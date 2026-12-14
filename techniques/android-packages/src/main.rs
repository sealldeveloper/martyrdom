//! Explicit package-file dispatch; implementation lives in android-analyzer.
fn main() {
    if let Err(error) = martyrdom_android_analyzer::run_packages_protocol() {
        eprintln!("martyrdom-android-packages: {}", error.code());
        std::process::exit(1);
    }
}
