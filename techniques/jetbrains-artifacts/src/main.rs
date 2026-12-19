use std::io;

use martyrdom_jetbrains_artifacts::protocol::run_protocol;

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    if let Err(error) = run_protocol(stdin, stdout) {
        eprintln!("martyrdom-jetbrains-artifacts: {error}");
        std::process::exit(1);
    }
}
