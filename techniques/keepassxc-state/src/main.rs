use std::io::{self, BufWriter};

fn main() {
    let stdout = io::stdout();
    if let Err(error) = martyrdom_keepassxc_state::protocol::run_protocol(
        io::stdin(), BufWriter::new(stdout.lock()),
    ) {
        // Deliberately never log source paths, INI values or raw JSON.
        eprintln!("martyrdom-keepassxc-state: {error}");
        std::process::exit(1);
    }
}
