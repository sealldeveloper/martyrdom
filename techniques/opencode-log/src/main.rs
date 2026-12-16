use std::io::{self, BufWriter};

fn main() {
    let stdout = io::stdout();
    if let Err(error) = martyrdom_opencode_log::protocol::run_protocol(
        io::stdin(), BufWriter::new(stdout.lock()),
    ) {
        // Error messages intentionally contain no original paths or log text.
        eprintln!("martyrdom-opencode-log: {error}");
        std::process::exit(1);
    }
}
