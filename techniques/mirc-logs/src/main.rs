use std::io::{self, BufWriter};

fn main() {
    let stdout = io::stdout();
    if let Err(error) = martyrdom_mirc_logs::protocol::run_protocol(
        io::stdin(), BufWriter::new(stdout.lock()),
    ) {
        // PluginError deliberately does not render paths, JSON or I/O details.
        eprintln!("martyrdom-mirc-logs: {error}");
        std::process::exit(1);
    }
}
