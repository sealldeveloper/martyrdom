use std::io::{self, BufWriter};

fn main() {
    let stdout = io::stdout();
    if let Err(error) = martyrdom_telegram_logs::protocol::run_protocol(
        io::stdin(), BufWriter::new(stdout.lock()),
    ) {
        // PluginError deliberately does not render paths, JSON or I/O details.
        eprintln!("martyrdom-telegram-logs: {error}");
        std::process::exit(1);
    }
}
