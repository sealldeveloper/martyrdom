use std::io::{self, BufWriter};

fn main() {
    let stdout = io::stdout();
    if let Err(error) = martyrdom_keepass2_config::protocol::run_protocol(
        io::stdin(), BufWriter::new(stdout.lock()),
    ) {
        // Deliberately never log original source, paths, XML or raw JSON.
        eprintln!("martyrdom-keepass2-config: {error}");
        std::process::exit(1);
    }
}
