use std::io::{self, BufWriter};

fn main() {
    let stdout = io::stdout();
    if let Err(error) = martyrdom_zoom_qos::protocol::run_protocol(
        io::stdin(), BufWriter::new(stdout.lock()),
    ) {
        // The error Display deliberately never includes paths or JSON content.
        eprintln!("martyrdom-zoom-qos: {error}");
        std::process::exit(1);
    }
}
