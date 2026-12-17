use std::io::{self, BufWriter};

const STDOUT_BUFFER_BYTES: usize = 64 * 1024;

fn main() {
    let stdout = io::stdout();
    if let Err(error) = martyrdom_keepass_recovery::run_protocol(
        io::stdin(),
        BufWriter::with_capacity(STDOUT_BUFFER_BYTES, stdout.lock()),
    ) {
        eprintln!("martyrdom-keepass-recovery: {}", error.code());
        std::process::exit(1)
    }
}
