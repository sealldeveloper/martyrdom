use std::io::{self, BufWriter};

fn main() {
    let stdout = io::stdout();
    if let Err(error) = martyrdom_filezilla_client::protocol::run_protocol(
        io::stdin(), BufWriter::new(stdout.lock()),
    ) {
        // Fatal errors never interpolate untrusted paths, JSON, or OS messages.
        eprintln!("martyrdom-filezilla-client: {error}");
        std::process::exit(1);
    }
}
