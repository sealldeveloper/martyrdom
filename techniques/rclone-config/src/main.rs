use std::io::{self, BufWriter};
fn main() {
    if let Err(error) = martyrdom_rclone_config::protocol::run_protocol(
        io::stdin(), BufWriter::new(io::stdout().lock())) {
        eprintln!("martyrdom-rclone-config: {error}");
        std::process::exit(1);
    }
}
