use std::io::{self, BufWriter};

fn main() {
    let stdout = io::stdout();
    if let Err(error) = martyrdom_teams_desktop_config::protocol::run_protocol(
        io::stdin(), BufWriter::new(stdout.lock()),
    ) {
        // Fatal errors never interpolate untrusted paths, JSON, or OS messages.
        eprintln!("martyrdom-teams-desktop-config: {error}");
        std::process::exit(1);
    }
}
