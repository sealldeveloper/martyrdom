use std::io;

use martyrdom_outlook_autocomplete::protocol::run_protocol;

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    if let Err(error) = run_protocol(stdin, stdout.lock()) {
        eprintln!("martyrdom-outlook-autocomplete: {error}");
        std::process::exit(1);
    }
}
