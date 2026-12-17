use std::io::{self, BufWriter};

const STDOUT_BUFFER_BYTES: usize = 64 * 1024;

fn main() {
    let stdout = io::stdout();
    if let Err(error) = martyrdom_password_vault_inventory::protocol::run_protocol(
        io::stdin(),
        BufWriter::with_capacity(STDOUT_BUFFER_BYTES, stdout.lock()),
    ) {
        // PluginError deliberately does not render paths, JSON or I/O details.
        eprintln!("martyrdom-password-vault-inventory: {error}");
        std::process::exit(1);
    }
}
