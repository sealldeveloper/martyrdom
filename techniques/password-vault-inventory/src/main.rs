use std::io::{self, BufWriter};

fn main() {
    let stdout = io::stdout();
    if let Err(error) = postmortem_password_vault_inventory::protocol::run_protocol(
        io::stdin(), BufWriter::new(stdout.lock()),
    ) {
        // PluginError deliberately does not render paths, JSON or I/O details.
        eprintln!("postmortem-password-vault-inventory: {error}");
        std::process::exit(1);
    }
}
