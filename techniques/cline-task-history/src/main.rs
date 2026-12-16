use std::io::{self, BufWriter};

fn main() {
    let stdout = io::stdout();
    if let Err(error) = martyrdom_cline_task_history::protocol::run_protocol(
        io::stdin(), BufWriter::new(stdout.lock()),
    ) {
        // PluginError deliberately contains no source paths, JSON or I/O details.
        eprintln!("martyrdom-cline-task-history: {error}");
        std::process::exit(1);
    }
}
