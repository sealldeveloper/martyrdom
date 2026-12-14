use martyrdom_tsk_worker::{BoundaryBackend, worker::run_stdio};

fn main() {
    if let Err(error) = run_stdio(Box::new(BoundaryBackend::new())) {
        eprintln!("martyrdom-tsk-worker I/O failure: {error}");
        std::process::exit(1);
    }
}
