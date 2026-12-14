fn main() {
    if let Err(error) =
        martyrdom_keepass_recovery::run_protocol(std::io::stdin(), std::io::stdout())
    {
        eprintln!("martyrdom-keepass-recovery: {}", error.code());
        std::process::exit(1)
    }
}
