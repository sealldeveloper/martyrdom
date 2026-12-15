fn main() {
    if let Err(error) = martyrdom_skype_classic::protocol::run(std::io::stdin(), std::io::stdout()) {
        eprintln!("skype-classic: {}", error.code());
        std::process::exit(1);
    }
}
