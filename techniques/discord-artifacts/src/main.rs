fn main() {
    if let Err(error) = martyrdom_chat_forensics::run(martyrdom_chat_forensics::Service::Discord) {
        eprintln!("discord-artifacts: {}", error.code());
        std::process::exit(1);
    }
}
