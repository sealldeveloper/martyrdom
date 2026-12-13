fn main() {
    if let Err(error) = postmortem_chat_forensics::run(postmortem_chat_forensics::Service::Telegram) {
        eprintln!("telegram-artifacts: {}",error.code());
        std::process::exit(1);
    }
}
