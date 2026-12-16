use martyrdom_chat_forensics::{Service, run};
fn main() {
    let mut args = std::env::args().skip(1);
    let service = args.next().and_then(|s| Service::parse(&s));
    if service.is_none() || args.next().is_some() {
        eprintln!("usage: martyrdom-chat-forensics <slack|signal|telegram|discord|teams>");
        std::process::exit(2);
    }
    if let Err(error) = run(service.expect("validated service")) {
        eprintln!("chat-forensics: {}", error.code());
        std::process::exit(1);
    }
}
