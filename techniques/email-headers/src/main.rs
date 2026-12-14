//! Thin opt-in dispatch identity; all implementation is the existing parser library.
fn main() {
    if let Err(error) = martyrdom_email_parser::run_headers_protocol() {
        eprintln!("martyrdom-email-headers: {}", error.code());
        std::process::exit(1);
    }
}
