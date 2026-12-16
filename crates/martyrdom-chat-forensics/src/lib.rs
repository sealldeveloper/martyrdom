//! Offline, allowlisted chat metadata parsers. See README.md for the exact
//! supported dialects, limits, incompleteness and safe display contract.
mod discord;
mod input;
mod model;
mod protocol;
mod signal;
mod slack;
mod teams;
mod telegram;
pub use model::{Artifact, Config, Error, Guard, Input, Service, Sink, Stats, VERSION};
pub use protocol::run;

pub fn parse_input(
    service: Service,
    input: &Input,
    config: Config,
    guard: Guard,
    sink: &mut dyn Sink,
) -> Result<Stats, Error> {
    let mut c = model::Context {
        service,
        input,
        config,
        guard,
        sink,
        stats: Stats::default(),
    };
    c.guard.check()?;
    // These are deliberately not traversed or echoed back.
    if !input.companions.is_empty() {
        c.warn(
            "COMPANIONS_IGNORED",
            "Declared companions are not opened; supply supported files as separate inputs.",
        )?;
    }
    let name = input.basename();
    let source = input.source();
    if source.len() > model::MAX_TEXT || input.input_id.len() > 1024 {
        return Err(Error::Limit("source or input identity bytes"));
    }
    let admitted = match service {
        Service::Slack => slack::admitted(&name),
        Service::Telegram => {
            name == "result.json"
                || matches!(name.as_str(), "map0" | "map1" | "maps")
                    && source.split('/').any(|p| p.eq_ignore_ascii_case("tdata"))
        }
        Service::Discord => matches!(
            name.as_str(),
            "channel.json" | "messages.json" | "messages.csv"
        ),
        Service::Teams => matches!(
            name.as_str(),
            "teams-messages.json" | "graph-chat-messages.json" | "messages.json"
        ),
        Service::Signal => matches!(name.as_str(), "db.sqlite" | "signal.sqlite"),
    };
    if !admitted {
        c.store("unsupported","unrecognized-input","Filename is outside this service's narrow supported export/store allowlist; content was not read.")?;
        return Ok(c.stats);
    }
    if service == Service::Signal {
        let result = signal::parse_path(&mut c, &input.staged_path);
        c.guard.check()?; // Surface progress-handler interrupts as cancel/deadline.
        match result {
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                c.store("unsupported","unavailable-input","Supplied staged file is absent; this is not evidence that messages never existed.")?;
            }
            other => other?,
        }
        return Ok(c.stats);
    }
    let bytes = match input::read_bounded(
        &input.staged_path,
        config.max_input_bytes.min(model::MAX_BUFFERED_INPUT),
        &c.guard,
    ) {
        Ok(bytes) => bytes,
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            c.store(
                "unsupported",
                "unavailable-input",
                "Supplied staged file is absent; this is not evidence that messages never existed.",
            )?;
            return Ok(c.stats);
        }
        Err(e) => return Err(e),
    };
    c.stats.bytes_read = bytes.len() as u64;
    match service {
        Service::Signal => unreachable!(),
        Service::Telegram if name != "result.json" => {
            if bytes.starts_with(b"TDF$") {
                c.store("unsupported","telegram-tdf-header","header_only_not_decoded: TDF$ prefix observed, but envelope integrity, payload type and encryption are unknown; no auth keys, sessions or messages decoded.")?;
            } else {
                c.store("unsupported","telegram-opaque-cache","No recognized TDF$ prefix; payload type and encryption are unknown, and no authentication data was decoded.")?;
            }
        }
        Service::Discord if name == "messages.csv" => discord::parse_csv(&mut c, &bytes)?,
        _ => {
            let root = input::json(&bytes, &c.guard)?;
            match service {
                Service::Slack => slack::parse(&mut c, &root, &name)?,
                Service::Telegram => telegram::parse(&mut c, &root)?,
                Service::Discord => discord::parse_json(&mut c, &root, &name)?,
                Service::Teams => teams::parse(&mut c, &root)?,
                Service::Signal => unreachable!(),
            }
        }
    }
    c.guard.check()?;
    Ok(c.stats)
}
