// Reuse the shared v1 transport, staged-file guard and legacy parser unchanged.
// The library's public run() has no dispatch hook; protocol calls crate::parse_input.
#[rustfmt::skip]
#[path = "../../../crates/martyrdom-chat-forensics/src/protocol.rs"]
mod protocol;
#[rustfmt::skip]
#[allow(dead_code)]
#[path = "../../../crates/martyrdom-chat-forensics/src/model.rs"]
mod model;
#[rustfmt::skip]
#[path = "../../../crates/martyrdom-chat-forensics/src/input.rs"]
mod input;
#[rustfmt::skip]
#[path = "../../../crates/martyrdom-chat-forensics/src/signal.rs"]
mod signal;
mod logs;
mod store;
mod profile;
use model::*;
use serde_json::{Value, json};

fn main() {
    if let Err(error) = protocol::run(Service::Signal) {
        eprintln!("signal-artifacts: {}", error.code());
        std::process::exit(1);
    }
}

// Check the immediate parent as well as the basename, even for direct v1 inputs.
fn classify(path: &str) -> Option<&'static str> {
    let path = format!("/{}", path.to_ascii_lowercase());
    let (dir, name) = path.rsplit_once('/')?;
    if name.starts_with("._")
        || path
            .split('/')
            .any(|p| matches!(p, ".." | "." | "__macosx"))
    {
        return None;
    }
    if dir.contains("/library/application support/zoom.us/data/")
        && name.ends_with(".encks.db")
        && name.len() > 9
    {
        return Some("zoom");
    }
    let parts: Vec<_> = dir.rsplit('/').take(3).collect();
    match (parts.as_slice(), name) {
        (
            ["logs" | "log", "zoom" | ".zoom" | "zoom.us", ..] | ["zoom.us" | "zoom", "logs", ..],
            "zoom.log" | "zoomus.log" | "zoom.us.log",
        ) => Some("zoom"),
        (
            ["data", "zoom" | ".zoom" | "zoom.us", ..],
            "zoom.db" | "zoomus.db" | "in_progress_infos.db" | "zoomus.zmdb.default.noenc.rlock.db",
        ) => Some("zoom"),
        (
            [
                "logs",
                "messenger" | "facebook messenger" | "com.facebook.archon",
                ..,
            ],
            "main.log" | "messenger.log",
        )
        | (
            [
                "messenger" | "facebook messenger" | "com.facebook.archon",
                ..,
            ],
            "messenger.db" | "messenger.sqlite",
        ) => Some("messenger"),
        (["logs", "signal", ..], "log.log" | "main.log" | "signal.log")
        | (["signal", ..], "signal.db") => Some("signal"),
        (["logs", "slack", ..], "browser.log" | "main.log" | "renderer.log")
        | (["slack", ..], "slack.db" | "slack.sqlite") => Some("slack"),
        (["logs", "discord", ..], "main.log" | "discord.log" | "renderer.log")
        | (["discord", ..], "discord.db" | "discord.sqlite") => Some("discord"),
        (["logs", "electron", ..], "main.log" | "renderer.log")
        | (["electron", ..], "app.sqlite") => Some("electron"),
        _ => None,
    }
}

fn parse_input(
    service: Service,
    input: &Input,
    config: Config,
    guard: Guard,
    sink: &mut dyn Sink,
) -> Result<Stats, Error> {
    let mut c = Context {
        service,
        input,
        config,
        guard,
        sink,
        stats: Stats::default(),
    };
    c.guard.check()?;
    let source = input.source();
    if source.len() > MAX_TEXT {
        return Err(Error::Limit("source bytes"));
    }
    let name = input.basename();
    if name.eq_ignore_ascii_case("config.json") {
        if !profile::is_native_profile(input) {
            c.warn("UNRECOGNIZED_SIGNAL_CONFIG_PATH", "No supported original Signal Desktop profile path was supplied.")?;
            return Ok(c.stats);
        }
        if !input.companions.is_empty() {
            return Err(Error::Unsafe("Signal config companions are not accepted"));
        }
        let bytes = input::read_bounded(&input.staged_path, config.max_input_bytes.min(profile::MAX_CONFIG_BYTES), &c.guard)?;
        c.stats.bytes_read = bytes.len() as u64;
        profile::parse(&mut c, &bytes)?;
        c.guard.check()?;
        return Ok(c.stats);
    }
    let legacy = matches!(name.as_str(), "db.sqlite" | "signal.sqlite");
    let app = classify(&source);
    if !legacy && app.is_none() {
        return Ok(c.stats);
    }
    if !input.companions.is_empty() {
        c.warn(
            "COMPANIONS_IGNORED",
            "Declared companions are not opened; supply supported files as separate inputs.",
        )?;
    }
    if legacy {
        let result = signal::parse_path(&mut c, &input.staged_path);
        c.guard.check()?;
        match result {
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => c.store(
                "unsupported",
                "unavailable-input",
                "Supplied staged file is absent; this is not evidence that messages never existed.",
            )?,
            other => other?,
        }
        return Ok(c.stats);
    }
    let bytes = match input::read_bounded(
        &input.staged_path,
        config.max_input_bytes.min(MAX_BUFFERED_INPUT),
        &c.guard,
    ) {
        Ok(b) => b,
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            c.warn("UNAVAILABLE_INPUT", "Staged file is absent.")?;
            return Ok(c.stats);
        }
        Err(e) => return Err(e),
    };
    c.stats.bytes_read = bytes.len() as u64;
    let result = match app {
        Some(app) if name.to_ascii_lowercase().ends_with(".log") => {
            logs::parse(&mut c, app, &bytes)
        }
        Some(app) => store::parse(&mut c, app, &bytes),
        None => unreachable!(),
    };
    c.guard.check()?;
    result?;
    Ok(c.stats)
}

fn emit(
    c: &mut Context,
    app: &str,
    kind: &str,
    locator: &str,
    mut fields: Value,
    timestamp: Option<String>,
) -> Result<(), Error> {
    c.guard.check()?;
    fields["app"] = json!(app);
    fields["schema_version"] = json!("1");
    c.sink.artifact(Artifact{artifact_type:kind.into(),category:"applications",sensitivity:"private",timestamp,
        attributes:std::mem::take(fields.as_object_mut().unwrap()),
        provenance:json!({"parser":c.service.id(),"parserVersion":VERSION,"format":kind,"locator":locator,"schemaVersion":"1"})})?;
    c.stats.artifacts += 1;
    Ok(())
}
