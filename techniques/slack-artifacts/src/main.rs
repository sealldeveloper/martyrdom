use martyrdom_chat_forensics::{
    Artifact, Config, Error, Guard, Input, Service, Sink, Stats, VERSION,
};
use serde_json::json;
use std::{fs, io::Read};

// The shared runner resolves crate::parse_input statically. Compile it with
// our dispatcher so mixed batches retain its cancellation and run budgets.
mod model {
    pub const MAX_OUTPUT: u64 = (i64::MAX - 1) as u64;
    pub const PROTOCOL: &str = "martyrdom.plugin/v1";
}
mod protocol {
    include!("../../../crates/martyrdom-chat-forensics/src/protocol.rs");
}
mod installation;
mod profile;

fn main() {
    if let Err(error) = protocol::run(Service::Slack) {
        eprintln!("slack-artifacts: {}", error.code());
        std::process::exit(1);
    }
}

fn parse_input(
    service: Service,
    input: &Input,
    config: Config,
    guard: Guard,
    sink: &mut dyn Sink,
) -> Result<Stats, Error> {
    if input.basename().eq_ignore_ascii_case("root-state.json") {
        return profile::parse_input(service, input, config, guard, sink);
    }
    let Some(kind) = installation::Kind::select(&input.source()) else {
        return martyrdom_chat_forensics::parse_input(service, input, config, guard, sink);
    };
    guard.check()?;
    let limit = config.max_input_bytes.min(524288);
    let meta = fs::symlink_metadata(&input.staged_path)?;
    if !meta.is_file() || !input.companions.is_empty() {
        return Err(Error::Unsafe("expected single regular installation file"));
    }
    if meta.len() > limit {
        return Err(Error::Limit("installation bytes"));
    }
    let mut bytes = Vec::new();
    fs::File::open(&input.staged_path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(Error::Limit("installation bytes"));
    }
    let (platform, format, version) = kind.parse(&bytes)?;
    guard.check()?;
    let mut attributes = serde_json::Map::new();
    attributes.insert("platform".into(), json!(platform));
    attributes.insert("kind".into(), json!(format));
    attributes.insert("name".into(), json!("Slack"));
    if let Some(version) = version {
        attributes.insert("version".into(), json!(version));
    }
    sink.artifact(Artifact {
        artifact_type: "app.slack_installation".into(), category: "applications", sensitivity: "private", timestamp: None, attributes,
        provenance: json!({"parser":service.id(),"parserVersion":VERSION,"format":format,"locator":"file","schemaVersion":"1"}),
    })?;
    Ok(Stats {
        bytes_read: bytes.len() as u64,
        records_seen: 1,
        artifacts: 1,
        ..Stats::default()
    })
}
