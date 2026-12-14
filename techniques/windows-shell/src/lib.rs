mod jumplist;
mod lnk;
mod model;
mod parser;
mod shellbags;
mod time;
mod util;

pub use model::{
    Artifact, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats, PluginError,
    Warning,
};
pub use parser::{ArtifactSink, CollectingSink, parse_input};
