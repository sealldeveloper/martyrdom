//! Packages visitor over the one shared strict internal ABX wire reader.
pub(super) use crate::abx::Value;
use crate::{
    PluginError,
    abx::{self, Limits},
};
use std::sync::atomic::AtomicBool;
pub(super) struct Package {
    pub attributes: Vec<(String, Value)>,
    pub offset: u64,
    pub length: u64,
}

pub(super) fn parse(bytes: &[u8], cancelled: &AtomicBool) -> Result<Vec<Package>, PluginError> {
    let nodes = abx::parse(
        bytes,
        "packages",
        Limits::PACKAGES,
        cancelled,
        |path| path == "/packages/package",
        |_, name| crate::packages::known_attribute(name),
    )?;
    Ok(nodes
        .into_iter()
        .map(|node| Package {
            attributes: node
                .attributes
                .into_iter()
                .map(|a| (a.name, a.value))
                .collect(),
            offset: node.offset,
            length: node.length,
        })
        .collect())
}
