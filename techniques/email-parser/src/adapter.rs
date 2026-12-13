use std::sync::{Arc, atomic::AtomicBool};

use crate::{ArtifactSink, CompoundFormat, InputMessage, ParseConfig, ParseStats, PluginError};

/// Extension seam for proprietary Outlook containers.
///
/// Native EML/MBOX parsing deliberately does not invoke external binaries. A
/// reviewed adapter can implement this trait and stream the same canonical
/// artifacts through the supplied sink. The production worker installs
/// [`NoCompoundMailAdapter`], which reports that no decoder is available.
pub trait CompoundMailAdapter: Send + Sync {
    fn supports(&self, format: CompoundFormat) -> bool;

    fn parse(
        &self,
        format: CompoundFormat,
        input: &InputMessage,
        config: ParseConfig,
        cancelled: Arc<AtomicBool>,
        sink: &mut dyn ArtifactSink,
    ) -> Result<ParseStats, PluginError>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoCompoundMailAdapter;

impl CompoundMailAdapter for NoCompoundMailAdapter {
    fn supports(&self, _format: CompoundFormat) -> bool {
        false
    }

    fn parse(
        &self,
        format: CompoundFormat,
        _input: &InputMessage,
        _config: ParseConfig,
        _cancelled: Arc<AtomicBool>,
        _sink: &mut dyn ArtifactSink,
    ) -> Result<ParseStats, PluginError> {
        Err(PluginError::Adapter(format!(
            "no adapter is installed for {}",
            format.as_str()
        )))
    }
}
