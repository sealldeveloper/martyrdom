use std::sync::{Arc, atomic::AtomicBool};

use crate::{
    ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    context::{ClientKind, Emitter, MailContext},
    model::source_path,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutlookFormat {
    Pst,
    Ost,
    Msg,
}
impl OutlookFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pst => "Outlook/PST",
            Self::Ost => "Outlook/OST",
            Self::Msg => "Outlook/MSG",
        }
    }
}

pub trait OutlookAdapter: Send + Sync {
    fn supports(&self, format: OutlookFormat) -> bool;
    fn parse(
        &self,
        format: OutlookFormat,
        input: &InputMessage,
        config: ParseConfig,
        cancelled: Arc<AtomicBool>,
        sink: &mut dyn ArtifactSink,
        stats: &mut ParseStats,
    ) -> Result<(), PluginError>;
}
#[derive(Debug, Default, Clone, Copy)]
pub struct NoOutlookAdapter;
impl OutlookAdapter for NoOutlookAdapter {
    fn supports(&self, _: OutlookFormat) -> bool {
        false
    }
    fn parse(
        &self,
        format: OutlookFormat,
        _: &InputMessage,
        _: ParseConfig,
        _: Arc<AtomicBool>,
        _: &mut dyn ArtifactSink,
        _: &mut ParseStats,
    ) -> Result<(), PluginError> {
        Err(PluginError::Adapter(format!(
            "no reviewed adapter is installed for {}",
            format.as_str()
        )))
    }
}

pub fn parse(
    input: &InputMessage,
    format: OutlookFormat,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    adapter: &dyn OutlookAdapter,
) -> Result<(), PluginError> {
    validate_signature(input, format)?;
    let context = MailContext::infer(input, ClientKind::Outlook);
    let mut emitter = Emitter::new(input, config, sink, stats);
    emitter.base_context(&context, format.as_str())?;
    if adapter.supports(format) {
        drop(emitter);
        return adapter.parse(format, input, config, cancelled, sink, stats);
    }
    emitter.stats.adapter_required = Some(format.as_str().into());
    emitter.warning("OUTLOOK_ADAPTER_REQUIRED",format!("{} was signature-recognized, but this worker deliberately has no bundled PST/OST/MSG decoder; install a reviewed OutlookAdapter to extract messages",format.as_str()))?;
    emitter.progress(1, Some(1), "Recognized Outlook container")?;
    Ok(())
}

fn validate_signature(input: &InputMessage, format: OutlookFormat) -> Result<(), PluginError> {
    let metadata = std::fs::symlink_metadata(&input.staged_path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(PluginError::Malformed(
            "Outlook evidence is not a regular file".into(),
        ));
    }
    use std::io::Read;
    let mut file = std::fs::File::open(&input.staged_path)?;
    let mut header = [0_u8; 8];
    file.read_exact(&mut header).map_err(|_| {
        PluginError::Malformed("Outlook container is shorter than its signature".into())
    })?;
    let valid = match format {
        OutlookFormat::Pst | OutlookFormat::Ost => &header[..4] == b"!BDN",
        OutlookFormat::Msg => header == [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1],
    };
    if !valid {
        return Err(PluginError::UnsupportedInput(format!(
            "{} lacks the required {} signature",
            source_path(input),
            format.as_str()
        )));
    }
    Ok(())
}
