use std::sync::{Arc, atomic::AtomicBool};

use crate::{
    dat, media,
    model::{Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Warning},
    util::{check_cancel, read_bounded, source_path},
};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Debug, Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress: Vec<(u64, Option<u64>, String)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress.push((completed, total, message.into()));
        Ok(())
    }
}

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancel(&cancelled)?;
    let source = source_path(input);
    let lower = source.to_ascii_lowercase();
    let media_candidate = [".jpg", ".jpeg", ".dng", ".tif", ".tiff"]
        .iter()
        .any(|extension| lower.ends_with(extension));
    let limit = if media_candidate {
        config.max_media_bytes
    } else {
        config.max_dat_bytes
    };
    sink.progress(0, None, "Reading staged DJI evidence")?;
    let bytes = read_bounded(input, limit, &cancelled)?;
    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..ParseStats::default()
    };
    sink.progress(
        bytes.len() as u64,
        Some(bytes.len() as u64),
        "Classifying DJI evidence",
    )?;

    let is_media = bytes.starts_with(&[0xff, 0xd8, 0xff])
        || bytes.starts_with(b"II*\0")
        || bytes.starts_with(b"MM\0*");
    if is_media {
        let parsed = media::parse(input, &bytes, config, &cancelled)?;
        for warning in parsed.warnings {
            sink.warning(warning)?;
            stats.warnings += 1;
        }
        for artifact in parsed.artifacts {
            check_cancel(&cancelled)?;
            sink.artifact(artifact)?;
            stats.artifacts += 1;
        }
        stats.formats.insert("dji_media".into(), 1);
    } else {
        let parsed = dat::parse(input, &bytes, config, &cancelled)?;
        for warning in parsed.warnings {
            sink.warning(warning)?;
            stats.warnings += 1;
        }
        for artifact in parsed.artifacts {
            check_cancel(&cancelled)?;
            sink.artifact(artifact)?;
            stats.artifacts += 1;
        }
        stats.records_scanned = parsed.records_scanned;
        stats.points_emitted = parsed.points;
        stats.formats.insert("dji_dat".into(), 1);
    }
    sink.progress(
        stats.artifacts,
        Some(stats.artifacts),
        "DJI analysis complete",
    )?;
    Ok(stats)
}
