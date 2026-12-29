use std::sync::atomic::AtomicBool;

mod android_webview;
mod chromium;
mod firefox;
mod firefox_legacy;
mod ie_index_dat;
mod model;
mod safari;
mod util;
mod webcache_ese;

pub use model::{
    Artifact, InputMessage, ParseConfig, ParseStats, PluginError, Provenance, RelatedProvenance,
    Warning,
};

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        _completed: u64,
        _total: Option<u64>,
        _message: &str,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
    pub progress_messages: Vec<(u64, Option<u64>, String)>,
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
        self.progress_messages
            .push((completed, total, message.to_owned()));
        Ok(())
    }
}

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    util::check_cancelled(cancelled)?;
    let metadata = input.staged_path.metadata()?;
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file",
            input.staged_path.display()
        )));
    }
    if metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: metadata.len(),
            limit: config.max_input_bytes,
        });
    }

    if firefox::looks_like_cache2_group(input) {
        firefox::parse_cache2_group(input, config, cancelled, sink)
    } else if firefox_legacy::looks_like_legacy_group(input) {
        firefox_legacy::parse_legacy_group(input, config, cancelled, sink)
    } else if firefox::looks_like_legacy_firefox_cache(input) {
        let mut stats = ParseStats::default();
        sink.warning(util::warning(
            "LEGACY_FIREFOX_CACHE_UNSUPPORTED",
            "Legacy Firefox Cache/_CACHE_MAP_, _CACHE_001_..003_, and d01-style entry files are evidence-only and are not cache2; no artifact was guessed",
        ))?;
        stats.warnings += 1;
        Ok(stats)
    } else if safari::looks_like_safari_cache(input) {
        safari::parse_cache_db(input, config, cancelled, sink)
    } else if android_webview::looks_like_android_webview_cache(input) {
        android_webview::parse_android_webview_cache(input, config, cancelled, sink)
    } else if ie_index_dat::looks_like_ie_index_dat(input) {
        ie_index_dat::parse_ie_index_dat(input, config, cancelled, sink)
    } else if webcache_ese::looks_like_ese_webcache(input) {
        webcache_ese::parse_ese_webcache(input, config, cancelled, sink)
    } else if firefox::looks_like_cache2_entry(input) {
        firefox::parse_cache2(input, config, cancelled, sink)
    } else if chromium::looks_like_blockfile(input) {
        chromium::parse_blockfile(input, config, cancelled, sink)
    } else if chromium::looks_like_chromium_simple(input) {
        chromium::parse_simple(input, config, cancelled, sink)
    } else {
        Err(PluginError::UnsupportedInput(util::source_name(input)))
    }
}
