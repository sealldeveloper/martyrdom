use super::{ArtifactRecord, Command, Desktop, FileRecord, InspectorTab, Result, ResultsTab};

// Most artifact links identify a container (database, mail store, etc.), not
// the subject of the row. Never infer identity from a parser-supplied path.
fn represents_file(kind: &str) -> bool {
    matches!(
        kind,
        "file.type"
            | "file.hash"
            | "file.carved"
            | "file.deleted_recovery"
            | "file.resident_recovery"
            | "file.decrypted"
            | "file.embedded"
            | "document.metadata"
            | "media.image.metadata"
            | "media.file_record"
            | "analysis.interesting_file"
            | "analysis.extension_mismatch"
            | "analysis.hash_set_hit"
            | "analysis.encryption_detected"
            | "analysis.encryption_suspected"
            | "os.autorun_entry"
            | "network.wifi"
            | "app.slack_installation"
            | "stego.indicator"
    )
}

pub(super) struct InlineFile {
    page: u64,
    request: u64,
    artifact: String,
    pub(super) result: Option<Result<FileRecord>>,
}

impl InlineFile {
    fn current(&self, page: u64, artifact: &str, generation: u64) -> bool {
        self.page == page
            && self.artifact == artifact
            && (self.result.is_some() || self.request == generation)
    }
}

impl Desktop {
    pub(super) fn direct_artifact(&self) -> Option<&ArtifactRecord> {
        if self.tab != ResultsTab::Artifacts || self.artifacts_loading || !self.sources_verified {
            return None;
        }
        let id = self.selected_artifact.as_ref()?;
        self.artifacts.iter().find(|row| {
            &row.id == id
                && self.active_case.as_ref() == Some(&row.case_id)
                && self
                    .source_filter
                    .as_ref()
                    .is_none_or(|source| source == &row.data_source_id)
                && row.file_id.as_ref().is_some_and(|file| !file.is_empty())
                && represents_file(&row.artifact_type)
        })
    }

    // Run even if the compact inspector is hidden. An A -> B -> A selection
    // must fence both the index lookup and any previous file's byte reads.
    pub(super) fn discard_stale_inline_file(&mut self) {
        if let Some(state) = &self.inline_file
            && !self.direct_artifact().is_some_and(|row| {
                state.current(self.artifact_request_id, &row.id, self.content_request_id)
            })
        {
            self.inline_file = None;
            self.invalidate_content();
            self.invalidate_hex_search();
        }
    }

    pub(super) fn prepare_inline_file(&mut self) {
        self.discard_stale_inline_file();
        if self.inline_file.is_some() {
            return;
        }
        let Some(row) = self.direct_artifact() else {
            return;
        };
        let (case, source, id) = (
            row.case_id.clone(),
            row.data_source_id.clone(),
            row.id.clone(),
        );
        self.invalidate_content();
        self.invalidate_hex_search();
        self.inspector_tab = InspectorTab::Preview;
        let request = self.content_request_id;
        let sent = self.dispatch(Command::InlineFile(request, case, source, id.clone()));
        self.inline_file = Some(InlineFile {
            page: self.artifact_request_id,
            request,
            artifact: id,
            result: (!sent).then(|| Err("File lookup unavailable.".into())),
        });
    }

    pub(super) fn receive_inline_file(&mut self, request: u64, result: Result<FileRecord>) {
        let Some(row) = self.direct_artifact() else {
            return;
        };
        let Some(state) = &self.inline_file else {
            return;
        };
        if state.result.is_some()
            || request != state.request
            || !state.current(self.artifact_request_id, &row.id, self.content_request_id)
        {
            return;
        }
        let checked = result.and_then(|file| {
            if file.case_id == row.case_id
                && file.data_source_id == row.data_source_id
                && row.file_id.as_ref() == Some(&file.id)
                && file.kind == "file"
            {
                Ok(file)
            } else {
                Err("Indexed file no longer matches this artifact.".into())
            }
        });
        if self.inspector_tab == InspectorTab::Preview
            && !matches!(
                row.artifact_type.as_str(),
                "network.wifi" | "os.autorun_entry"
            )
            && let Ok(file) = &checked
        {
            self.inspector_tab = super::file_tab(file);
        }
        if let Some(state) = &mut self.inline_file {
            state.result = Some(checked);
        }
    }

    pub(super) fn inspector_file(&self) -> Option<&FileRecord> {
        let entries = match self.tab {
            ResultsTab::Explorer => self.explorer.entries(),
            ResultsTab::Files => self.files.as_slice(),
            ResultsTab::Artifacts => {
                let state = self.inline_file.as_ref()?;
                let row = self.direct_artifact()?;
                let file = state.result.as_ref()?.as_ref().ok()?;
                return (state.current(self.artifact_request_id, &row.id, self.content_request_id)
                    && row.file_id.as_ref() == Some(&file.id)
                    && file.case_id == row.case_id
                    && file.data_source_id == row.data_source_id)
                    .then_some(file);
            }
            _ => return None,
        };
        entries
            .iter()
            .find(|file| Some(&file.id) == self.selected_file.as_ref())
    }

    pub(super) fn inspector_file_id(&self) -> Option<&str> {
        self.inspector_file().map(|file| file.id.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linked_records_are_not_necessarily_files() {
        for kind in [
            "file.type",
            "document.metadata",
            "media.image.metadata",
            "file.hash",
            "os.autorun_entry",
        ] {
            assert!(represents_file(kind));
        }
        for kind in [
            "web.favicon",
            "email.message",
            "document.external_reference",
            "media.thumbnail_cache_entry",
            "file.unknown",
        ] {
            assert!(!represents_file(kind));
        }
    }

    #[test]
    fn pending_lookup_requires_same_page_selection_and_generation() {
        let state = InlineFile {
            page: 1,
            request: 4,
            artifact: "a".into(),
            result: None,
        };
        assert!(state.current(1, "a", 4));
        assert!(!state.current(1, "b", 4));
        assert!(!state.current(2, "a", 4));
        assert!(!state.current(1, "a", 6));
    }
}
