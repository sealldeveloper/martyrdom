use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use parking_lot::{Mutex, RwLock};
use regex::Regex;
use serde::{Deserialize, Serialize};
use tantivy::{
    Index, IndexReader, IndexWriter, ReloadPolicy, TantivyDocument, Term,
    collector::{Count, TopDocs},
    directory::MmapDirectory,
    query::{BooleanQuery, Occur, PhraseQuery, Query, RegexQuery, TermQuery},
    schema::{
        Field, IndexRecordOption, STORED, STRING, Schema, TextFieldIndexing, TextOptions, Value,
    },
    tokenizer::TokenStream,
};
use uuid::Uuid;

use crate::{
    BrowserFields, CancellationToken, DocumentBatch, DocumentKind, IndexStats, IndexWriteReceipt,
    KeywordMode, MAX_BATCH_BYTES, MAX_BATCH_DOCUMENTS, MAX_CURSOR_OFFSET,
    MAX_DOCUMENT_METADATA_BYTES, MAX_DOCUMENT_TEXT_BYTES, MAX_QUERY_CHARS, MAX_REGEX_CHARS,
    MAX_STORED_TEXT_PREVIEW_BYTES, QueryPlan, RebuildPlan, RebuildReceipt, Result, SearchDocument,
    SearchError, SearchExpression, SearchField, SearchHit, SearchPage, SearchRequest, Snippet,
    TextRange,
};

const STATE_VERSION: u32 = 1;
const INDEX_WRITER_BYTES: usize = 50_000_000;

pub trait SearchIndex: Send + Sync {
    fn index_batch(
        &self,
        batch: &DocumentBatch,
        cancellation: &CancellationToken,
    ) -> Result<IndexWriteReceipt>;

    fn search(
        &self,
        request: &SearchRequest,
        cancellation: &CancellationToken,
    ) -> Result<SearchPage>;

    /// Build a complete replacement from an authoritative snapshot. The active
    /// generation is switched only after all batches commit successfully.
    fn rebuild(
        &self,
        plan: &RebuildPlan,
        batches: &mut dyn Iterator<Item = Result<DocumentBatch>>,
        cancellation: &CancellationToken,
    ) -> Result<RebuildReceipt>;

    fn stats(&self) -> Result<IndexStats>;

    /// Remove inactive generation directories. Call only when no external code
    /// retains files from an older generation.
    fn prune_obsolete_generations(&self) -> Result<usize>;
}

pub struct TantivySearchIndex {
    root: PathBuf,
    runtime: RwLock<Runtime>,
    writer_gate: Mutex<Option<IndexWriter>>,
}

struct Runtime {
    index: Index,
    reader: IndexReader,
    fields: Fields,
    state: PersistentState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistentState {
    format_version: u32,
    active_index: String,
    index_generation: u64,
    indexed_watermark: u64,
    last_batch_id: Option<String>,
    cursor_key: String,
}

#[derive(Clone, Copy)]
struct Fields {
    document_id: Field,
    case_id: Field,
    data_source_id: Field,
    file_id: Field,
    kind: Field,
    filename: Field,
    path: Field,
    extracted_text: Field,
    extracted_text_preview: Field,
    browser_family: Field,
    browser_name: Field,
    browser_profile: Field,
    browser_artifact_type: Field,
    browser_url: Field,
    browser_domain: Field,
    browser_title: Field,
    browser_value: Field,
    timestamp_millis: Field,
    revision: Field,
    provenance: Field,
}

#[derive(Debug, Serialize, Deserialize)]
struct SearchCursor {
    index_generation: u64,
    offset: usize,
    fingerprint: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct CursorEnvelope {
    payload: String,
    authenticator: String,
}

impl TantivySearchIndex {
    pub fn open_or_create(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(root.join("indices"))?;
        let state_path = root.join("state.json");
        let state = if state_path.exists() {
            let state: PersistentState = serde_json::from_slice(&fs::read(&state_path)?)?;
            if state.format_version != STATE_VERSION {
                return Err(SearchError::InvalidInput(format!(
                    "unsupported search state version {}",
                    state.format_version
                )));
            }
            state
        } else {
            let active_index = format!("index-0-{}", Uuid::new_v4());
            let index_path = root.join("indices").join(&active_index);
            create_index(&index_path)?;
            let state = PersistentState {
                format_version: STATE_VERSION,
                active_index,
                index_generation: 0,
                indexed_watermark: 0,
                last_batch_id: None,
                cursor_key: URL_SAFE_NO_PAD
                    .encode(blake3::hash(Uuid::new_v4().as_bytes()).as_bytes()),
            };
            persist_state(&root, &state)?;
            state
        };
        let runtime = open_runtime(&root, state)?;
        Ok(Self {
            root,
            runtime: RwLock::new(runtime),
            writer_gate: Mutex::new(None),
        })
    }
}

impl SearchIndex for TantivySearchIndex {
    fn index_batch(
        &self,
        batch: &DocumentBatch,
        cancellation: &CancellationToken,
    ) -> Result<IndexWriteReceipt> {
        validate_batch(batch)?;
        cancellation.check()?;
        let mut writer_slot = self.writer_gate.lock();
        let next_state = {
            let runtime = self.runtime.read();
            if batch.source_watermark == runtime.state.indexed_watermark
                && runtime.state.last_batch_id.as_deref() == Some(batch.batch_id.as_str())
            {
                return Ok(IndexWriteReceipt {
                    batch_id: batch.batch_id.clone(),
                    documents_written: 0,
                    index_generation: runtime.state.index_generation,
                    indexed_watermark: runtime.state.indexed_watermark,
                    duplicate: true,
                });
            }
            if batch.source_watermark <= runtime.state.indexed_watermark {
                return Err(SearchError::WatermarkRegression {
                    incoming: batch.source_watermark,
                    current: runtime.state.indexed_watermark,
                });
            }
            let writer = match writer_slot.as_mut() {
                Some(writer) => writer,
                None => writer_slot.insert(runtime.index.writer(INDEX_WRITER_BYTES)?),
            };
            let write_result = (|| -> Result<()> {
                for document in &batch.documents {
                    cancellation.check()?;
                    writer.delete_term(Term::from_field_text(
                        runtime.fields.document_id,
                        &document.document_id,
                    ));
                    writer.add_document(to_tantivy_document(runtime.fields, document))?;
                }
                cancellation.check()?;
                writer.commit()?;
                Ok(())
            })();
            if let Err(error) = write_result {
                if let Some(mut writer) = writer_slot.take() {
                    let _ = writer.rollback();
                }
                return Err(error);
            }
            runtime.reader.reload()?;
            let mut next_state = runtime.state.clone();
            next_state.index_generation += 1;
            next_state.indexed_watermark = batch.source_watermark;
            next_state.last_batch_id = Some(batch.batch_id.clone());
            persist_state(&self.root, &next_state)?;
            next_state
        };
        let mut runtime = self.runtime.write();
        runtime.state = next_state;
        Ok(IndexWriteReceipt {
            batch_id: batch.batch_id.clone(),
            documents_written: batch.documents.len(),
            index_generation: runtime.state.index_generation,
            indexed_watermark: runtime.state.indexed_watermark,
            duplicate: false,
        })
    }

    fn search(
        &self,
        request: &SearchRequest,
        cancellation: &CancellationToken,
    ) -> Result<SearchPage> {
        cancellation.check()?;
        validate_request(request)?;
        let runtime = self.runtime.read();
        let fields = requested_fields(request);
        let plan = query_plan(request, &fields)?;
        let offset = match request.cursor.as_deref() {
            Some(encoded) => decode_cursor(encoded, &runtime.state, &plan.fingerprint)?,
            None => 0,
        };
        let page_size = request.bounded_page_size();
        if offset.saturating_add(page_size) > MAX_CURSOR_OFFSET + page_size {
            return Err(SearchError::InvalidCursor);
        }
        let query = build_query(&runtime.index, runtime.fields, request, &fields)?;
        let searcher = runtime.reader.searcher();
        let (total_hits, mut top_docs) = searcher.search(
            query.as_ref(),
            &(Count, TopDocs::with_limit(page_size + 1).and_offset(offset).order_by_score()),
        )?;
        cancellation.check()?;
        let has_more = top_docs.len() > page_size;
        top_docs.truncate(page_size);
        let snippet_matcher = SnippetMatcher::new(&request.expression);
        let snippet_chars = request.bounded_snippet_chars();
        let mut items = Vec::with_capacity(top_docs.len());
        for (score, address) in top_docs {
            cancellation.check()?;
            let document: TantivyDocument = searcher.doc(address)?;
            items.push(from_tantivy_document(
                runtime.fields,
                &document,
                score,
                &snippet_matcher,
                snippet_chars,
                &fields,
            )?);
        }
        let next_offset = offset + items.len();
        let next_cursor = if has_more && next_offset <= MAX_CURSOR_OFFSET {
            Some(encode_cursor(
                &runtime.state,
                SearchCursor {
                    index_generation: runtime.state.index_generation,
                    offset: next_offset,
                    fingerprint: plan.fingerprint.clone(),
                },
            )?)
        } else {
            None
        };
        Ok(SearchPage {
            items,
            next_cursor,
            page_size,
            index_generation: runtime.state.index_generation,
            indexed_watermark: runtime.state.indexed_watermark,
            total_hits,
            query_plan: plan,
        })
    }

    fn rebuild(
        &self,
        plan: &RebuildPlan,
        batches: &mut dyn Iterator<Item = Result<DocumentBatch>>,
        cancellation: &CancellationToken,
    ) -> Result<RebuildReceipt> {
        if plan.case_id.trim().is_empty() || plan.reason.trim().is_empty() {
            return Err(SearchError::InvalidInput(
                "rebuild case_id and reason are required".into(),
            ));
        }
        cancellation.check()?;
        let mut writer_slot = self.writer_gate.lock();
        let previous_generation = self.runtime.read().state.index_generation;
        let generation = previous_generation + 1;
        let active_index = format!("index-{generation}-{}", Uuid::new_v4());
        let index_path = self.root.join("indices").join(&active_index);
        let (index, fields) = create_index(&index_path)?;
        let mut writer = index.writer(INDEX_WRITER_BYTES)?;
        let mut documents_written = 0usize;
        let build_result = (|| {
            for batch in batches {
                cancellation.check()?;
                let batch = batch?;
                validate_batch(&batch)?;
                if batch.case_id != plan.case_id {
                    return Err(SearchError::InvalidInput(
                        "rebuild batch belongs to a different case".into(),
                    ));
                }
                if batch.source_watermark > plan.target_watermark {
                    return Err(SearchError::InvalidInput(
                        "rebuild batch is newer than the snapshot watermark".into(),
                    ));
                }
                for document in &batch.documents {
                    cancellation.check()?;
                    writer.delete_term(Term::from_field_text(
                        fields.document_id,
                        &document.document_id,
                    ));
                    writer.add_document(to_tantivy_document(fields, document))?;
                    documents_written += 1;
                }
            }
            cancellation.check()?;
            writer.commit()?;
            Result::<()>::Ok(())
        })();
        if let Err(error) = build_result {
            drop(writer);
            drop(index);
            let _ = fs::remove_dir_all(&index_path);
            return Err(error);
        }
        drop(writer);
        let mut runtime = self.runtime.write();
        *writer_slot = None;
        let state = PersistentState {
            format_version: STATE_VERSION,
            active_index: active_index.clone(),
            index_generation: generation,
            indexed_watermark: plan.target_watermark,
            last_batch_id: None,
            cursor_key: runtime.state.cursor_key.clone(),
        };
        persist_state(&self.root, &state)?;
        *runtime = open_runtime(&self.root, state)?;
        Ok(RebuildReceipt {
            previous_generation,
            index_generation: generation,
            indexed_watermark: plan.target_watermark,
            documents_written,
            active_index,
        })
    }

    fn stats(&self) -> Result<IndexStats> {
        let runtime = self.runtime.read();
        Ok(IndexStats {
            active_index: runtime.state.active_index.clone(),
            index_generation: runtime.state.index_generation,
            indexed_watermark: runtime.state.indexed_watermark,
            document_count: runtime.reader.searcher().num_docs(),
            last_batch_id: runtime.state.last_batch_id.clone(),
        })
    }

    fn prune_obsolete_generations(&self) -> Result<usize> {
        let _writer_guard = self.writer_gate.lock();
        let active = self.runtime.read().state.active_index.clone();
        let mut removed = 0;
        for entry in fs::read_dir(self.root.join("indices"))? {
            let entry = entry?;
            if entry.file_type()?.is_dir() && entry.file_name().to_string_lossy() != active {
                fs::remove_dir_all(entry.path())?;
                removed += 1;
            }
        }
        Ok(removed)
    }
}

fn create_index(path: &Path) -> Result<(Index, Fields)> {
    fs::create_dir_all(path)?;
    let (schema, fields) = build_schema();
    let directory =
        MmapDirectory::open(path).map_err(|error| SearchError::Directory(error.to_string()))?;
    let index = Index::create(directory, schema, tantivy::IndexSettings::default())?;
    Ok((index, fields))
}

fn open_runtime(root: &Path, state: PersistentState) -> Result<Runtime> {
    let directory = MmapDirectory::open(root.join("indices").join(&state.active_index))
        .map_err(|error| SearchError::Directory(error.to_string()))?;
    let index = Index::open(directory)?;
    let fields = fields_from_schema(&index.schema())?;
    let reader = index
        .reader_builder()
        .reload_policy(ReloadPolicy::Manual)
        .try_into()?;
    Ok(Runtime {
        index,
        reader,
        fields,
        state,
    })
}

fn build_schema() -> (Schema, Fields) {
    let mut builder = Schema::builder();
    let indexing = TextFieldIndexing::default()
        .set_tokenizer("default")
        .set_index_option(IndexRecordOption::WithFreqsAndPositions);
    let searchable = TextOptions::default()
        .set_indexing_options(indexing.clone())
        .set_stored();
    let searchable_unstored = TextOptions::default().set_indexing_options(indexing);
    let document_id = builder.add_text_field("document_id", STRING | STORED);
    let case_id = builder.add_text_field("case_id", STRING | STORED);
    let data_source_id = builder.add_text_field("data_source_id", STRING | STORED);
    let file_id = builder.add_text_field("file_id", STRING | STORED);
    let kind = builder.add_text_field("kind", STRING | STORED);
    let filename = builder.add_text_field("filename", searchable.clone());
    let path = builder.add_text_field("path", searchable.clone());
    let extracted_text = builder.add_text_field("extracted_text", searchable_unstored);
    let extracted_text_preview = builder.add_text_field("extracted_text_preview", STORED);
    let browser_family = builder.add_text_field("browser_family", searchable.clone());
    let browser_name = builder.add_text_field("browser_name", searchable.clone());
    let browser_profile = builder.add_text_field("browser_profile", searchable.clone());
    let browser_artifact_type = builder.add_text_field("browser_artifact_type", searchable.clone());
    let browser_url = builder.add_text_field("browser_url", searchable.clone());
    let browser_domain = builder.add_text_field("browser_domain", searchable.clone());
    let browser_title = builder.add_text_field("browser_title", searchable.clone());
    let browser_value = builder.add_text_field("browser_value", searchable);
    let timestamp_millis = builder.add_i64_field("timestamp_millis", STORED);
    let revision = builder.add_u64_field("revision", STORED);
    let provenance = builder.add_text_field("provenance", STORED);
    let schema = builder.build();
    (
        schema,
        Fields {
            document_id,
            case_id,
            data_source_id,
            file_id,
            kind,
            filename,
            path,
            extracted_text,
            extracted_text_preview,
            browser_family,
            browser_name,
            browser_profile,
            browser_artifact_type,
            browser_url,
            browser_domain,
            browser_title,
            browser_value,
            timestamp_millis,
            revision,
            provenance,
        },
    )
}

fn fields_from_schema(schema: &Schema) -> Result<Fields> {
    let get = |name: &str| {
        schema
            .get_field(name)
            .map_err(|_| SearchError::InvalidInput(format!("index schema is missing {name}")))
    };
    Ok(Fields {
        document_id: get("document_id")?,
        case_id: get("case_id")?,
        data_source_id: get("data_source_id")?,
        file_id: get("file_id")?,
        kind: get("kind")?,
        filename: get("filename")?,
        path: get("path")?,
        extracted_text: get("extracted_text")?,
        extracted_text_preview: get("extracted_text_preview")?,
        browser_family: get("browser_family")?,
        browser_name: get("browser_name")?,
        browser_profile: get("browser_profile")?,
        browser_artifact_type: get("browser_artifact_type")?,
        browser_url: get("browser_url")?,
        browser_domain: get("browser_domain")?,
        browser_title: get("browser_title")?,
        browser_value: get("browser_value")?,
        timestamp_millis: get("timestamp_millis")?,
        revision: get("revision")?,
        provenance: get("provenance")?,
    })
}

fn to_tantivy_document(fields: Fields, document: &SearchDocument) -> TantivyDocument {
    let mut target = TantivyDocument::default();
    target.add_text(fields.document_id, &document.document_id);
    target.add_text(fields.case_id, &document.case_id);
    target.add_text(fields.data_source_id, &document.data_source_id);
    if let Some(value) = &document.file_id {
        target.add_text(fields.file_id, value);
    }
    target.add_text(fields.kind, document.kind.as_str());
    add_optional_text(&mut target, fields.filename, document.filename.as_deref());
    add_optional_text(&mut target, fields.path, document.path.as_deref());
    add_optional_text(
        &mut target,
        fields.extracted_text,
        document.extracted_text.as_deref(),
    );
    if let Some(text) = document.extracted_text.as_deref() {
        target.add_text(fields.extracted_text_preview, bounded_text_preview(text));
    }
    if let Some(browser) = &document.browser {
        add_optional_text(
            &mut target,
            fields.browser_family,
            browser.browser_family.as_deref(),
        );
        add_optional_text(
            &mut target,
            fields.browser_name,
            browser.browser_name.as_deref(),
        );
        add_optional_text(
            &mut target,
            fields.browser_profile,
            browser.profile.as_deref(),
        );
        add_optional_text(
            &mut target,
            fields.browser_artifact_type,
            browser.artifact_type.as_deref(),
        );
        add_optional_text(&mut target, fields.browser_url, browser.url.as_deref());
        add_optional_text(
            &mut target,
            fields.browser_domain,
            browser.domain.as_deref(),
        );
        add_optional_text(&mut target, fields.browser_title, browser.title.as_deref());
        add_optional_text(&mut target, fields.browser_value, browser.value.as_deref());
    }
    if let Some(timestamp) = document.timestamp {
        target.add_i64(fields.timestamp_millis, timestamp.timestamp_millis());
    }
    target.add_u64(fields.revision, document.revision);
    target.add_text(
        fields.provenance,
        serde_json::to_string(&document.provenance).unwrap_or_else(|_| "{}".into()),
    );
    target
}

fn bounded_text_preview(text: &str) -> String {
    if text.len() <= MAX_STORED_TEXT_PREVIEW_BYTES {
        return text.to_owned();
    }
    let half = MAX_STORED_TEXT_PREVIEW_BYTES / 2;
    let first_end = floor_char_boundary(text, half);
    let last_start = ceil_char_boundary(text, text.len().saturating_sub(half));
    format!("{}\n…\n{}", &text[..first_end], &text[last_start..])
}

fn add_optional_text(document: &mut TantivyDocument, field: Field, value: Option<&str>) {
    if let Some(value) = value.filter(|value| !value.is_empty()) {
        document.add_text(field, value);
    }
}

fn validate_batch(batch: &DocumentBatch) -> Result<()> {
    if batch.case_id.trim().is_empty() || batch.batch_id.trim().is_empty() {
        return Err(SearchError::InvalidInput(
            "batch case_id and batch_id are required".into(),
        ));
    }
    if batch.documents.len() > MAX_BATCH_DOCUMENTS {
        return Err(SearchError::InvalidInput(format!(
            "batch exceeds {MAX_BATCH_DOCUMENTS} documents"
        )));
    }
    let mut bytes = 0usize;
    for document in &batch.documents {
        if document.case_id != batch.case_id {
            return Err(SearchError::InvalidInput(
                "document belongs to a different case than its batch".into(),
            ));
        }
        if document.document_id.trim().is_empty() || document.data_source_id.trim().is_empty() {
            return Err(SearchError::InvalidInput(
                "document_id and data_source_id are required".into(),
            ));
        }
        let text_bytes = document.extracted_text.as_ref().map_or(0, String::len);
        if text_bytes > MAX_DOCUMENT_TEXT_BYTES {
            return Err(SearchError::InvalidInput(format!(
                "document {} exceeds the extracted-text limit",
                document.document_id
            )));
        }
        let encoded_bytes = serde_json::to_vec(document)?.len();
        if encoded_bytes.saturating_sub(text_bytes) > MAX_DOCUMENT_METADATA_BYTES {
            return Err(SearchError::InvalidInput(format!(
                "document {} exceeds the metadata limit",
                document.document_id
            )));
        }
        bytes = bytes.saturating_add(encoded_bytes);
    }
    if bytes > MAX_BATCH_BYTES {
        return Err(SearchError::InvalidInput(format!(
            "batch exceeds {MAX_BATCH_BYTES} text bytes"
        )));
    }
    Ok(())
}

fn validate_request(request: &SearchRequest) -> Result<()> {
    if request.case_id.trim().is_empty() {
        return Err(SearchError::InvalidInput("case_id is required".into()));
    }
    let encoded = serde_json::to_vec(&request.expression)?;
    if encoded.len() > MAX_QUERY_CHARS {
        return Err(SearchError::InvalidInput(format!(
            "query exceeds {MAX_QUERY_CHARS} bytes"
        )));
    }
    match &request.expression {
        SearchExpression::Keyword { terms, .. } => {
            if terms.is_empty()
                || terms.len() > 64
                || terms.iter().any(|term| term.trim().is_empty())
            {
                return Err(SearchError::InvalidInput(
                    "keyword search requires 1..=64 non-empty terms".into(),
                ));
            }
        }
        SearchExpression::Exact { phrase } => {
            if phrase.trim().is_empty() {
                return Err(SearchError::InvalidInput(
                    "exact search phrase is required".into(),
                ));
            }
        }
        SearchExpression::Regex { pattern } => validate_regex(pattern)?,
    }
    Ok(())
}

fn validate_regex(pattern: &str) -> Result<()> {
    if pattern.is_empty() || pattern.len() > MAX_REGEX_CHARS {
        return Err(SearchError::InvalidInput(format!(
            "regex must contain 1..={MAX_REGEX_CHARS} bytes"
        )));
    }
    regex_syntax::Parser::new()
        .parse(pattern)
        .map_err(|error| SearchError::InvalidInput(format!("invalid regex: {error}")))?;
    let rust_regex = Regex::new(pattern)
        .map_err(|error| SearchError::InvalidInput(format!("invalid regex: {error}")))?;
    if rust_regex.is_match("") {
        return Err(SearchError::InvalidInput(
            "regexes that match the empty string are not allowed".into(),
        ));
    }
    let literal_count = pattern
        .chars()
        .filter(|character| character.is_alphanumeric())
        .count();
    if literal_count < 2 || pattern.starts_with(".*") || pattern.starts_with(".+") {
        return Err(SearchError::InvalidInput(
            "regex must contain at least two literal characters and may not start with an unbounded wildcard"
                .into(),
        ));
    }
    Ok(())
}

fn requested_fields(request: &SearchRequest) -> Vec<SearchField> {
    if request.fields.is_empty() {
        vec![
            SearchField::Filename,
            SearchField::Path,
            SearchField::ExtractedText,
            SearchField::BrowserUrl,
            SearchField::BrowserDomain,
            SearchField::BrowserTitle,
            SearchField::BrowserValue,
        ]
    } else {
        let mut fields = request.fields.clone();
        fields.sort_by_key(|field| format!("{field:?}"));
        fields.dedup();
        fields
    }
}

fn query_plan(request: &SearchRequest, fields: &[SearchField]) -> Result<QueryPlan> {
    #[derive(Serialize)]
    struct Fingerprint<'a> {
        case_id: &'a str,
        expression: &'a SearchExpression,
        fields: &'a [SearchField],
        data_source_ids: &'a [String],
        kinds: &'a [DocumentKind],
        page_size: usize,
        snippet_chars: usize,
    }
    let bytes = serde_json::to_vec(&Fingerprint {
        case_id: &request.case_id,
        expression: &request.expression,
        fields,
        data_source_ids: &request.data_source_ids,
        kinds: &request.kinds,
        page_size: request.bounded_page_size(),
        snippet_chars: request.bounded_snippet_chars(),
    })?;
    let (semantics, warnings) = match request.expression {
        SearchExpression::Keyword { .. } => (
            "analyzed keyword terms across selected fields".into(),
            vec![],
        ),
        SearchExpression::Exact { .. } => (
            "analyzed phrase with positional matching across selected fields".into(),
            vec![],
        ),
        SearchExpression::Regex { .. } => (
            "finite-automaton regex over indexed terms".into(),
            vec![
                "Regex matches individual analyzed terms; use a raw-byte search job for arbitrary byte-stream expressions."
                    .into(),
            ],
        ),
    };
    Ok(QueryPlan {
        engine: "tantivy".into(),
        semantics,
        fields: fields.to_vec(),
        fingerprint: blake3::hash(&bytes).to_hex().to_string(),
        warnings,
    })
}

fn build_query(
    index: &Index,
    fields: Fields,
    request: &SearchRequest,
    selected_fields: &[SearchField],
) -> Result<Box<dyn Query>> {
    let searchable_fields = selected_fields
        .iter()
        .map(|field| field_for_search(fields, *field))
        .collect::<Vec<_>>();
    let expression: Box<dyn Query> = match &request.expression {
        SearchExpression::Keyword { terms, mode } => {
            let mut clauses = Vec::new();
            for input in terms {
                let analyzed = analyze(index, input)?;
                if analyzed.is_empty() {
                    continue;
                }
                for token in analyzed {
                    let per_field = searchable_fields
                        .iter()
                        .map(|field| {
                            (
                                Occur::Should,
                                Box::new(TermQuery::new(
                                    Term::from_field_text(*field, &token),
                                    IndexRecordOption::WithFreqsAndPositions,
                                )) as Box<dyn Query>,
                            )
                        })
                        .collect();
                    clauses.push((
                        if *mode == KeywordMode::All {
                            Occur::Must
                        } else {
                            Occur::Should
                        },
                        Box::new(BooleanQuery::new(per_field)) as Box<dyn Query>,
                    ));
                }
            }
            if clauses.is_empty() {
                return Err(SearchError::InvalidInput(
                    "query did not produce searchable terms".into(),
                ));
            }
            Box::new(BooleanQuery::new(clauses))
        }
        SearchExpression::Exact { phrase } => {
            let tokens = analyze(index, phrase)?;
            if tokens.is_empty() {
                return Err(SearchError::InvalidInput(
                    "query did not produce searchable terms".into(),
                ));
            }
            let per_field = searchable_fields
                .iter()
                .map(|field| {
                    let terms = tokens
                        .iter()
                        .map(|token| Term::from_field_text(*field, token))
                        .collect::<Vec<_>>();
                    let query: Box<dyn Query> = if terms.len() == 1 {
                        Box::new(TermQuery::new(
                            terms[0].clone(),
                            IndexRecordOption::WithFreqsAndPositions,
                        ))
                    } else {
                        Box::new(PhraseQuery::new(terms))
                    };
                    (Occur::Should, query)
                })
                .collect();
            Box::new(BooleanQuery::new(per_field))
        }
        SearchExpression::Regex { pattern } => {
            let per_field = searchable_fields
                .iter()
                .map(|field| {
                    RegexQuery::from_pattern(pattern, *field)
                        .map(|query| (Occur::Should, Box::new(query) as Box<dyn Query>))
                        .map_err(SearchError::from)
                })
                .collect::<Result<Vec<_>>>()?;
            Box::new(BooleanQuery::new(per_field))
        }
    };

    let mut required = vec![
        (
            Occur::Must,
            Box::new(TermQuery::new(
                Term::from_field_text(fields.case_id, &request.case_id),
                IndexRecordOption::Basic,
            )) as Box<dyn Query>,
        ),
        (Occur::Must, expression),
    ];
    if !request.data_source_ids.is_empty() {
        let sources = request
            .data_source_ids
            .iter()
            .map(|source| {
                (
                    Occur::Should,
                    Box::new(TermQuery::new(
                        Term::from_field_text(fields.data_source_id, source),
                        IndexRecordOption::Basic,
                    )) as Box<dyn Query>,
                )
            })
            .collect();
        required.push((Occur::Must, Box::new(BooleanQuery::new(sources))));
    }
    if !request.kinds.is_empty() {
        let kinds = request
            .kinds
            .iter()
            .map(|kind| {
                (
                    Occur::Should,
                    Box::new(TermQuery::new(
                        Term::from_field_text(fields.kind, kind.as_str()),
                        IndexRecordOption::Basic,
                    )) as Box<dyn Query>,
                )
            })
            .collect();
        required.push((Occur::Must, Box::new(BooleanQuery::new(kinds))));
    }
    Ok(Box::new(BooleanQuery::new(required)))
}

fn analyze(index: &Index, input: &str) -> Result<Vec<String>> {
    let mut analyzer = index.tokenizers().get("default").ok_or_else(|| {
        SearchError::InvalidInput("index is missing the default tokenizer".into())
    })?;
    let mut stream = analyzer.token_stream(input);
    let mut tokens = Vec::new();
    while stream.advance() {
        tokens.push(stream.token().text.clone());
    }
    Ok(tokens)
}

fn field_for_search(fields: Fields, field: SearchField) -> Field {
    match field {
        SearchField::Filename => fields.filename,
        SearchField::Path => fields.path,
        SearchField::ExtractedText => fields.extracted_text,
        SearchField::BrowserUrl => fields.browser_url,
        SearchField::BrowserDomain => fields.browser_domain,
        SearchField::BrowserTitle => fields.browser_title,
        SearchField::BrowserValue => fields.browser_value,
    }
}

fn from_tantivy_document(
    fields: Fields,
    document: &TantivyDocument,
    score: f32,
    snippet_matcher: &SnippetMatcher,
    snippet_chars: usize,
    selected_fields: &[SearchField],
) -> Result<SearchHit> {
    let document_id = required_text(document, fields.document_id, "document_id")?;
    let data_source_id = required_text(document, fields.data_source_id, "data_source_id")?;
    let kind = parse_kind(&required_text(document, fields.kind, "kind")?)?;
    let filename = optional_text(document, fields.filename);
    let path = optional_text(document, fields.path);
    let extracted_text = optional_text(document, fields.extracted_text_preview);
    let browser = browser_from_document(fields, document);
    let timestamp = document
        .get_first(fields.timestamp_millis)
        .and_then(|value| value.as_i64())
        .and_then(chrono::DateTime::from_timestamp_millis);
    let document_revision = document
        .get_first(fields.revision)
        .and_then(|value| value.as_u64())
        .unwrap_or(0);
    let provenance = optional_text(document, fields.provenance)
        .and_then(|value| serde_json::from_str(&value).ok())
        .unwrap_or_else(BTreeMap::new);
    let candidates = [
        (SearchField::Filename, filename.as_deref()),
        (SearchField::Path, path.as_deref()),
        (SearchField::ExtractedText, extracted_text.as_deref()),
        (
            SearchField::BrowserUrl,
            browser.as_ref().and_then(|value| value.url.as_deref()),
        ),
        (
            SearchField::BrowserDomain,
            browser.as_ref().and_then(|value| value.domain.as_deref()),
        ),
        (
            SearchField::BrowserTitle,
            browser.as_ref().and_then(|value| value.title.as_deref()),
        ),
        (
            SearchField::BrowserValue,
            browser.as_ref().and_then(|value| value.value.as_deref()),
        ),
    ];
    let mut snippets = Vec::new();
    for (field, text) in candidates {
        if selected_fields.contains(&field)
            && let Some(text) = text
            && let Some(snippet) = make_snippet(field, text, snippet_matcher, snippet_chars)
        {
            snippets.push(snippet);
            if snippets.len() == 3 {
                break;
            }
        }
    }
    Ok(SearchHit {
        document_id,
        data_source_id,
        file_id: optional_text(document, fields.file_id),
        kind,
        filename,
        path,
        browser,
        timestamp,
        document_revision,
        score,
        snippets,
        provenance,
    })
}

fn browser_from_document(fields: Fields, document: &TantivyDocument) -> Option<BrowserFields> {
    let browser = BrowserFields {
        browser_family: optional_text(document, fields.browser_family),
        browser_name: optional_text(document, fields.browser_name),
        profile: optional_text(document, fields.browser_profile),
        artifact_type: optional_text(document, fields.browser_artifact_type),
        url: optional_text(document, fields.browser_url),
        domain: optional_text(document, fields.browser_domain),
        title: optional_text(document, fields.browser_title),
        value: optional_text(document, fields.browser_value),
    };
    if browser == BrowserFields::default() {
        None
    } else {
        Some(browser)
    }
}

enum SnippetMatcher {
    Keyword(Vec<Regex>),
    Single(Option<Regex>),
}

impl SnippetMatcher {
    fn new(expression: &SearchExpression) -> Self {
        match expression {
            SearchExpression::Keyword { terms, .. } => {
                let compiled = terms
                    .iter()
                    .filter(|term| !term.is_empty())
                    .filter_map(|term| {
                        regex::RegexBuilder::new(&regex::escape(term))
                            .case_insensitive(true)
                            .build()
                            .ok()
                    })
                    .collect();
                Self::Keyword(compiled)
            }
            SearchExpression::Exact { phrase } => {
                let compiled = (!phrase.is_empty()).then(|| {
                    regex::RegexBuilder::new(&regex::escape(phrase))
                        .case_insensitive(true)
                        .build()
                        .ok()
                });
                Self::Single(compiled.flatten())
            }
            SearchExpression::Regex { pattern } => Self::Single(Regex::new(pattern).ok()),
        }
    }

    fn find(&self, text: &str) -> Option<(usize, usize)> {
        match self {
            Self::Keyword(patterns) => patterns
                .iter()
                .filter_map(|pattern| {
                    let matched = pattern.find(text)?;
                    Some((matched.start(), matched.end()))
                })
                .min_by_key(|(start, _)| *start),
            Self::Single(pattern) => {
                let matched = pattern.as_ref()?.find(text)?;
                Some((matched.start(), matched.end()))
            }
        }
    }
}

fn make_snippet(
    field: SearchField,
    text: &str,
    matcher: &SnippetMatcher,
    max_chars: usize,
) -> Option<Snippet> {
    let (start, end) = matcher.find(text)?;
    Some(snippet_around(field, text, start, end, max_chars))
}

fn snippet_around(
    field: SearchField,
    text: &str,
    match_start: usize,
    match_end: usize,
    max_chars: usize,
) -> Snippet {
    let before = max_chars / 3;
    let (mut start_byte, mut chars_before) = step_back_chars(text, match_start, before);
    let after_budget = max_chars.saturating_sub(chars_before);
    let (end_byte, chars_from_match) = step_forward_chars(text, match_start, after_budget);
    let window_chars = chars_before + chars_from_match;
    if window_chars < max_chars && start_byte > 0 {
        let extra = max_chars - window_chars;
        let (new_start, extra_chars) = step_back_chars(text, start_byte, extra);
        start_byte = new_start;
        chars_before += extra_chars;
    }
    let match_chars = text[match_start..match_end].chars().count();
    let prefix = start_byte > 0;
    let suffix = end_byte < text.len();
    let prefix_chars = usize::from(prefix);
    let mut snippet = String::with_capacity(
        (end_byte - start_byte) + usize::from(prefix) * 3 + usize::from(suffix) * 3,
    );
    if prefix {
        snippet.push('…');
    }
    snippet.push_str(&text[start_byte..end_byte]);
    if suffix {
        snippet.push('…');
    }
    Snippet {
        field,
        text: snippet,
        highlights: vec![TextRange {
            start: chars_before + prefix_chars,
            end: chars_before + match_chars + prefix_chars,
        }],
    }
}

fn step_back_chars(text: &str, from_byte: usize, count: usize) -> (usize, usize) {
    if count == 0 || from_byte == 0 {
        return (from_byte, 0);
    }
    let mut start = from_byte;
    let mut stepped = 0;
    for (byte_index, _) in text[..from_byte].char_indices().rev().take(count) {
        start = byte_index;
        stepped += 1;
    }
    (start, stepped)
}

fn step_forward_chars(text: &str, from_byte: usize, count: usize) -> (usize, usize) {
    if count == 0 || from_byte == text.len() {
        return (from_byte, 0);
    }
    let mut end = from_byte;
    let mut stepped = 0;
    for (offset, ch) in text[from_byte..].char_indices().take(count) {
        end = from_byte + offset + ch.len_utf8();
        stepped += 1;
    }
    (end, stepped)
}

fn floor_char_boundary(text: &str, mut index: usize) -> usize {
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn ceil_char_boundary(text: &str, mut index: usize) -> usize {
    while index < text.len() && !text.is_char_boundary(index) {
        index += 1;
    }
    index
}

fn required_text(document: &TantivyDocument, field: Field, name: &str) -> Result<String> {
    optional_text(document, field)
        .ok_or_else(|| SearchError::InvalidInput(format!("stored document is missing {name}")))
}

fn optional_text(document: &TantivyDocument, field: Field) -> Option<String> {
    document
        .get_first(field)
        .and_then(|value| value.as_str())
        .map(str::to_owned)
}

fn parse_kind(value: &str) -> Result<DocumentKind> {
    match value {
        "file" => Ok(DocumentKind::File),
        "extractedText" => Ok(DocumentKind::ExtractedText),
        "browserArtifact" => Ok(DocumentKind::BrowserArtifact),
        "artifact" => Ok(DocumentKind::Artifact),
        _ => Err(SearchError::InvalidInput(format!(
            "unknown stored document kind {value}"
        ))),
    }
}

fn persist_state(root: &Path, state: &PersistentState) -> Result<()> {
    let path = root.join("state.json");
    let temporary = root.join(format!(".state-{}.tmp", Uuid::new_v4()));
    fs::write(&temporary, serde_json::to_vec_pretty(state)?)?;
    if let Err(error) = fs::rename(&temporary, &path) {
        if path.exists() {
            fs::remove_file(&path)?;
            fs::rename(&temporary, &path)?;
        } else {
            return Err(error.into());
        }
    }
    Ok(())
}

fn cursor_key(state: &PersistentState) -> Result<[u8; 32]> {
    let decoded = URL_SAFE_NO_PAD
        .decode(&state.cursor_key)
        .map_err(|_| SearchError::InvalidCursor)?;
    decoded.try_into().map_err(|_| SearchError::InvalidCursor)
}

fn encode_cursor(state: &PersistentState, cursor: SearchCursor) -> Result<String> {
    let payload = serde_json::to_vec(&cursor)?;
    let authenticator = blake3::keyed_hash(&cursor_key(state)?, &payload);
    Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&CursorEnvelope {
        payload: URL_SAFE_NO_PAD.encode(payload),
        authenticator: URL_SAFE_NO_PAD.encode(authenticator.as_bytes()),
    })?))
}

fn decode_cursor(
    encoded: &str,
    state: &PersistentState,
    expected_fingerprint: &str,
) -> Result<usize> {
    let envelope: CursorEnvelope = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| SearchError::InvalidCursor)?,
    )
    .map_err(|_| SearchError::InvalidCursor)?;
    let payload = URL_SAFE_NO_PAD
        .decode(&envelope.payload)
        .map_err(|_| SearchError::InvalidCursor)?;
    let supplied_authenticator = URL_SAFE_NO_PAD
        .decode(&envelope.authenticator)
        .map_err(|_| SearchError::InvalidCursor)?;
    let expected_authenticator = blake3::keyed_hash(&cursor_key(state)?, &payload);
    if supplied_authenticator.as_slice() != expected_authenticator.as_bytes() {
        return Err(SearchError::InvalidCursor);
    }
    let cursor: SearchCursor =
        serde_json::from_slice(&payload).map_err(|_| SearchError::InvalidCursor)?;
    if cursor.index_generation != state.index_generation {
        return Err(SearchError::StaleCursor {
            cursor_generation: cursor.index_generation,
            current_generation: state.index_generation,
        });
    }
    if cursor.fingerprint != expected_fingerprint || cursor.offset > MAX_CURSOR_OFFSET {
        return Err(SearchError::InvalidCursor);
    }
    Ok(cursor.offset)
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone, Utc};
    use tempfile::tempdir;

    use super::*;

    fn document(id: &str, text: &str) -> SearchDocument {
        SearchDocument {
            document_id: id.into(),
            case_id: "case-1".into(),
            data_source_id: "source-1".into(),
            file_id: Some(format!("file-{id}")),
            kind: DocumentKind::ExtractedText,
            filename: Some(format!("{id}.txt")),
            path: Some(format!("/evidence/{id}.txt")),
            extracted_text: Some(text.into()),
            browser: None,
            timestamp: Some(Utc.with_ymd_and_hms(2025, 1, 2, 3, 4, 5).unwrap()),
            revision: 1,
            provenance: BTreeMap::from([("parser".into(), "fixture".into())]),
        }
    }

    fn request(expression: SearchExpression) -> SearchRequest {
        SearchRequest {
            case_id: "case-1".into(),
            expression,
            fields: vec![],
            data_source_ids: vec![],
            kinds: vec![],
            cursor: None,
            page_size: Some(1),
            snippet_chars: Some(100),
        }
    }

    #[test]
    fn indexes_keywords_exact_phrases_and_browser_fields() {
        let temp = tempdir().unwrap();
        let index = TantivySearchIndex::open_or_create(temp.path()).unwrap();
        let mut browser = document("browser", "download record");
        browser.kind = DocumentKind::BrowserArtifact;
        browser.browser = Some(BrowserFields {
            browser_family: Some("Chromium".into()),
            browser_name: Some("Chrome".into()),
            profile: Some("Default".into()),
            artifact_type: Some("history".into()),
            url: Some("https://evidence.example/private/search".into()),
            domain: Some("evidence.example".into()),
            title: Some("Forensic Search Portal".into()),
            value: Some("blue shark".into()),
        });
        index
            .index_batch(
                &DocumentBatch {
                    case_id: "case-1".into(),
                    batch_id: "batch-1".into(),
                    source_watermark: 10,
                    documents: vec![
                        document("alpha", "the quick brown fox crossed the workstation"),
                        document("beta", "quick evidence but not the phrase"),
                        browser,
                    ],
                },
                &CancellationToken::new(),
            )
            .unwrap();

        let keyword = index
            .search(
                &request(SearchExpression::Keyword {
                    terms: vec!["workstation".into()],
                    mode: KeywordMode::All,
                }),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(keyword.total_hits, 1);
        assert_eq!(keyword.items[0].document_id, "alpha");
        assert!(!keyword.items[0].snippets.is_empty());

        let exact = index
            .search(
                &request(SearchExpression::Exact {
                    phrase: "quick brown fox".into(),
                }),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(exact.total_hits, 1);

        let mut browser_query = request(SearchExpression::Keyword {
            terms: vec!["evidence.example".into()],
            mode: KeywordMode::All,
        });
        browser_query.fields = vec![SearchField::BrowserDomain];
        let browser_page = index
            .search(&browser_query, &CancellationToken::new())
            .unwrap();
        assert_eq!(browser_page.items[0].document_id, "browser");
        assert_eq!(
            browser_page.items[0]
                .browser
                .as_ref()
                .unwrap()
                .profile
                .as_deref(),
            Some("Default")
        );
    }

    #[test]
    fn cursors_are_bounded_authenticated_and_generation_scoped() {
        let temp = tempdir().unwrap();
        let index = TantivySearchIndex::open_or_create(temp.path()).unwrap();
        index
            .index_batch(
                &DocumentBatch {
                    case_id: "case-1".into(),
                    batch_id: "b1".into(),
                    source_watermark: 1,
                    documents: vec![document("a", "needle one"), document("b", "needle two")],
                },
                &CancellationToken::new(),
            )
            .unwrap();
        let first_request = request(SearchExpression::Keyword {
            terms: vec!["needle".into()],
            mode: KeywordMode::All,
        });
        let first = index
            .search(&first_request, &CancellationToken::new())
            .unwrap();
        let cursor = first.next_cursor.clone().unwrap();
        let mut second_request = first_request.clone();
        second_request.cursor = Some(cursor.clone());
        let second = index
            .search(&second_request, &CancellationToken::new())
            .unwrap();
        assert_eq!(second.items.len(), 1);
        let mut changed_query = second_request.clone();
        changed_query.expression = SearchExpression::Exact {
            phrase: "needle".into(),
        };
        assert!(matches!(
            index.search(&changed_query, &CancellationToken::new()),
            Err(SearchError::InvalidCursor)
        ));
        index
            .index_batch(
                &DocumentBatch {
                    case_id: "case-1".into(),
                    batch_id: "b2".into(),
                    source_watermark: 2,
                    documents: vec![document("c", "needle three")],
                },
                &CancellationToken::new(),
            )
            .unwrap();
        assert!(matches!(
            index.search(&second_request, &CancellationToken::new()),
            Err(SearchError::StaleCursor { .. })
        ));
    }

    #[test]
    fn retries_are_idempotent_and_higher_watermarks_replace_documents() {
        let temp = tempdir().unwrap();
        {
            let index = TantivySearchIndex::open_or_create(temp.path()).unwrap();
            let first = DocumentBatch {
                case_id: "case-1".into(),
                batch_id: "b1".into(),
                source_watermark: 1,
                documents: vec![document("same", "old searchable value")],
            };
            let receipt = index
                .index_batch(&first, &CancellationToken::new())
                .unwrap();
            assert!(!receipt.duplicate);
            let duplicate = index
                .index_batch(&first, &CancellationToken::new())
                .unwrap();
            assert!(duplicate.duplicate);
            assert_eq!(duplicate.documents_written, 0);
            index
                .index_batch(
                    &DocumentBatch {
                        case_id: "case-1".into(),
                        batch_id: "b2".into(),
                        source_watermark: 2,
                        documents: vec![document("same", "replacement searchable value")],
                    },
                    &CancellationToken::new(),
                )
                .unwrap();
            let old = index
                .search(
                    &request(SearchExpression::Keyword {
                        terms: vec!["old".into()],
                        mode: KeywordMode::All,
                    }),
                    &CancellationToken::new(),
                )
                .unwrap();
            assert_eq!(old.total_hits, 0);
        }
        let reopened = TantivySearchIndex::open_or_create(temp.path()).unwrap();
        assert_eq!(reopened.stats().unwrap().indexed_watermark, 2);
        let replacement = reopened
            .search(
                &request(SearchExpression::Keyword {
                    terms: vec!["replacement".into()],
                    mode: KeywordMode::All,
                }),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(replacement.total_hits, 1);
    }

    #[test]
    fn cancelled_incremental_write_does_not_advance_the_index() {
        let temp = tempdir().unwrap();
        let index = TantivySearchIndex::open_or_create(temp.path()).unwrap();
        let token = CancellationToken::new();
        token.cancel();
        assert!(matches!(
            index.index_batch(
                &DocumentBatch {
                    case_id: "case-1".into(),
                    batch_id: "cancelled".into(),
                    source_watermark: 1,
                    documents: vec![document("a", "never committed")],
                },
                &token
            ),
            Err(SearchError::Cancelled)
        ));
        let stats = index.stats().unwrap();
        assert_eq!(stats.indexed_watermark, 0);
        assert_eq!(stats.document_count, 0);
    }

    #[test]
    fn rejects_unbounded_regex_and_supports_safe_token_regex() {
        let temp = tempdir().unwrap();
        let index = TantivySearchIndex::open_or_create(temp.path()).unwrap();
        index
            .index_batch(
                &DocumentBatch {
                    case_id: "case-1".into(),
                    batch_id: "b1".into(),
                    source_watermark: 1,
                    documents: vec![document("a", "malware suspicious workstation")],
                },
                &CancellationToken::new(),
            )
            .unwrap();
        assert!(matches!(
            index.search(
                &request(SearchExpression::Regex {
                    pattern: ".*".into()
                }),
                &CancellationToken::new()
            ),
            Err(SearchError::InvalidInput(_))
        ));
        let page = index
            .search(
                &request(SearchExpression::Regex {
                    pattern: "malw[a-z]+".into(),
                }),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(page.total_hits, 1);
        assert_eq!(page.query_plan.warnings.len(), 1);
    }

    #[test]
    fn rebuild_is_atomic_from_the_callers_perspective() {
        let temp = tempdir().unwrap();
        let index = TantivySearchIndex::open_or_create(temp.path()).unwrap();
        index
            .index_batch(
                &DocumentBatch {
                    case_id: "case-1".into(),
                    batch_id: "old".into(),
                    source_watermark: 1,
                    documents: vec![document("old", "legacy marker")],
                },
                &CancellationToken::new(),
            )
            .unwrap();
        let token = CancellationToken::new();
        token.cancel();
        let mut cancelled_batches = vec![Ok(DocumentBatch {
            case_id: "case-1".into(),
            batch_id: "new".into(),
            source_watermark: 2,
            documents: vec![document("new", "replacement marker")],
        })]
        .into_iter();
        assert!(matches!(
            index.rebuild(
                &RebuildPlan {
                    case_id: "case-1".into(),
                    target_watermark: 2,
                    reason: "test".into(),
                },
                &mut cancelled_batches,
                &token
            ),
            Err(SearchError::Cancelled)
        ));
        let legacy = index
            .search(
                &request(SearchExpression::Keyword {
                    terms: vec!["legacy".into()],
                    mode: KeywordMode::All,
                }),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(legacy.total_hits, 1);

        let mut batches = vec![Ok(DocumentBatch {
            case_id: "case-1".into(),
            batch_id: "new".into(),
            source_watermark: 2,
            documents: vec![document("new", "replacement marker")],
        })]
        .into_iter();
        let receipt = index
            .rebuild(
                &RebuildPlan {
                    case_id: "case-1".into(),
                    target_watermark: 2,
                    reason: "authoritative rebuild".into(),
                },
                &mut batches,
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(receipt.indexed_watermark, 2);
        let replacement = index
            .search(
                &request(SearchExpression::Keyword {
                    terms: vec!["replacement".into()],
                    mode: KeywordMode::All,
                }),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(replacement.total_hits, 1);
        assert_eq!(index.prune_obsolete_generations().unwrap(), 1);
    }

    #[test]
    fn page_size_is_hard_bounded_under_stress() {
        let temp = tempdir().unwrap();
        let index = TantivySearchIndex::open_or_create(temp.path()).unwrap();
        let documents = (0..2_500)
            .map(|number| document(&format!("d{number:04}"), "common bounded token"))
            .collect();
        index
            .index_batch(
                &DocumentBatch {
                    case_id: "case-1".into(),
                    batch_id: "stress".into(),
                    source_watermark: 1,
                    documents,
                },
                &CancellationToken::new(),
            )
            .unwrap();
        let mut query = request(SearchExpression::Keyword {
            terms: vec!["common".into()],
            mode: KeywordMode::All,
        });
        query.page_size = Some(usize::MAX);
        let page = index.search(&query, &CancellationToken::new()).unwrap();
        assert_eq!(page.page_size, crate::MAX_PAGE_SIZE);
        assert_eq!(page.items.len(), crate::MAX_PAGE_SIZE);
        assert_eq!(page.total_hits, 2_500);
        assert!(page.next_cursor.is_some());
    }
}
