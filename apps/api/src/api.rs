use std::{
    collections::{BTreeMap, HashMap, HashSet},
    convert::Infallible,
    path::PathBuf,
    time::Duration,
};

use async_stream::stream;
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, FromRequestParts, MatchedPath, Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header, uri::Authority},
    middleware::{self, Next},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, SecondsFormat, Utc};
use martyrdom_accounts::AssociationKind;
use martyrdom_registry_view::{
    CancellationToken as RegistryCancellationToken, HiveLocator, KeyPageRequest,
    OpaqueCursor as RegistryOpaqueCursor, PageQuery as RegistryPageQuery, SearchRequest,
    SearchScope, ValuePageRequest,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tower_http::{
    catch_panic::CatchPanicLayer, compression::CompressionLayer, cors::CorsLayer, trace::TraceLayer,
};
use ulid::Ulid;

use crate::{
    commands::{
        PortableImportResult, artifact_facets_command, cancel_analysis_job_command,
        create_source_command, export_portable_case_command, import_portable_case_command,
        probe_bitlocker_source_command, retry_analysis_job_command, start_analysis_command,
        update_case_command,
    },
    content::{ContentOutcome, ContentRequest, ContentSlice, read_content},
    control::now,
    error::{AppError, AppResult},
    favicon::render_favicon_preview_with_cache,
    image::image_type_for_path,
    models::{
        AnalysisJobActionResponse, AnalysisPlanRecord, AnalysisProgressAggregate,
        AnalysisProgressItem, AnalysisProgressSnapshot, AnalysisRunResponse,
        ArtifactFacetsResponse, ArtifactQuery, ArtifactSecretReveal, AuditEventRecord,
        BitlockerProbeResponse, BrowseEntry, BrowseQuery, BrowseResponse, CaseRecord,
        CreateAnalysisRun, CreateCase, CreateDataSource, DataSourceRecord, FileHierarchyQuery,
        FileQuery, FileTypeFacetItem, FileTypeFacetsResponse, FileTypeQueryLink, HealthResponse,
        JobRecord, ModuleRunRecord, ProbeBitlockerSource, ProgressCounts, ProgressValue,
        TechniquesResponse, UpdateCase, WebArtifactTree,
    },
    portability::{MAX_PACKAGE_BYTES, PACKAGE_MEDIA_TYPE},
    registry::map_registry_error,
    windows::{
        AccountAssociationQuery, AccountChildQuery, AccountCredentialQuery, AccountProjectionQuery,
    },
};

#[cfg(test)]
use crate::config::Config;

pub use crate::state::AppState;

async fn enforce_local_request(request: Request, next: Next) -> Response {
    if let Some(host) = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    {
        let allowed = host
            .parse::<Authority>()
            .ok()
            .map(|authority| {
                matches!(
                    authority.host(),
                    "127.0.0.1" | "localhost" | "::1" | "[::1]"
                )
            })
            .unwrap_or(false);
        if !allowed {
            return forbidden_local_response("request Host is not loopback");
        }
    }

    if request
        .headers()
        .get(header::HeaderName::from_static("sec-fetch-site"))
        .and_then(|value| value.to_str().ok())
        == Some("cross-site")
    {
        return forbidden_local_response("cross-site browser requests are not accepted");
    }

    if let Some(origin) = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    {
        let allowed = origin
            .parse::<axum::http::Uri>()
            .ok()
            .and_then(|uri| uri.authority().cloned())
            .map(|authority| {
                matches!(
                    authority.host(),
                    "127.0.0.1" | "localhost" | "::1" | "[::1]"
                )
            })
            .unwrap_or(false);
        if !allowed {
            return forbidden_local_response("request Origin is not loopback");
        }
    }

    next.run(request).await
}

fn forbidden_local_response(message: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({ "code": "forbidden", "error": message })),
    )
        .into_response()
}

pub fn router(state: AppState) -> Router {
    let routes = Router::new()
        .route("/health", get(health))
        .route("/filesystem/browse", get(browse_filesystem))
        .route("/techniques", get(list_techniques))
        .route(
            "/data-sources/bitlocker/probe",
            post(probe_bitlocker_source),
        )
        .route("/cases", get(list_cases).post(create_case))
        .route(
            "/cases/import",
            post(import_portable_case).layer(DefaultBodyLimit::max(MAX_PACKAGE_BYTES)),
        )
        .route(
            "/cases/{case_id}",
            get(get_case).patch(update_case).delete(delete_case),
        )
        .route(
            "/cases/{case_id}/data-sources/{source_id}",
            axum::routing::delete(delete_source),
        )
        .route("/cases/{case_id}/export", get(export_portable_case))
        .route("/cases/{case_id}/audit-events", get(list_case_audit_events))
        .route(
            "/cases/{case_id}/data-sources",
            get(list_sources).post(create_source),
        )
        .route("/cases/{case_id}/jobs", get(list_jobs))
        .route("/cases/{case_id}/analysis/progress", get(analysis_progress))
        .route("/cases/{case_id}/artifact-facets", get(artifact_facets))
        .route("/cases/{case_id}/file-types", get(file_type_facets))
        .route("/cases/{case_id}/email-clients", get(email_clients))
        .route(
            "/cases/{case_id}/data-sources/{source_id}/technique-runs",
            get(list_technique_runs),
        )
        .route(
            "/cases/{case_id}/data-sources/{source_id}/analysis-runs",
            axum::routing::post(create_analysis_run),
        )
        .route(
            "/cases/{case_id}/data-sources/{source_id}/jobs/{job_id}/cancel",
            axum::routing::post(cancel_analysis_job),
        )
        .route(
            "/cases/{case_id}/data-sources/{source_id}/jobs/{job_id}/retry",
            axum::routing::post(retry_analysis_job),
        )
        .route("/cases/{case_id}/files", get(list_files))
        .route(
            "/cases/{case_id}/data-sources/{source_id}/files/root",
            get(source_file_root),
        )
        .route(
            "/cases/{case_id}/data-sources/{source_id}/registry-hives/{file_id}",
            get(registry_hive),
        )
        .route(
            "/cases/{case_id}/data-sources/{source_id}/registry-hives/{file_id}/keys",
            get(registry_keys),
        )
        .route(
            "/cases/{case_id}/data-sources/{source_id}/registry-hives/{file_id}/values",
            get(registry_values),
        )
        .route(
            "/cases/{case_id}/data-sources/{source_id}/registry-hives/{file_id}/search",
            get(registry_search),
        )
        .route(
            "/cases/{case_id}/files/{file_id}/children",
            get(file_children),
        )
        .route(
            "/cases/{case_id}/files/{file_id}/content",
            get(file_content),
        )
        .route("/cases/{case_id}/artifacts", get(list_artifacts))
        .route(
            "/cases/{case_id}/data-sources/{source_id}/artifacts/{artifact_id}/secrets/reveal",
            post(reveal_artifact_secret),
        )
        .route("/cases/{case_id}/accounts", get(list_accounts))
        .route("/cases/{case_id}/accounts/{account_id}", get(get_account))
        .route(
            "/cases/{case_id}/accounts/{account_id}/attributes",
            get(list_account_attributes),
        )
        .route(
            "/cases/{case_id}/accounts/{account_id}/associations",
            get(list_account_associations),
        )
        .route(
            "/cases/{case_id}/accounts/{account_id}/credentials",
            get(list_account_credentials),
        )
        .route(
            "/cases/{case_id}/accounts/{account_id}/credentials/{credential_id}/reveal",
            post(get_account_credential),
        )
        .route(
            "/cases/{case_id}/data-sources/{source_id}/summary",
            get(source_summary),
        )
        .route(
            "/cases/{case_id}/artifacts/{artifact_id}/favicon",
            get(favicon_preview),
        )
        .route(
            "/cases/{case_id}/web-artifacts/tree",
            get(web_artifact_tree),
        )
        .route("/cases/{case_id}/events", get(case_events))
        .route("/cases/{case_id}/analysis/events", get(case_events))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            deletion_fence,
        ));

    let cors = CorsLayer::new()
        .allow_origin([
            HeaderValue::from_static("http://127.0.0.1:5173"),
            HeaderValue::from_static("http://localhost:5173"),
        ])
        .allow_methods([Method::GET, Method::POST, Method::PATCH, Method::DELETE])
        .allow_headers([
            header::CONTENT_TYPE,
            header::RANGE,
            header::HeaderName::from_static("last-event-id"),
            header::IF_NONE_MATCH,
        ])
        .expose_headers([
            header::ETAG,
            header::CONTENT_DISPOSITION,
            header::CONTENT_LENGTH,
        ]);

    Router::new()
        .merge(routes.clone())
        .nest("/api", routes)
        .layer(CatchPanicLayer::new())
        .layer(CompressionLayer::new())
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .layer(middleware::from_fn(enforce_local_request))
        .with_state(state)
}

/// Admission mutations serialize with deletion. Runtime workers retain their
/// own scoped leases after this request finishes; reads that materialize owned
/// caches also retain a lease until their handler completes.
async fn deletion_fence(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let result=async {
        let(mut parts,body)=request.into_parts();
        let params=Path::<HashMap<String,String>>::from_request_parts(&mut parts,&state).await.ok().map(|Path(p)|p).unwrap_or_default();
        let query=Query::<HashMap<String,String>>::from_request_parts(&mut parts,&state).await.ok().map(|Query(p)|p).unwrap_or_default();
        let matched=parts.extensions.get::<MatchedPath>().map(|p|p.as_str()).unwrap_or("");
        let route=matched.strip_prefix("/api").unwrap_or(matched).to_owned();
        let method=parts.method.clone();
        if method==Method::DELETE&&parts.uri.query().is_some_and(|q|!q.is_empty()){return Err(AppError::BadRequest("deletion accepts no force or query options".into()));}
        let mutation=method!=Method::GET&&method!=Method::HEAD&&method!=Method::OPTIONS&&method!=Method::DELETE;
        // Read untrusted bodies before admission, with a hard streaming bound and
        // deadline. Never timeout an admitted multi-store operation mid-flight.
        let body=if mutation {Body::from(buffer_admission_body(body,if route=="/cases/import" {MAX_PACKAGE_BYTES}else{2*1024*1024},std::time::Duration::from_secs(30)).await?)}else{body};
        let admission=if mutation{Some(state.deletion.admission.clone().lock_owned().await)}else{None};
        let mut lease=None;
        if let Some(case)=params.get("case_id") {
            let source=params.get("source_id").or_else(||query.get("data_source_id"));
            let metadata=(method==Method::GET||method==Method::HEAD)&&(matches!(route.as_str(),"/cases/{case_id}"|"/cases/{case_id}/data-sources"|"/cases/{case_id}/jobs")||route.ends_with("/technique-runs"));
            if method!=Method::DELETE&&!metadata {
                let service=state.deletion.clone();let c=case.clone();let s=source.cloned();
                if blocking(move||service.pending(&c,s.as_deref())).await?{return Err(AppError::Conflict("deletion cleanup remains pending; retry the same DELETE after resolving the cause".into()));}
            }
            if (method==Method::GET||method==Method::HEAD)&&(route.contains("/registry-hives/")||route.ends_with("/content")||route.ends_with("/favicon")) {lease=Some(state.deletion.activity.track(case,source.map(String::as_str))?);}
        }
        // Dropping the HTTP caller only detaches this task: the admitted handler
        // and all of its blocking/multi-store continuations retain BOTH guards.
        // Materialized responses are eager (Bytes/Json), not lazy file streams.
        tokio::spawn(async move {
            let _admission=admission;
            let _lease=lease;
            next.run(Request::from_parts(parts,body)).await
        }).await.map_err(|error|AppError::Task(error.to_string()))
    }.await;
    match result {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}
async fn buffer_admission_body(
    body: Body,
    limit: usize,
    deadline: std::time::Duration,
) -> AppResult<Bytes> {
    tokio::time::timeout(deadline, axum::body::to_bytes(body, limit))
        .await
        .map_err(|_| AppError::BadRequest("request body read deadline exceeded".into()))?
        .map_err(|_| {
            AppError::PayloadTooLarge(
                "request body exceeds admission limit or could not be read".into(),
            )
        })
}
async fn delete_case(
    State(state): State<AppState>,
    Path(case): Path<String>,
    body: Bytes,
) -> AppResult<StatusCode> {
    if !body.is_empty() {
        return Err(AppError::BadRequest(
            "deletion accepts no request body".into(),
        ));
    }
    let source_ids = {
        let control = state.control.clone();
        let case_id = case.clone();
        blocking(move || control.list_sources(&case_id))
            .await?
            .into_iter()
            .map(|source| source.id)
            .collect::<Vec<_>>()
    };
    state
        .deletion
        .clone()
        .delete(
            crate::deletion::DeleteScope::case(case),
            state.events.clone(),
        )
        .await?;
    for source_id in source_ids {
        crate::bitlocker::remove_lease(&source_id);
    }
    Ok(StatusCode::NO_CONTENT)
}
async fn delete_source(
    State(state): State<AppState>,
    Path((case, source)): Path<(String, String)>,
    body: Bytes,
) -> AppResult<StatusCode> {
    if !body.is_empty() {
        return Err(AppError::BadRequest(
            "deletion accepts no request body".into(),
        ));
    }
    state
        .deletion
        .clone()
        .delete(
            crate::deletion::DeleteScope::source(case, source.clone()),
            state.events.clone(),
        )
        .await?;
    crate::bitlocker::remove_lease(&source);
    Ok(StatusCode::NO_CONTENT)
}

async fn health(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".into(),
        service: "martyrdom-api".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        analytics: state.analytics.engine_name().into(),
        capabilities: crate::models::HealthCapabilities {
            delete_cases: state.deletion.capable(),
            delete_data_sources: state.deletion.capable(),
        },
    })
}

async fn list_techniques(State(state): State<AppState>) -> Json<TechniquesResponse> {
    Json(TechniquesResponse {
        techniques: state.techniques.summaries(),
    })
}

async fn list_cases(State(state): State<AppState>) -> AppResult<Json<Vec<CaseRecord>>> {
    Ok(Json(blocking(move || state.control.list_cases()).await?))
}

async fn export_portable_case(
    State(state): State<AppState>,
    Path(case_id): Path<String>,
) -> AppResult<Response> {
    let requested_case = case_id.clone();
    let bytes = blocking(move || export_portable_case_command(&state, &requested_case)).await?;
    let filename = format!("martyrdom-case-{case_id}.martyrdom-case");
    let disposition = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
        .map_err(|_| AppError::Internal("could not construct export filename".into()))?;
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = StatusCode::OK;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(PACKAGE_MEDIA_TYPE),
    );
    response
        .headers_mut()
        .insert(header::CONTENT_DISPOSITION, disposition);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

async fn import_portable_case(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> AppResult<(StatusCode, Json<PortableImportResult>)> {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim);
    if !matches!(
        content_type,
        Some("application/json") | Some(PACKAGE_MEDIA_TYPE)
    ) {
        return Err(AppError::BadRequest(format!(
            "Content-Type must be application/json or {PACKAGE_MEDIA_TYPE}"
        )));
    }
    // deletion_fence has buffered the bounded body before acquiring admission
    // and retains its guard until this entire multi-store command finishes.
    let result = blocking(move || import_portable_case_command(&state, &body)).await?;
    Ok((StatusCode::CREATED, Json(result)))
}

async fn get_case(
    State(state): State<AppState>,
    Path(case_id): Path<String>,
) -> AppResult<Json<CaseRecord>> {
    let found = blocking(move || state.control.get_case(&case_id)).await?;
    found
        .map(Json)
        .ok_or_else(|| AppError::NotFound("case".into()))
}

async fn update_case(
    State(state): State<AppState>,
    Path(case_id): Path<String>,
    Json(input): Json<UpdateCase>,
) -> AppResult<Json<CaseRecord>> {
    // The deletion fence owns admission through this entire blocking command.
    Ok(Json(
        blocking(move || update_case_command(&state, &case_id, input)).await?,
    ))
}

#[derive(Debug, Deserialize)]
struct AuditEventQuery {
    limit: Option<usize>,
}

async fn list_case_audit_events(
    State(state): State<AppState>,
    Path(case_id): Path<String>,
    Query(query): Query<AuditEventQuery>,
) -> AppResult<Json<Vec<AuditEventRecord>>> {
    ensure_case(&state, &case_id).await?;
    let limit = query.limit.unwrap_or(100);
    let control = state.control.clone();
    Ok(Json(
        blocking(move || control.list_audit_events(&case_id, limit)).await?,
    ))
}

async fn create_case(
    State(state): State<AppState>,
    Json(input): Json<CreateCase>,
) -> AppResult<(StatusCode, Json<CaseRecord>)> {
    let name = input.name.trim();
    if name.is_empty() || name.chars().count() > 160 {
        return Err(AppError::BadRequest(
            "case name must contain 1-160 characters".into(),
        ));
    }
    let timestamp = now();
    let record = CaseRecord {
        id: Ulid::new().to_string(),
        name: name.into(),
        number: input.number.trim().into(),
        examiner: input.examiner.trim().into(),
        description: input.description,
        created_at: timestamp.clone(),
        updated_at: timestamp,
        status: "open".into(),
        data_source_count: 0,
    };
    let stored = record.clone();
    let control = state.control.clone();
    blocking(move || control.create_case(&stored)).await?;
    if let Err(error) = state.events.publish(
        &record.id,
        "case.notice",
        &json!({ "level": "info", "message": "Case created" }),
    ) {
        tracing::warn!(case_id = %record.id, error = %error, "case was created but its live notice could not be journaled");
    }
    Ok((StatusCode::CREATED, Json(record)))
}

async fn probe_bitlocker_source(
    State(state): State<AppState>,
    Json(input): Json<ProbeBitlockerSource>,
) -> AppResult<Json<BitlockerProbeResponse>> {
    Ok(Json(
        blocking(move || probe_bitlocker_source_command(&state, input)).await?,
    ))
}

async fn list_sources(
    State(state): State<AppState>,
    Path(case_id): Path<String>,
) -> AppResult<Json<Vec<DataSourceRecord>>> {
    ensure_case(&state, &case_id).await?;
    Ok(Json(
        blocking(move || state.control.list_sources(&case_id)).await?,
    ))
}

async fn create_source(
    State(state): State<AppState>,
    Path(case_id): Path<String>,
    Json(input): Json<CreateDataSource>,
) -> AppResult<(StatusCode, Json<DataSourceRecord>)> {
    let source = blocking(move || create_source_command(&state, &case_id, input)).await?;
    Ok((StatusCode::ACCEPTED, Json(source)))
}

async fn create_analysis_run(
    State(state): State<AppState>,
    Path((case_id, source_id)): Path<(String, String)>,
    Json(input): Json<CreateAnalysisRun>,
) -> AppResult<(StatusCode, Json<AnalysisRunResponse>)> {
    let response =
        blocking(move || start_analysis_command(&state, &case_id, &source_id, input)).await?;
    Ok((StatusCode::ACCEPTED, Json(response)))
}

async fn cancel_analysis_job(
    State(state): State<AppState>,
    Path((case_id, source_id, job_id)): Path<(String, String, String)>,
) -> AppResult<(StatusCode, Json<AnalysisJobActionResponse>)> {
    let response =
        blocking(move || cancel_analysis_job_command(&state, &case_id, &source_id, &job_id))
            .await?;
    let status = if matches!(
        response.job.status.as_str(),
        "complete" | "failed" | "skipped" | "cancelled"
    ) {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    Ok((status, Json(response)))
}

async fn retry_analysis_job(
    State(state): State<AppState>,
    Path((case_id, source_id, job_id)): Path<(String, String, String)>,
) -> AppResult<(StatusCode, Json<AnalysisRunResponse>)> {
    let response =
        blocking(move || retry_analysis_job_command(&state, &case_id, &source_id, &job_id)).await?;
    Ok((StatusCode::ACCEPTED, Json(response)))
}

async fn browse_filesystem(Query(query): Query<BrowseQuery>) -> AppResult<Json<BrowseResponse>> {
    Ok(Json(
        blocking(move || browse_local_filesystem(query)).await?,
    ))
}

fn browse_local_filesystem(query: BrowseQuery) -> AppResult<BrowseResponse> {
    const MAX_ENTRIES: usize = 2_000;
    const MAX_SCANNED: usize = 20_000;

    let mode = query.mode.as_deref().unwrap_or("directory");
    if !matches!(mode, "directory" | "disk-image") {
        return Err(AppError::BadRequest(
            "browse mode must be 'directory' or 'disk-image'".into(),
        ));
    }
    let requested = query
        .path
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(default_browse_path);
    let metadata = std::fs::symlink_metadata(&requested)
        .map_err(|error| AppError::BadRequest(format!("browse path is not accessible: {error}")))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(AppError::BadRequest(
            "browse path must be a real directory".into(),
        ));
    }
    let current = requested.canonicalize()?;
    let mut entries = Vec::new();
    let mut truncated = false;

    for (index, entry) in std::fs::read_dir(&current)?.enumerate() {
        if index >= MAX_SCANNED {
            truncated = true;
            break;
        }
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() {
            continue;
        }
        let is_directory = metadata.is_dir();
        let image_type = (!is_directory)
            .then(|| image_type_for_path(&path).map(str::to_owned))
            .flatten();
        if !is_directory && (mode == "directory" || image_type.is_none() || !metadata.is_file()) {
            continue;
        }
        entries.push(BrowseEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            path: path.display().to_string(),
            kind: if is_directory { "directory" } else { "file" }.into(),
            size: (!is_directory).then_some(metadata.len()),
            modified_at: metadata.modified().ok().map(|value| {
                DateTime::<Utc>::from(value).to_rfc3339_opts(SecondsFormat::Millis, true)
            }),
            image_type,
        });
    }
    entries.sort_by(|left, right| {
        left.kind
            .cmp(&right.kind)
            .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
            .then_with(|| left.name.cmp(&right.name))
    });
    if entries.len() > MAX_ENTRIES {
        entries.truncate(MAX_ENTRIES);
        truncated = true;
    }
    let parent_path = current
        .parent()
        .filter(|parent| *parent != current)
        .map(|parent| parent.display().to_string());
    Ok(BrowseResponse {
        current_path: current.display().to_string(),
        parent_path,
        entries,
        truncated,
    })
}

fn default_browse_path() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

async fn list_technique_runs(
    State(state): State<AppState>,
    Path((case_id, source_id)): Path<(String, String)>,
) -> AppResult<Json<Vec<ModuleRunRecord>>> {
    ensure_case(&state, &case_id).await?;
    let control = state.control.clone();
    Ok(Json(
        blocking(move || control.list_module_runs(&case_id, &source_id)).await?,
    ))
}

async fn list_jobs(
    State(state): State<AppState>,
    Path(case_id): Path<String>,
) -> AppResult<Json<Vec<JobRecord>>> {
    ensure_case(&state, &case_id).await?;
    Ok(Json(
        blocking(move || state.control.list_jobs(&case_id)).await?,
    ))
}

#[derive(Debug, Default, Deserialize)]
struct SourceScopeQuery {
    #[serde(alias = "dataSourceId")]
    data_source_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct FileTypeFacetsQuery {
    #[serde(alias = "dataSourceId")]
    data_source_id: Option<String>,
    cursor: Option<String>,
    limit: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct FileTypeCursor {
    version: u8,
    case_id: String,
    data_source_id: Option<String>,
    watermark: String,
    offset: usize,
}

async fn analysis_progress(
    State(state): State<AppState>,
    Path(case_id): Path<String>,
    Query(query): Query<SourceScopeQuery>,
) -> AppResult<Json<AnalysisProgressSnapshot>> {
    ensure_case(&state, &case_id).await?;
    let source_filter = normalize_optional_query(query.data_source_id);
    let control = state.control.clone();
    let load_case = case_id.clone();
    let load_filter = source_filter.clone();
    let (sources, jobs, runs, plans, watermark) = blocking(move || {
        let mut sources = control.list_sources(&load_case)?;
        if let Some(source_id) = load_filter.as_deref() {
            if !sources.iter().any(|source| source.id == source_id) {
                return Err(AppError::NotFound("data source".into()));
            }
            sources.retain(|source| source.id == source_id);
        }
        let jobs = control.list_progress_jobs(&load_case, load_filter.as_deref(), 5_000)?;
        let runs = control.list_case_module_runs(&load_case, load_filter.as_deref(), 5_000)?;
        let plans = control.list_analysis_plans(&load_case, load_filter.as_deref())?;
        let watermark = control.event_watermark(&load_case)?;
        Ok((sources, jobs, runs, plans, watermark))
    })
    .await?;
    let technique_names = state
        .techniques
        .summaries()
        .into_iter()
        .map(|technique| (technique.id, technique.name))
        .collect::<HashMap<_, _>>();
    let active_analysis_jobs = plans
        .iter()
        .filter(|plan| state.ingest.is_analysis_cancellable(&plan.job_id))
        .map(|plan| plan.job_id.clone())
        .collect::<HashSet<_>>();
    Ok(Json(build_progress_snapshot(
        &case_id,
        sources,
        jobs,
        runs,
        plans,
        active_analysis_jobs,
        watermark,
        &technique_names,
    )))
}

async fn artifact_facets(
    State(state): State<AppState>,
    Path(case_id): Path<String>,
    Query(query): Query<SourceScopeQuery>,
) -> AppResult<Json<ArtifactFacetsResponse>> {
    let source_id = normalize_optional_query(query.data_source_id);
    let facets =
        blocking(move || artifact_facets_command(&state, &case_id, source_id.as_deref())).await?;
    Ok(Json(facets))
}

async fn file_type_facets(
    State(state): State<AppState>,
    Path(case_id): Path<String>,
    Query(query): Query<FileTypeFacetsQuery>,
) -> AppResult<Json<FileTypeFacetsResponse>> {
    ensure_case(&state, &case_id).await?;
    let source_id = normalize_optional_query(query.data_source_id);
    validate_source_filter(&state, &case_id, source_id.as_deref()).await?;
    let analytics = state.analytics.clone();
    let count_case = case_id.clone();
    let count_source = source_id.clone();
    let (counts, watermark) = blocking(move || {
        Ok((
            analytics.detected_file_type_counts(&count_case, count_source.as_deref())?,
            analytics.watermark(),
        ))
    })
    .await?;
    let mut families = BTreeMap::<String, (u64, u64)>::new();
    let mut exact_items = Vec::new();
    let mut total_files = 0_u64;
    for count in counts {
        let family = count
            .mime_type
            .split_once('/')
            .map(|(family, _)| family)
            .unwrap_or("other")
            .to_ascii_lowercase();
        let size = count.size_bytes.unwrap_or(0);
        let family_count = families.entry(family.clone()).or_default();
        family_count.0 = family_count.0.saturating_add(count.count);
        family_count.1 = family_count.1.saturating_add(size);
        total_files = total_files.saturating_add(count.count);
        exact_items.push(FileTypeFacetItem {
            id: format!("mime:{}", count.mime_type),
            family: family.clone(),
            label: count.mime_type.clone(),
            mime_type: Some(count.mime_type.clone()),
            count: count.count.to_string(),
            size_bytes: count.size_bytes.map(|value| value.to_string()),
            query: FileTypeQueryLink {
                family,
                mime_type: Some(count.mime_type),
            },
        });
    }
    let mut items = Vec::with_capacity(families.len() + exact_items.len());
    for (family, (count, size)) in families {
        items.push(FileTypeFacetItem {
            id: format!("family:{family}"),
            family: family.clone(),
            label: mime_family_label(&family),
            mime_type: None,
            count: count.to_string(),
            size_bytes: Some(size.to_string()),
            query: FileTypeQueryLink {
                family,
                mime_type: None,
            },
        });
    }
    exact_items.sort_by(|left, right| {
        left.family
            .cmp(&right.family)
            .then_with(|| left.mime_type.cmp(&right.mime_type))
    });
    items.extend(exact_items);
    items.sort_by(|left, right| {
        left.family
            .cmp(&right.family)
            .then_with(|| left.mime_type.is_some().cmp(&right.mime_type.is_some()))
            .then_with(|| left.mime_type.cmp(&right.mime_type))
    });
    let total_items = items.len();
    let expected_cursor = FileTypeCursor {
        version: 1,
        case_id: case_id.clone(),
        data_source_id: source_id.clone(),
        watermark: watermark.to_string(),
        offset: 0,
    };
    let offset = query
        .cursor
        .as_deref()
        .map(|cursor| decode_file_type_cursor(cursor, &expected_cursor))
        .transpose()?
        .unwrap_or(0);
    if offset > total_items {
        return Err(AppError::BadRequest("invalid file type cursor".into()));
    }
    let limit = usize::from(query.limit.unwrap_or(100).clamp(1, 500));
    let end = offset.saturating_add(limit).min(total_items);
    let page = items[offset..end].to_vec();
    let next_cursor = (end < total_items)
        .then(|| {
            encode_file_type_cursor(&FileTypeCursor {
                offset: end,
                ..expected_cursor
            })
        })
        .transpose()?;
    Ok(Json(FileTypeFacetsResponse {
        schema_version: "1".into(),
        watermark: watermark.to_string(),
        items: page,
        next_cursor,
        total_items: total_items.to_string(),
        total_files: total_files.to_string(),
    }))
}

async fn email_clients(
    State(state): State<AppState>,
    Path(case_id): Path<String>,
    Query(query): Query<SourceScopeQuery>,
) -> AppResult<impl IntoResponse> {
    ensure_case(&state, &case_id).await?;
    let source_id = normalize_optional_query(query.data_source_id);
    validate_source_filter(&state, &case_id, source_id.as_deref()).await?;
    let analytics = state.analytics.clone();
    Ok(Json(
        blocking(move || analytics.email_client_tree(&case_id, source_id.as_deref())).await?,
    ))
}

const MAX_PROGRESS_ITEMS: usize = 500;

fn build_progress_snapshot(
    _case_id: &str,
    mut sources: Vec<DataSourceRecord>,
    mut jobs: Vec<JobRecord>,
    mut runs: Vec<ModuleRunRecord>,
    plans: Vec<AnalysisPlanRecord>,
    active_analysis_jobs: HashSet<String>,
    watermark: u64,
    technique_names: &HashMap<String, String>,
) -> AnalysisProgressSnapshot {
    jobs.sort_by(|left, right| {
        left.created_at
            .cmp(&right.created_at)
            .then_with(|| left.id.cmp(&right.id))
    });
    runs.sort_by(|left, right| {
        left.created_at
            .cmp(&right.created_at)
            .then_with(|| left.id.cmp(&right.id))
    });
    let plans_by_job = plans
        .into_iter()
        .map(|plan| (plan.job_id.clone(), plan))
        .collect::<HashMap<_, _>>();
    let jobs_by_id = jobs
        .iter()
        .map(|job| (job.id.clone(), job))
        .collect::<HashMap<_, _>>();
    let queued_positions = jobs
        .iter()
        .filter(|job| normalize_progress_state(&job.status) == "queued")
        .enumerate()
        .map(|(index, job)| (job.id.clone(), (index + 1).to_string()))
        .collect::<HashMap<_, _>>();

    let mut counts = ProgressCounter::default();
    let mut aggregate_current = 0_u64;
    let mut aggregate_total = 0_u64;
    let mut aggregate_determinate = true;
    let mut started_at: Option<String> = None;
    let mut updated_at = now();
    let mut finished_at: Option<String> = None;
    for job in &jobs {
        let state = normalize_progress_state(&job.status);
        counts.record(state);
        aggregate_current = aggregate_current.saturating_add(job.processed);
        match job.total {
            Some(total) => aggregate_total = aggregate_total.saturating_add(total),
            None if matches!(state, "queued" | "running") => aggregate_determinate = false,
            None => {}
        }
        update_min_timestamp(&mut started_at, job.started_at.as_deref());
        update_max_timestamp(
            &mut updated_at,
            job.completed_at
                .as_deref()
                .or(job.started_at.as_deref())
                .unwrap_or(&job.created_at),
        );
        update_max_optional_timestamp(&mut finished_at, job.completed_at.as_deref());
    }
    for source in &sources {
        update_max_timestamp(&mut updated_at, &source.updated_at);
    }

    let aggregate_state = counts.aggregate_state().to_owned();
    let active = counts.queued > 0 || counts.running > 0;
    if active {
        finished_at = None;
    }

    sources.sort_by(|left, right| {
        progress_state_rank(normalize_source_progress_state(&left.status))
            .cmp(&progress_state_rank(normalize_source_progress_state(
                &right.status,
            )))
            .then_with(|| left.created_at.cmp(&right.created_at))
            .then_with(|| left.id.cmp(&right.id))
    });
    let mut runs_by_job = HashMap::<String, Vec<ModuleRunRecord>>::new();
    for run in runs.drain(..) {
        runs_by_job.entry(run.job_id.clone()).or_default().push(run);
    }
    let mut root_jobs_by_source = HashMap::<String, Vec<JobRecord>>::new();
    let mut child_jobs_by_parent = HashMap::<String, Vec<JobRecord>>::new();
    for job in jobs.iter().cloned() {
        if let Some(parent) = job.parent_job_id.as_ref() {
            child_jobs_by_parent
                .entry(parent.clone())
                .or_default()
                .push(job);
        } else {
            root_jobs_by_source
                .entry(job.data_source_id.clone())
                .or_default()
                .push(job);
        }
    }

    let estimated_items = sources
        .len()
        .saturating_add(jobs.len())
        .saturating_add(runs_by_job.values().map(Vec::len).sum::<usize>());
    let mut items = Vec::with_capacity(estimated_items.min(MAX_PROGRESS_ITEMS));
    for source in sources {
        if items.len() >= MAX_PROGRESS_ITEMS {
            break;
        }
        let source_item_id = format!("source:{}", source.id);
        items.push(AnalysisProgressItem {
            id: source_item_id.clone(),
            parent_id: None,
            kind: "data-source".into(),
            label: source.name.clone(),
            detail: Some(source.kind.clone()),
            order: String::new(),
            queue_position: None,
            state: normalize_source_progress_state(&source.status).into(),
            progress: ProgressValue {
                current: source.file_count.to_string(),
                total: None,
            },
            phase: Some(source.status.clone()),
            message: source.error.clone(),
            created_at: source.created_at.clone(),
            started_at: None,
            finished_at: matches!(
                normalize_source_progress_state(&source.status),
                "complete" | "failed" | "cancelled"
            )
            .then_some(source.updated_at.clone()),
            cancellable: false,
            retryable: false,
        });
        let mut roots = root_jobs_by_source.remove(&source.id).unwrap_or_default();
        roots.sort_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then_with(|| left.id.cmp(&right.id))
        });
        for root in roots {
            if !append_job_progress_tree(
                &mut items,
                &root,
                &source_item_id,
                &mut child_jobs_by_parent,
                &mut runs_by_job,
                &queued_positions,
                technique_names,
                &jobs_by_id,
                &plans_by_job,
                &active_analysis_jobs,
            ) {
                break;
            }
        }
    }
    for (index, item) in items.iter_mut().enumerate() {
        item.order = index.to_string();
    }

    AnalysisProgressSnapshot {
        schema_version: "1".into(),
        watermark: watermark.to_string(),
        display: if items.is_empty() {
            "hidden".into()
        } else if active {
            "active".into()
        } else {
            "summary".into()
        },
        connection: "live".into(),
        connection_message: (estimated_items > MAX_PROGRESS_ITEMS).then(|| {
            format!(
                "Progress snapshot is limited to the first {MAX_PROGRESS_ITEMS} parent-qualified items"
            )
        }),
        aggregate: AnalysisProgressAggregate {
            state: aggregate_state,
            progress: ProgressValue {
                current: aggregate_current.to_string(),
                total: aggregate_determinate.then(|| aggregate_total.to_string()),
            },
            counts: counts.into_model(),
            started_at,
            updated_at,
            finished_at,
        },
        items,
    }
}

#[allow(clippy::too_many_arguments)]
fn append_job_progress_tree(
    items: &mut Vec<AnalysisProgressItem>,
    job: &JobRecord,
    parent_id: &str,
    children: &mut HashMap<String, Vec<JobRecord>>,
    runs_by_job: &mut HashMap<String, Vec<ModuleRunRecord>>,
    queue_positions: &HashMap<String, String>,
    technique_names: &HashMap<String, String>,
    jobs_by_id: &HashMap<String, &JobRecord>,
    plans_by_job: &HashMap<String, AnalysisPlanRecord>,
    active_analysis_jobs: &HashSet<String>,
) -> bool {
    if items.len() >= MAX_PROGRESS_ITEMS {
        return false;
    }
    let job_item_id = format!("job:{}", job.id);
    let label = job
        .technique_id
        .as_deref()
        .and_then(|id| technique_names.get(id))
        .cloned()
        .or_else(|| job.technique_id.clone())
        .unwrap_or_else(|| "Data source ingest".into());
    let state = normalize_progress_state(&job.status);
    items.push(AnalysisProgressItem {
        id: job_item_id.clone(),
        parent_id: Some(parent_id.into()),
        kind: "job".into(),
        label,
        detail: job.technique_version.clone(),
        order: String::new(),
        queue_position: queue_positions.get(&job.id).cloned(),
        state: state.into(),
        progress: ProgressValue {
            current: job.processed.to_string(),
            total: job.total.map(|total| total.to_string()),
        },
        phase: (!job.phase.is_empty()).then(|| job.phase.clone()),
        message: (!job.message.is_empty())
            .then(|| job.message.clone())
            .or_else(|| job.error.clone()),
        created_at: job.created_at.clone(),
        started_at: job.started_at.clone(),
        finished_at: job.completed_at.clone(),
        cancellable: job.parent_job_id.is_none()
            && active_analysis_jobs.contains(&job.id)
            && matches!(state, "queued" | "running"),
        retryable: matches!(state, "failed" | "skipped" | "cancelled")
            && job
                .parent_job_id
                .as_deref()
                .or(Some(job.id.as_str()))
                .and_then(|parent| plans_by_job.get(parent))
                .is_some_and(|plan| plan.replayable),
    });

    if let Some(mut runs) = runs_by_job.remove(&job.id) {
        runs.sort_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then_with(|| left.id.cmp(&right.id))
        });
        for run in runs {
            if items.len() >= MAX_PROGRESS_ITEMS {
                return false;
            }
            let linked_job = jobs_by_id.get(&run.job_id).copied().unwrap_or(job);
            let state = normalize_progress_state(&run.status);
            items.push(AnalysisProgressItem {
                id: format!("run:{}", run.id),
                parent_id: Some(job_item_id.clone()),
                kind: "technique-run".into(),
                label: technique_names
                    .get(&run.technique_id)
                    .cloned()
                    .unwrap_or_else(|| run.technique_id.clone()),
                detail: Some(run.technique_version.clone()),
                order: String::new(),
                queue_position: queue_positions.get(&run.job_id).cloned(),
                state: state.into(),
                progress: ProgressValue {
                    current: run.processed.to_string(),
                    total: linked_job.total.map(|total| total.to_string()),
                },
                phase: (!linked_job.phase.is_empty()).then(|| linked_job.phase.clone()),
                message: (!run.message.is_empty())
                    .then(|| run.message.clone())
                    .or_else(|| run.error.clone()),
                created_at: run.created_at.clone(),
                started_at: run.started_at.clone(),
                finished_at: run.completed_at.clone(),
                cancellable: false,
                retryable: false,
            });
        }
    }

    if let Some(mut child_jobs) = children.remove(&job.id) {
        child_jobs.sort_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then_with(|| left.id.cmp(&right.id))
        });
        for child in child_jobs {
            if !append_job_progress_tree(
                items,
                &child,
                &job_item_id,
                children,
                runs_by_job,
                queue_positions,
                technique_names,
                jobs_by_id,
                plans_by_job,
                active_analysis_jobs,
            ) {
                return false;
            }
        }
    }
    true
}

#[derive(Debug, Default)]
struct ProgressCounter {
    queued: u64,
    running: u64,
    complete: u64,
    skipped: u64,
    failed: u64,
    cancelled: u64,
}

impl ProgressCounter {
    fn record(&mut self, state: &str) {
        match state {
            "queued" => self.queued = self.queued.saturating_add(1),
            "running" => self.running = self.running.saturating_add(1),
            "complete" => self.complete = self.complete.saturating_add(1),
            "skipped" => self.skipped = self.skipped.saturating_add(1),
            "failed" => self.failed = self.failed.saturating_add(1),
            "cancelled" => self.cancelled = self.cancelled.saturating_add(1),
            _ => self.failed = self.failed.saturating_add(1),
        }
    }

    fn aggregate_state(&self) -> &'static str {
        if self.running > 0 {
            "running"
        } else if self.queued > 0 {
            "queued"
        } else if self.failed > 0 {
            "failed"
        } else if self.cancelled > 0 {
            "cancelled"
        } else if self.complete > 0 {
            "complete"
        } else {
            "skipped"
        }
    }

    fn into_model(self) -> ProgressCounts {
        ProgressCounts {
            queued: self.queued.to_string(),
            running: self.running.to_string(),
            complete: self.complete.to_string(),
            skipped: self.skipped.to_string(),
            failed: self.failed.to_string(),
            cancelled: self.cancelled.to_string(),
        }
    }
}

fn normalize_progress_state(status: &str) -> &'static str {
    match status {
        "queued" | "pending" => "queued",
        "running" | "analyzing" | "ingesting" => "running",
        "complete" | "completed" | "ready" => "complete",
        "skipped" => "skipped",
        "cancelled" | "canceled" => "cancelled",
        "failed" | "error" => "failed",
        _ => "failed",
    }
}

fn normalize_source_progress_state(status: &str) -> &'static str {
    normalize_progress_state(status)
}

fn progress_state_rank(state: &str) -> u8 {
    match state {
        "running" => 0,
        "queued" => 1,
        "failed" => 2,
        "cancelled" => 3,
        "skipped" => 4,
        _ => 5,
    }
}

fn update_min_timestamp(target: &mut Option<String>, value: Option<&str>) {
    let Some(value) = value else { return };
    if target.as_deref().is_none_or(|current| value < current) {
        *target = Some(value.to_owned());
    }
}

fn update_max_timestamp(target: &mut String, value: &str) {
    if value > target.as_str() {
        *target = value.to_owned();
    }
}

fn update_max_optional_timestamp(target: &mut Option<String>, value: Option<&str>) {
    let Some(value) = value else { return };
    if target.as_deref().is_none_or(|current| value > current) {
        *target = Some(value.to_owned());
    }
}

fn mime_family_label(family: &str) -> String {
    match family {
        "application" => "Applications",
        "audio" => "Audio",
        "font" => "Fonts",
        "image" => "Images",
        "message" => "Messages",
        "model" => "Models",
        "multipart" => "Multipart",
        "text" => "Text",
        "video" => "Video",
        _ => "Other",
    }
    .into()
}

fn encode_file_type_cursor(cursor: &FileTypeCursor) -> AppResult<String> {
    Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(cursor)?))
}

fn decode_file_type_cursor(encoded: &str, scope: &FileTypeCursor) -> AppResult<usize> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| AppError::BadRequest("invalid file type cursor".into()))?;
    let cursor: FileTypeCursor = serde_json::from_slice(&bytes)
        .map_err(|_| AppError::BadRequest("invalid file type cursor".into()))?;
    if cursor.version != scope.version
        || cursor.case_id != scope.case_id
        || cursor.data_source_id != scope.data_source_id
        || cursor.watermark != scope.watermark
    {
        return Err(AppError::BadRequest(
            "file type cursor belongs to another snapshot or query".into(),
        ));
    }
    Ok(cursor.offset)
}

async fn validate_source_filter(
    state: &AppState,
    case_id: &str,
    source_id: Option<&str>,
) -> AppResult<()> {
    let Some(source_id) = source_id else {
        return Ok(());
    };
    let control = state.control.clone();
    let case_id = case_id.to_owned();
    let source_id = source_id.to_owned();
    if blocking(move || control.get_source(&case_id, &source_id))
        .await?
        .is_none()
    {
        return Err(AppError::NotFound("data source".into()));
    }
    Ok(())
}

async fn list_files(
    State(state): State<AppState>,
    Path(case_id): Path<String>,
    Query(query): Query<FileQuery>,
) -> AppResult<impl IntoResponse> {
    ensure_case(&state, &case_id).await?;
    let analytics = state.analytics.clone();
    Ok(Json(
        blocking(move || analytics.list_files(&case_id, &query)).await?,
    ))
}

async fn source_file_root(
    State(state): State<AppState>,
    Path((case_id, source_id)): Path<(String, String)>,
    Query(query): Query<FileHierarchyQuery>,
) -> AppResult<impl IntoResponse> {
    ensure_case(&state, &case_id).await?;
    let control = state.control.clone();
    let lookup_case_id = case_id.clone();
    let lookup_source_id = source_id.clone();
    blocking(move || control.get_source(&lookup_case_id, &lookup_source_id))
        .await?
        .ok_or_else(|| AppError::NotFound("data source".into()))?;
    let analytics = state.analytics.clone();
    Ok(Json(
        blocking(move || analytics.list_file_hierarchy(&case_id, &source_id, None, &query)).await?,
    ))
}

#[derive(Debug, Default, Deserialize)]
struct RegistryKeysQuery {
    #[serde(default, alias = "parentPath")]
    parent_path: String,
    cursor: Option<RegistryOpaqueCursor>,
    limit: Option<u16>,
}

#[derive(Debug, Default, Deserialize)]
struct RegistryValuesQuery {
    #[serde(default, alias = "keyPath")]
    key_path: String,
    cursor: Option<RegistryOpaqueCursor>,
    limit: Option<u16>,
}

#[derive(Debug, Deserialize)]
struct RegistrySearchQuery {
    query: String,
    #[serde(default = "default_registry_search_scope")]
    scope: SearchScope,
    cursor: Option<RegistryOpaqueCursor>,
    limit: Option<u16>,
}

fn default_registry_search_scope() -> SearchScope {
    SearchScope::All
}

async fn registry_hive(
    State(state): State<AppState>,
    Path((case_id, source_id, file_id)): Path<(String, String, String)>,
) -> AppResult<Response> {
    ensure_case(&state, &case_id).await?;
    let registry = state.registry();
    let locator = HiveLocator::new(case_id, source_id, file_id);
    let response = blocking(move || {
        registry
            .open_hive(&locator, &RegistryCancellationToken::new())
            .map_err(map_registry_error)
    })
    .await?;
    registry_response(response)
}

async fn registry_keys(
    State(state): State<AppState>,
    Path((case_id, source_id, file_id)): Path<(String, String, String)>,
    Query(query): Query<RegistryKeysQuery>,
) -> AppResult<Response> {
    ensure_case(&state, &case_id).await?;
    let registry = state.registry();
    let request = KeyPageRequest {
        locator: HiveLocator::new(case_id, source_id, file_id),
        parent_path: query.parent_path,
        page: RegistryPageQuery {
            cursor: query.cursor,
            limit: query
                .limit
                .unwrap_or(martyrdom_registry_view::DEFAULT_PAGE_LIMIT),
        },
    };
    let response = blocking(move || {
        registry
            .list_subkeys(&request, &RegistryCancellationToken::new())
            .map_err(map_registry_error)
    })
    .await?;
    registry_response(response)
}

async fn registry_values(
    State(state): State<AppState>,
    Path((case_id, source_id, file_id)): Path<(String, String, String)>,
    Query(query): Query<RegistryValuesQuery>,
) -> AppResult<Response> {
    ensure_case(&state, &case_id).await?;
    let registry = state.registry();
    let request = ValuePageRequest {
        locator: HiveLocator::new(case_id, source_id, file_id),
        key_path: query.key_path,
        page: RegistryPageQuery {
            cursor: query.cursor,
            limit: query
                .limit
                .unwrap_or(martyrdom_registry_view::DEFAULT_PAGE_LIMIT),
        },
    };
    let response = blocking(move || {
        registry
            .list_values(&request, &RegistryCancellationToken::new())
            .map_err(map_registry_error)
    })
    .await?;
    registry_response(response)
}

async fn registry_search(
    State(state): State<AppState>,
    Path((case_id, source_id, file_id)): Path<(String, String, String)>,
    Query(query): Query<RegistrySearchQuery>,
) -> AppResult<Response> {
    ensure_case(&state, &case_id).await?;
    let registry = state.registry();
    let request = SearchRequest {
        locator: HiveLocator::new(case_id, source_id, file_id),
        query: query.query,
        scope: query.scope,
        page: RegistryPageQuery {
            cursor: query.cursor,
            limit: query
                .limit
                .unwrap_or(martyrdom_registry_view::DEFAULT_PAGE_LIMIT),
        },
    };
    let response = blocking(move || {
        registry
            .search(&request, &RegistryCancellationToken::new())
            .map_err(map_registry_error)
    })
    .await?;
    registry_response(response)
}

fn registry_response<T: Serialize>(value: T) -> AppResult<Response> {
    let mut response = Json(value).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(response)
}

async fn file_children(
    State(state): State<AppState>,
    Path((case_id, file_id)): Path<(String, String)>,
    Query(query): Query<FileHierarchyQuery>,
) -> AppResult<impl IntoResponse> {
    ensure_case(&state, &case_id).await?;
    let analytics = state.analytics.clone();
    let lookup_case_id = case_id.clone();
    let lookup_file_id = file_id.clone();
    let parent = blocking(move || analytics.get_file(&lookup_case_id, &lookup_file_id))
        .await?
        .ok_or_else(|| AppError::NotFound("file".into()))?;
    if parent.kind != "directory" {
        return Err(AppError::BadRequest(
            "only directories can have hierarchy children".into(),
        ));
    }
    if let Some(requested_source) = query.data_source_id.as_deref()
        && requested_source != parent.data_source_id
    {
        return Err(AppError::BadRequest(
            "data source filter does not match the parent directory".into(),
        ));
    }
    let control = state.control.clone();
    let lookup_case_id = case_id.clone();
    let lookup_source_id = parent.data_source_id.clone();
    blocking(move || control.get_source(&lookup_case_id, &lookup_source_id))
        .await?
        .ok_or_else(|| AppError::NotFound("data source".into()))?;
    let analytics = state.analytics.clone();
    let source_id = parent.data_source_id;
    Ok(Json(
        blocking(move || {
            analytics.list_file_hierarchy(&case_id, &source_id, Some(&file_id), &query)
        })
        .await?,
    ))
}

async fn list_artifacts(
    State(state): State<AppState>,
    Path(case_id): Path<String>,
    Query(query): Query<ArtifactQuery>,
) -> AppResult<impl IntoResponse> {
    ensure_case(&state, &case_id).await?;
    let analytics = state.analytics.clone();
    Ok(Json(
        blocking(move || analytics.list_artifacts(&case_id, &query)).await?,
    ))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ArtifactSecretRevealRequest {
    field_path: String,
}

async fn reveal_artifact_secret(
    State(state): State<AppState>,
    Path((case_id, source_id, artifact_id)): Path<(String, String, String)>,
    Json(request): Json<ArtifactSecretRevealRequest>,
) -> AppResult<Response> {
    ensure_case(&state, &case_id).await?;
    validate_source_filter(&state, &case_id, Some(&source_id)).await?;
    let analytics = state.analytics.clone();
    let reveal: ArtifactSecretReveal = blocking(move || {
        analytics.reveal_artifact_secret(&case_id, &source_id, &artifact_id, &request.field_path)
    })
    .await?
    .ok_or_else(|| AppError::NotFound("artifact".into()))?;
    let mut response = Json(reveal).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    Ok(response)
}

#[derive(Debug, Default, Deserialize)]
struct AccountsQuery {
    #[serde(alias = "dataSourceId")]
    data_source_id: Option<String>,
    search: Option<String>,
    #[serde(alias = "realmId")]
    realm_id: Option<String>,
    #[serde(alias = "hostId")]
    host_id: Option<String>,
    cursor: Option<String>,
    limit: Option<u16>,
}

#[derive(Debug, Default, Deserialize)]
struct AccountDetailQuery {
    #[serde(alias = "dataSourceId")]
    data_source_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct AccountChildHttpQuery {
    #[serde(alias = "dataSourceId")]
    data_source_id: Option<String>,
    cursor: Option<String>,
    limit: Option<u16>,
}

#[derive(Debug, Default, Deserialize)]
struct AccountAssociationHttpQuery {
    #[serde(alias = "dataSourceId")]
    data_source_id: Option<String>,
    kind: Option<AssociationKind>,
    cursor: Option<String>,
    limit: Option<u16>,
}

#[derive(Debug, Default, Deserialize)]
struct SourceSummaryQuery {
    #[serde(alias = "facetLimit")]
    facet_limit: Option<u16>,
}

async fn list_accounts(
    State(state): State<AppState>,
    Path(case_id): Path<String>,
    Query(query): Query<AccountsQuery>,
) -> AppResult<impl IntoResponse> {
    ensure_case(&state, &case_id).await?;
    validate_account_query_text(query.search.as_deref(), "search", 512)?;
    validate_account_query_text(query.realm_id.as_deref(), "realm_id", 512)?;
    validate_account_query_text(query.host_id.as_deref(), "host_id", 512)?;
    let control = state.control.clone();
    let lookup_case = case_id.clone();
    let sources = blocking(move || control.list_sources(&lookup_case)).await?;
    validate_optional_account_source(query.data_source_id.as_deref(), &sources)?;
    let projection = AccountProjectionQuery {
        search: query.search.unwrap_or_default().trim().into(),
        data_source_id: normalize_optional_query(query.data_source_id),
        realm_id: normalize_optional_query(query.realm_id),
        host_id: normalize_optional_query(query.host_id),
        cursor: query.cursor,
        limit: query
            .limit
            .unwrap_or(martyrdom_accounts::DEFAULT_PAGE_LIMIT),
    };
    let analytics = state.analytics.clone();
    let page = blocking(move || analytics.search_accounts(&case_id, &sources, &projection)).await?;
    Ok(Json(lossless_account_json(&page)?))
}

async fn get_account(
    State(state): State<AppState>,
    Path((case_id, account_id)): Path<(String, String)>,
    Query(query): Query<AccountDetailQuery>,
) -> AppResult<impl IntoResponse> {
    ensure_case(&state, &case_id).await?;
    let control = state.control.clone();
    let lookup_case = case_id.clone();
    let sources = blocking(move || control.list_sources(&lookup_case)).await?;
    validate_optional_account_source(query.data_source_id.as_deref(), &sources)?;
    let data_source_id = normalize_optional_query(query.data_source_id);
    let analytics = state.analytics.clone();
    let account = blocking(move || {
        analytics.get_account(&case_id, &sources, &account_id, data_source_id.as_deref())
    })
    .await?;
    Ok(Json(lossless_account_json(&account)?))
}

async fn list_account_attributes(
    State(state): State<AppState>,
    Path((case_id, account_id)): Path<(String, String)>,
    Query(query): Query<AccountChildHttpQuery>,
) -> AppResult<impl IntoResponse> {
    ensure_case(&state, &case_id).await?;
    let control = state.control.clone();
    let lookup_case = case_id.clone();
    let sources = blocking(move || control.list_sources(&lookup_case)).await?;
    validate_optional_account_source(query.data_source_id.as_deref(), &sources)?;
    let projection = AccountChildQuery {
        data_source_id: normalize_optional_query(query.data_source_id),
        cursor: query.cursor,
        limit: query
            .limit
            .unwrap_or(martyrdom_accounts::DEFAULT_PAGE_LIMIT),
    };
    let analytics = state.analytics.clone();
    let page = blocking(move || {
        analytics.list_account_attributes(&case_id, &sources, &account_id, &projection)
    })
    .await?;
    page.map(|page| lossless_account_json(&page).map(Json))
        .transpose()?
        .ok_or_else(|| AppError::NotFound("account".into()))
}

async fn list_account_associations(
    State(state): State<AppState>,
    Path((case_id, account_id)): Path<(String, String)>,
    Query(query): Query<AccountAssociationHttpQuery>,
) -> AppResult<impl IntoResponse> {
    ensure_case(&state, &case_id).await?;
    let control = state.control.clone();
    let lookup_case = case_id.clone();
    let sources = blocking(move || control.list_sources(&lookup_case)).await?;
    validate_optional_account_source(query.data_source_id.as_deref(), &sources)?;
    let projection = AccountAssociationQuery {
        data_source_id: normalize_optional_query(query.data_source_id),
        kind: query.kind,
        cursor: query.cursor,
        limit: query
            .limit
            .unwrap_or(martyrdom_accounts::DEFAULT_PAGE_LIMIT),
    };
    let analytics = state.analytics.clone();
    let page = blocking(move || {
        analytics.list_account_associations(&case_id, &sources, &account_id, &projection)
    })
    .await?;
    page.map(|page| lossless_account_json(&page).map(Json))
        .transpose()?
        .ok_or_else(|| AppError::NotFound("account".into()))
}

async fn list_account_credentials(
    State(state): State<AppState>,
    Path((case_id, account_id)): Path<(String, String)>,
    Query(query): Query<AccountChildHttpQuery>,
) -> AppResult<impl IntoResponse> {
    ensure_case(&state, &case_id).await?;
    let control = state.control.clone();
    let lookup_case = case_id.clone();
    let sources = blocking(move || control.list_sources(&lookup_case)).await?;
    validate_optional_account_source(query.data_source_id.as_deref(), &sources)?;
    let projection = AccountCredentialQuery {
        data_source_id: normalize_optional_query(query.data_source_id),
        cursor: query.cursor,
        limit: query
            .limit
            .unwrap_or(martyrdom_accounts::DEFAULT_PAGE_LIMIT),
    };
    let analytics = state.analytics.clone();
    let page = blocking(move || {
        analytics.list_account_credentials(&case_id, &sources, &account_id, &projection)
    })
    .await?;
    page.map(|page| lossless_account_json(&page).map(Json))
        .transpose()?
        .ok_or_else(|| AppError::NotFound("account".into()))
}

async fn get_account_credential(
    State(state): State<AppState>,
    Path((case_id, account_id, credential_id)): Path<(String, String, String)>,
    Query(query): Query<AccountDetailQuery>,
) -> AppResult<Response> {
    ensure_case(&state, &case_id).await?;
    let control = state.control.clone();
    let lookup_case = case_id.clone();
    let sources = blocking(move || control.list_sources(&lookup_case)).await?;
    validate_optional_account_source(query.data_source_id.as_deref(), &sources)?;
    let data_source_id = normalize_optional_query(query.data_source_id);
    let analytics = state.analytics.clone();
    let credential = blocking(move || {
        analytics.get_account_credential(
            &case_id,
            &sources,
            &account_id,
            &credential_id,
            data_source_id.as_deref(),
        )
    })
    .await?;
    let credential = credential.ok_or_else(|| AppError::NotFound("account credential".into()))?;
    let mut response = Json(lossless_account_json(&credential)?).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    Ok(response)
}

async fn source_summary(
    State(state): State<AppState>,
    Path((case_id, source_id)): Path<(String, String)>,
    Query(query): Query<SourceSummaryQuery>,
    headers: HeaderMap,
) -> AppResult<Response> {
    ensure_case(&state, &case_id).await?;
    let control = state.control.clone();
    let lookup_case = case_id.clone();
    let lookup_source = source_id.clone();
    let (source, runs) = blocking(move || {
        let source = control
            .get_source(&lookup_case, &lookup_source)?
            .ok_or_else(|| AppError::NotFound("data source".into()))?;
        let runs = control.list_module_runs(&lookup_case, &lookup_source)?;
        Ok((source, runs))
    })
    .await?;
    let summary_source_state = source.status.clone();
    let analytics = state.analytics.clone();
    let facet_limit = query
        .facet_limit
        .unwrap_or(martyrdom_source_summary::DEFAULT_FACET_LIMIT);
    let snapshot =
        blocking(move || analytics.source_summary(&case_id, &source, &runs, facet_limit)).await?;
    let token = snapshot.watermark.token.clone();
    let etag = format!("\"{token}\"");
    let not_modified = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| etag_matches(value, &token));
    let mut response = if not_modified {
        Response::new(Body::empty())
    } else {
        Json(source_summary_json(
            &snapshot,
            Some(summary_source_state.as_str()),
        )?)
        .into_response()
    };
    if not_modified {
        *response.status_mut() = StatusCode::NOT_MODIFIED;
    }
    response.headers_mut().insert(
        header::ETAG,
        HeaderValue::from_str(&etag).map_err(|error| AppError::Internal(error.to_string()))?,
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    Ok(response)
}

fn source_summary_json<T: Serialize>(
    value: &T,
    source_state: Option<&str>,
) -> AppResult<serde_json::Value> {
    let mut value = serde_json::to_value(value)?;
    normalize_summary_navigation(&mut value);
    if source_state == Some("analyzing")
        && let Some(identity) = value
            .get_mut("identity")
            .and_then(serde_json::Value::as_object_mut)
    {
        identity.insert(
            "state".into(),
            serde_json::Value::String("analyzing".into()),
        );
    }
    Ok(value)
}

fn normalize_summary_navigation(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                normalize_summary_navigation(item);
            }
        }
        serde_json::Value::Object(object) => {
            for child in object.values_mut() {
                normalize_summary_navigation(child);
            }
            if let Some(serde_json::Value::Array(entries)) = object.remove("filter") {
                let mut filter = serde_json::Map::new();
                for entry in entries {
                    if let serde_json::Value::Array(pair) = entry
                        && pair.len() == 2
                        && let (Some(key), Some(value)) = (
                            pair.first().and_then(serde_json::Value::as_str),
                            pair.get(1).and_then(serde_json::Value::as_str),
                        )
                    {
                        filter.insert(key.into(), serde_json::Value::String(value.into()));
                    }
                }
                object.insert("filter".into(), serde_json::Value::Object(filter));
            }
            if let Some(fs_type) = object.remove("fsType") {
                object.insert("type".into(), fs_type);
            }
        }
        _ => {}
    }
}

fn lossless_account_json<T: Serialize>(value: &T) -> AppResult<serde_json::Value> {
    let mut value = serde_json::to_value(value)?;
    normalize_account_json_numbers(&mut value);
    Ok(value)
}

fn normalize_account_json_numbers(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                normalize_account_json_numbers(item);
            }
        }
        serde_json::Value::Object(object) => {
            for child in object.values_mut() {
                normalize_account_json_numbers(child);
            }
            for field in [
                "objectId",
                "sourceObjectId",
                "createdAt",
                "observedAt",
                "offset",
                "length",
            ] {
                if let Some(field) = object.get_mut(field)
                    && let serde_json::Value::Number(number) = field
                {
                    *field = serde_json::Value::String(number.to_string());
                }
            }
            let kind = object
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            match kind.as_deref() {
                Some("signed" | "unsigned" | "date-time") => {
                    if let Some(field) = object.get_mut("value")
                        && let serde_json::Value::Number(number) = field
                    {
                        *field = serde_json::Value::String(number.to_string());
                    }
                }
                Some("bytes") => {
                    if let Some(serde_json::Value::Object(mut payload)) = object.remove("value") {
                        if let Some(length) = payload.get_mut("length")
                            && let serde_json::Value::Number(number) = length
                        {
                            *length = serde_json::Value::String(number.to_string());
                        }
                        object.extend(payload);
                    }
                }
                _ => {}
            }
        }
        _ => {}
    }
}

fn etag_matches(header_value: &str, token: &str) -> bool {
    header_value.split(',').any(|candidate| {
        let candidate = candidate.trim();
        if candidate == "*" {
            return true;
        }
        candidate
            .strip_prefix("W/")
            .unwrap_or(candidate)
            .trim_matches('"')
            == token
    })
}

fn normalize_optional_query(value: Option<String>) -> Option<String> {
    value.and_then(|value| {
        let value = value.trim();
        (!value.is_empty()).then(|| value.to_owned())
    })
}

fn validate_optional_account_source(
    source_id: Option<&str>,
    sources: &[DataSourceRecord],
) -> AppResult<()> {
    if let Some(source_id) = source_id.filter(|value| !value.trim().is_empty())
        && !sources.iter().any(|source| source.id == source_id)
    {
        return Err(AppError::NotFound("data source".into()));
    }
    Ok(())
}

fn validate_account_query_text(value: Option<&str>, field: &str, maximum: usize) -> AppResult<()> {
    if let Some(value) = value
        && (value.len() > maximum || value.chars().any(char::is_control))
    {
        return Err(AppError::BadRequest(format!(
            "{field} is too long or contains control characters"
        )));
    }
    Ok(())
}

async fn favicon_preview(
    State(state): State<AppState>,
    Path((case_id, artifact_id)): Path<(String, String)>,
) -> AppResult<Response> {
    ensure_case(&state, &case_id).await?;
    let analytics = state.analytics.clone();
    let control = state.control.clone();
    let image_content = state.image_content.clone();
    let favicon_cache = state.favicon_cache.clone();
    let data_dir = state.config.data_dir.clone();
    let maximum_stage_bytes = state.config.max_technique_stage_bytes;
    let preview = blocking(move || {
        render_favicon_preview_with_cache(
            analytics,
            control,
            image_content,
            &data_dir,
            &case_id,
            &artifact_id,
            maximum_stage_bytes,
            Some(favicon_cache.as_ref()),
        )
    })
    .await?;
    let length = preview.png.len();
    let mut response = Response::new(Body::from(preview.png));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/png"));
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&length.to_string())
            .map_err(|error| AppError::Internal(error.to_string()))?,
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    Ok(response)
}

async fn web_artifact_tree(
    State(state): State<AppState>,
    Path(case_id): Path<String>,
) -> AppResult<Json<WebArtifactTree>> {
    ensure_case(&state, &case_id).await?;
    let control = state.control.clone();
    let source_case_id = case_id.clone();
    let sources = blocking(move || control.list_sources(&source_case_id)).await?;
    let analytics = state.analytics.clone();
    Ok(Json(
        blocking(move || analytics.web_artifact_tree(&case_id, &sources)).await?,
    ))
}

#[derive(Debug, Deserialize)]
struct ContentQuery {
    offset: Option<u64>,
    length: Option<u64>,
}

async fn file_content(
    State(state): State<AppState>,
    Path((case_id, file_id)): Path<(String, String)>,
    Query(query): Query<ContentQuery>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let requested_range = headers
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let analytics = state.analytics.clone();
    let control = state.control.clone();
    let image_content = state.image_content.clone();
    let max = state.config.max_content_bytes;
    let evidence_no_atime = state.config.evidence_no_atime;
    let data_dir = state.config.data_dir.clone();
    let outcome = blocking(move || {
        read_content(
            analytics,
            control,
            image_content,
            &data_dir,
            &case_id,
            &file_id,
            ContentRequest {
                offset: query.offset,
                length: query.length,
                range: requested_range.as_deref(),
            },
            max,
            evidence_no_atime,
        )
    })
    .await?;
    match outcome {
        ContentOutcome::Empty { .. } => empty_content_response(),
        ContentOutcome::Unsatisfiable { total } => range_not_satisfiable_response(total),
        ContentOutcome::Data(slice) => content_response(slice),
    }
}

fn empty_content_response() -> AppResult<Response> {
    Ok((
        StatusCode::OK,
        [
            (header::ACCEPT_RANGES, "bytes"),
            (header::CONTENT_LENGTH, "0"),
        ],
        Body::empty(),
    )
        .into_response())
}

fn range_not_satisfiable_response(total: u64) -> AppResult<Response> {
    Ok((
        StatusCode::RANGE_NOT_SATISFIABLE,
        [(header::CONTENT_RANGE, format!("bytes */{total}"))],
        Body::empty(),
    )
        .into_response())
}

fn content_response(slice: ContentSlice) -> AppResult<Response> {
    let ContentSlice {
        bytes,
        total,
        offset,
        mime_type,
        partial,
    } = slice;
    let length = bytes.len() as u64;
    let status = if partial || offset > 0 || length < total {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    let mut response = Response::builder()
        .status(status)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, bytes.len().to_string())
        .header(header::CONTENT_TYPE, mime_type);
    if status == StatusCode::PARTIAL_CONTENT {
        response = response.header(
            header::CONTENT_RANGE,
            format!("bytes {offset}-{}/{total}", offset + length - 1),
        );
    }
    response
        .body(Body::from(bytes))
        .map_err(|error| AppError::Internal(error.to_string()))
}

async fn case_events(
    State(state): State<AppState>,
    Path(case_id): Path<String>,
    headers: HeaderMap,
) -> AppResult<Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>> {
    ensure_case(&state, &case_id).await?;
    let after = headers
        .get(header::HeaderName::from_static("last-event-id"))
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
        .unwrap_or(0_u64);
    let mut receiver = state.events.subscribe();
    let event_limit = state.config.event_backlog;
    let backlog_events = state.events.clone();
    let backlog_case_id = case_id.clone();
    let (backlog, reset_required) = blocking(move || {
        let mut events = backlog_events.backlog(&backlog_case_id, after, event_limit + 1)?;
        let reset_required = events.len() > event_limit;
        if reset_required {
            events = backlog_events.recent(&backlog_case_id, event_limit)?;
        }
        Ok((events, reset_required))
    })
    .await?;
    let stream_case_id = case_id.clone();
    let visibility = state.deletion.clone();
    let event_stream = stream! {
        let mut high_watermark = after;
        if reset_required {
            let reset_sequence = backlog
                .first()
                .map(|event| event.sequence.saturating_sub(1))
                .unwrap_or(after);
            high_watermark = high_watermark.max(reset_sequence);
            yield Ok(to_sse(crate::models::CaseEvent {
                event_type: "case.notice".into(),
                sequence: reset_sequence,
                payload: json!({
                    "level": "warning",
                    "message": "Live event history exceeded the replay window; visible queries were reset to the latest durable state"
                }),
                created_at: now(),
            }));
        }
        for event in backlog {
            high_watermark = high_watermark.max(event.sequence);
            let service=visibility.clone();let case=stream_case_id.clone();let candidate=event.clone();
            if !blocking(move||service.event_visible(&case,&candidate)).await.unwrap_or(false){continue;}
            yield Ok(to_sse(event));
        }
        loop {
            match receiver.recv().await {
                Ok(published) if published.case_id == stream_case_id && published.event.sequence > high_watermark => {
                    high_watermark = published.event.sequence;
                    let service=visibility.clone();let case=stream_case_id.clone();let candidate=published.event.clone();
                    if !blocking(move||service.event_visible(&case,&candidate)).await.unwrap_or(false){continue;}
                    let deleted=published.event.event_type=="case.deleted";
                    yield Ok(to_sse(published.event));
                    if deleted{break;}
                }
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    // Closing forces EventSource to reconnect with Last-Event-ID. The
                    // durable journal replay above then fills the gap or emits a reset.
                    break;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    };
    Ok(Sse::new(event_stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    ))
}

fn to_sse(event: crate::models::CaseEvent) -> Event {
    Event::default()
        .id(event.sequence.to_string())
        .data(serde_json::to_string(&event).unwrap_or_else(|_| "{}".into()))
}

async fn ensure_case(state: &AppState, case_id: &str) -> AppResult<()> {
    let control = state.control.clone();
    let id = case_id.to_owned();
    if blocking(move || control.get_case(&id)).await?.is_none() {
        return Err(AppError::NotFound("case".into()));
    }
    Ok(())
}

async fn ensure_open_case(state: &AppState, case_id: &str) -> AppResult<CaseRecord> {
    let control = state.control.clone();
    let id = case_id.to_owned();
    let case = blocking(move || control.get_case(&id))
        .await?
        .ok_or_else(|| AppError::NotFound("case".into()))?;
    if case.status != "open" {
        return Err(AppError::Conflict(
            "case is closed; reopen it before starting new work".into(),
        ));
    }
    Ok(case)
}

async fn blocking<T: Send + 'static>(
    operation: impl FnOnce() -> AppResult<T> + Send + 'static,
) -> AppResult<T> {
    tokio::task::spawn_blocking(operation)
        .await
        .map_err(|error| AppError::Task(error.to_string()))?
}

#[cfg(test)]
mod response_shape_tests {
    use super::*;

    #[tokio::test]
    async fn admission_body_is_hard_bounded_and_deadlined_before_gate() {
        assert!(matches!(
            buffer_admission_body(Body::from(vec![0; 9]), 8, std::time::Duration::from_secs(1))
                .await,
            Err(AppError::PayloadTooLarge(_))
        ));
        let pending = futures_util::stream::pending::<Result<Bytes, std::io::Error>>();
        assert!(matches!(
            buffer_admission_body(
                Body::from_stream(pending),
                8,
                std::time::Duration::from_millis(10)
            )
            .await,
            Err(AppError::BadRequest(_))
        ));
        assert_eq!(
            buffer_admission_body(Body::from("12345678"), 8, std::time::Duration::from_secs(1))
                .await
                .unwrap(),
            "12345678"
        );
    }

    // Exercise the actual admission middleware with controlled blocking handlers:
    // cancellation must not interrupt a multi-store continuation or release the
    // GET/HEAD materialization lease while the blocking operation is alive.
    #[tokio::test]
    async fn aborted_admitted_handlers_retain_guards_and_finish_continuations() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use tower::ServiceExt;
        for method in [Method::POST, Method::GET, Method::HEAD] {
            let temp = tempfile::tempdir().unwrap();
            let state =
                AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap();
            let stage = Arc::new(AtomicUsize::new(0));
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let rx = Arc::new(std::sync::Mutex::new(Some(release_rx)));
            let seen = stage.clone();
            let handler = move || {
                let seen = seen.clone();
                let rx = rx.clone();
                async move {
                    let first = seen.clone();
                    tokio::task::spawn_blocking(move || {
                        first.store(1, Ordering::SeqCst);
                        rx.lock()
                            .unwrap()
                            .take()
                            .unwrap()
                            .recv_timeout(std::time::Duration::from_secs(5))
                            .unwrap();
                    })
                    .await
                    .unwrap();
                    // Stand-in for the second store commit after blocking work.
                    seen.store(2, Ordering::SeqCst);
                    Body::from("eager bounded response")
                }
            };
            let app = Router::new()
                .route(
                    "/cases/{case_id}/data-sources/{source_id}/content",
                    axum::routing::any(handler),
                )
                .route_layer(middleware::from_fn_with_state(
                    state.clone(),
                    deletion_fence,
                ));
            let caller = tokio::spawn(
                app.oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri("/cases/CASE/data-sources/SOURCE/content")
                        .body(Body::empty())
                        .unwrap(),
                ),
            );
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                while stage.load(Ordering::SeqCst) != 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            caller.abort();
            assert!(caller.await.unwrap_err().is_cancelled());
            if method == Method::POST {
                assert!(state.deletion.admission.clone().try_lock_owned().is_err());
            } else {
                assert!(
                    state
                        .deletion
                        .activity
                        .reserve(&crate::deletion::DeleteScope::source(
                            "CASE".into(),
                            "SOURCE".into()
                        ))
                        .is_err()
                );
            }
            release_tx.send(()).unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                loop {
                    let finished = if method == Method::POST {
                        state.deletion.admission.clone().try_lock_owned().is_ok()
                    } else {
                        state
                            .deletion
                            .activity
                            .reserve(&crate::deletion::DeleteScope::source(
                                "CASE".into(),
                                "SOURCE".into(),
                            ))
                            .is_ok()
                    };
                    if stage.load(Ordering::SeqCst) == 2 && finished {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
    }

    #[test]
    fn account_json_stringifies_lossless_integer_fields_and_flattens_bytes() {
        let value = serde_json::json!({
            "objectId": 9007199254740993_u64,
            "createdAt": 1704067200,
            "value": {"kind":"bytes","value":{"length":18446744073709551615_u64,"previewHex":null}},
            "locator": {"kind":"file-offset","offset":9007199254740993_u64,"length":12}
        });
        let normalized = lossless_account_json(&value).unwrap();
        assert_eq!(normalized["objectId"], "9007199254740993");
        assert_eq!(normalized["createdAt"], "1704067200");
        assert_eq!(normalized["value"]["length"], "18446744073709551615");
        assert!(normalized["value"].get("value").is_none());
        assert_eq!(normalized["locator"]["offset"], "9007199254740993");
    }

    #[test]
    fn summary_json_projects_navigation_filters_as_objects() {
        let value = serde_json::json!({
            "identity": {"state":"ingesting"},
            "navigation": {"kind":"artifacts","dataSourceId":"source","filter":[["artifactType","os.account"]]},
            "fileSystems": [{"fsType":"ntfs"}]
        });
        let normalized = source_summary_json(&value, Some("analyzing")).unwrap();
        assert_eq!(
            normalized["navigation"]["filter"]["artifactType"],
            "os.account"
        );
        assert_eq!(normalized["fileSystems"][0]["type"], "ntfs");
        assert_eq!(normalized["identity"]["state"], "analyzing");
    }
}
