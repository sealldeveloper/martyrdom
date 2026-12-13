use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use postmortem_api::{AppState, Config, router};
use serde_json::{Value, json};
use tempfile::tempdir;
use tower::ServiceExt;

async fn request_json(
    app: axum::Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    let body = match body {
        Some(value) => {
            builder = builder.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&value).unwrap())
        }
        None => Body::empty(),
    };
    let response = app.oneshot(builder.body(body).unwrap()).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

#[tokio::test]
async fn case_metadata_close_reopen_and_audit_are_optimistic_and_bounded() {
    let temp = tempdir().unwrap();
    let app = router(
        AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap(),
    );

    let (status, created) = request_json(
        app.clone(),
        Method::POST,
        "/cases",
        Some(json!({
            "name": "Lifecycle case",
            "number": "C-1",
            "examiner": "Examiner",
            "description": "Initial"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let case_id = created["id"].as_str().unwrap();
    let initial_updated_at = created["updatedAt"].as_str().unwrap();

    let (status, closed) = request_json(
        app.clone(),
        Method::PATCH,
        &format!("/cases/{case_id}"),
        Some(json!({
            "updatedAt": initial_updated_at,
            "name": "Renamed lifecycle case",
            "status": "closed"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(closed["name"], "Renamed lifecycle case");
    assert_eq!(closed["status"], "closed");
    let closed_updated_at = closed["updatedAt"].as_str().unwrap();
    assert_ne!(closed_updated_at, initial_updated_at);

    let (status, stale) = request_json(
        app.clone(),
        Method::PATCH,
        &format!("/cases/{case_id}"),
        Some(json!({"updatedAt": initial_updated_at, "number": "stale"})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(stale["code"], "conflict");

    let (status, idempotent) = request_json(
        app.clone(),
        Method::PATCH,
        &format!("/cases/{case_id}"),
        Some(json!({"updatedAt": closed_updated_at, "status": "closed"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(idempotent["updatedAt"], closed_updated_at);

    let (status, audit) = request_json(
        app.clone(),
        Method::GET,
        &format!("/cases/{case_id}/audit-events?limit=10"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let audit = audit.as_array().unwrap();
    assert_eq!(audit.len(), 2, "idempotent updates must not add audit rows");
    assert_eq!(audit[0]["action"], "case.closed");
    assert_eq!(audit[0]["details"]["before"]["status"], "open");
    assert_eq!(audit[0]["details"]["after"]["status"], "closed");
    assert_eq!(audit[1]["action"], "case.created");

    let (status, _) = request_json(
        app.clone(),
        Method::GET,
        &format!("/cases/{case_id}/audit-events?limit=201"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let (status, reopened) = request_json(
        app.clone(),
        Method::PATCH,
        &format!("/cases/{case_id}"),
        Some(json!({"updatedAt": closed_updated_at, "status": "open"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reopened["status"], "open");
}

#[tokio::test]
async fn closed_cases_reject_new_work_but_not_cancel_lookup_and_host_checks_still_apply() {
    let temp = tempdir().unwrap();
    let app = router(
        AppState::bootstrap(Config::for_data_dir(temp.path().join("state"))).unwrap(),
    );
    let (status, created) = request_json(
        app.clone(),
        Method::POST,
        "/cases",
        Some(json!({"name": "Closed case"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let case_id = created["id"].as_str().unwrap();
    let updated_at = created["updatedAt"].as_str().unwrap();
    let (status, _) = request_json(
        app.clone(),
        Method::PATCH,
        &format!("/cases/{case_id}"),
        Some(json!({"updatedAt": updated_at, "status": "closed"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = request_json(
        app.clone(),
        Method::POST,
        &format!("/cases/{case_id}/data-sources"),
        Some(json!({"path": "/definitely/not/read", "kind": "directory"})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, _) = request_json(
        app.clone(),
        Method::POST,
        &format!("/cases/{case_id}/data-sources/missing/analysis-runs"),
        Some(json!({"techniqueIds": []})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, _) = request_json(
        app.clone(),
        Method::POST,
        &format!("/cases/{case_id}/data-sources/missing/jobs/missing/retry"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, _) = request_json(
        app.clone(),
        Method::POST,
        &format!("/cases/{case_id}/data-sources/missing/jobs/missing/cancel"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "cancel remains available on closed cases");

    let forbidden = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/cases/{case_id}"))
                .header("host", "attacker.example")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"updatedAt": updated_at, "status": "open"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let (status, invalid) = request_json(
        app,
        Method::PATCH,
        &format!("/cases/{case_id}"),
        Some(json!({"updatedAt": updated_at, "status": "archived"})),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(invalid["code"], "invalid_request");
}
