use std::path::Path;

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use http_body_util::BodyExt;
use postmortem_api::{
    AppError, AppState, Config,
    models::{CreateCase, UpdateCase},
    native::NativeCore,
    router,
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use tempfile::tempdir;
use tower::ServiceExt;

fn request(app: &Router, method: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut builder = Request::builder().method(method).uri(path);
        let bytes = match body {
            Some(value) => {
                builder = builder.header("content-type", "application/json");
                Body::from(value.to_string())
            }
            None => Body::empty(),
        };
        let response = app
            .clone()
            .oneshot(builder.body(bytes).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    })
}

fn input(mut fields: Value, updated_at: &str) -> UpdateCase {
    fields["updatedAt"] = json!(updated_at);
    serde_json::from_value(fields).unwrap()
}

fn patch(app: &Router, case_id: &str, fields: Value, updated_at: &str) -> (StatusCode, Value) {
    let mut fields = fields;
    fields["updatedAt"] = json!(updated_at);
    request(
        app,
        Method::PATCH,
        &format!("/cases/{case_id}"),
        Some(fields),
    )
}

fn rows(database: &Path, statement: &str, case_id: &str) -> Vec<String> {
    let connection = Connection::open(database).unwrap();
    let mut query = connection.prepare(statement).unwrap();
    query
        .query_map([case_id], |row| row.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn audit(database: &Path, case_id: &str) -> Vec<String> {
    rows(
        database,
        "SELECT action FROM audit_events WHERE case_id=? ORDER BY id",
        case_id,
    )
}

fn events(database: &Path, case_id: &str) -> Vec<String> {
    rows(
        database,
        "SELECT event_type FROM event_journal WHERE case_id=? ORDER BY sequence",
        case_id,
    )
}

#[test]
fn native_and_http_case_updates_share_validation_lifecycle_and_durable_fences() {
    // Both owners use independent, disposable workspaces. Never open the same
    // workspace twice at once: the coordinator's exclusive lock must remain in force.
    let temp = tempdir().unwrap();
    let http_config = Config::for_data_dir(temp.path().join("http-workspace"));
    let native_config = Config::for_data_dir(temp.path().join("native-workspace"));
    let app = router(AppState::bootstrap(http_config.clone()).unwrap());
    let native = NativeCore::bootstrap(native_config.clone()).unwrap();

    let (status, created) = request(
        &app,
        Method::POST,
        "/cases",
        Some(
            json!({"name":"Lifecycle", "number":"N-1", "examiner":"Analyst", "description":"Initial"}),
        ),
    );
    assert_eq!(status, StatusCode::CREATED);
    let native_created = native
        .create_case(CreateCase {
            name: "Lifecycle".into(),
            number: "N-1".into(),
            examiner: "Analyst".into(),
            description: "Initial".into(),
        })
        .unwrap();
    let http_id = created["id"].as_str().unwrap().to_owned();
    let native_id = native_created.id.clone();
    let http_initial = created["updatedAt"].as_str().unwrap().to_owned();
    let native_initial = native_created.updated_at.clone();

    for (fields, invalid_token) in [
        (json!({"status":"open"}), true),
        (json!({"name":"  "}), false),
        (json!({"number":"N".repeat(161)}), false),
        (json!({"examiner":"E".repeat(161)}), false),
        (json!({"description":"D".repeat(16_385)}), false),
        (json!({"status":"archived"}), false),
        (json!({}), false),
    ] {
        let http_token = if invalid_token {
            "not-rfc3339"
        } else {
            &http_initial
        };
        let native_token = if invalid_token {
            "not-rfc3339"
        } else {
            &native_initial
        };
        let (status, response) = patch(&app, &http_id, fields.clone(), http_token);
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{fields}");
        assert_eq!(response["code"], "invalid_request");
        assert!(matches!(
            native.update_case(&native_id, input(fields, native_token)),
            Err(AppError::BadRequest(_))
        ));
    }
    let (status, _) = patch(&app, "missing", json!({"status":"closed"}), &http_initial);
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(matches!(
        native.update_case(
            "missing",
            input(json!({"status":"closed"}), &native_initial)
        ),
        Err(AppError::NotFound(_))
    ));
    assert_eq!(
        audit(&http_config.control_db, &http_id),
        vec!["case.created"]
    );
    assert_eq!(
        audit(&native_config.control_db, &native_id),
        vec!["case.created"]
    );

    let closing = json!({
        "name":"  Renamed lifecycle  ", "number":"  N-2  ",
        "examiner":"  New analyst  ", "description":"  Preserve this whitespace  ",
        "status":" CLOSED "
    });
    let (status, closed_http) = patch(&app, &http_id, closing.clone(), &http_initial);
    assert_eq!(status, StatusCode::OK);
    let closed_native = native
        .update_case(&native_id, input(closing, &native_initial))
        .unwrap();
    assert_eq!(closed_http["status"], closed_native.status);
    assert_eq!(closed_http["name"], closed_native.name);
    assert_eq!(closed_http["number"], closed_native.number);
    assert_eq!(closed_http["examiner"], closed_native.examiner);
    assert_eq!(closed_http["description"], closed_native.description);
    assert_eq!(closed_native.status, "closed");
    assert_eq!(closed_native.name, "Renamed lifecycle");
    assert_eq!(closed_native.description, "  Preserve this whitespace  ");
    let http_closed_at = closed_http["updatedAt"].as_str().unwrap().to_owned();
    assert_ne!(http_closed_at, http_initial);
    assert_ne!(closed_native.updated_at, native_initial);

    let (status, stale) = patch(&app, &http_id, json!({"status":"open"}), &http_initial);
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(stale["code"], "conflict");
    assert!(matches!(
        native.update_case(&native_id, input(json!({"status":"open"}), &native_initial)),
        Err(AppError::Conflict(_))
    ));
    let (status, unchanged_http) =
        patch(&app, &http_id, json!({"status":"closed"}), &http_closed_at);
    assert_eq!(status, StatusCode::OK);
    let unchanged_native = native
        .update_case(
            &native_id,
            input(json!({"status":"closed"}), &closed_native.updated_at),
        )
        .unwrap();
    assert_eq!(unchanged_http["updatedAt"], http_closed_at);
    assert_eq!(unchanged_native.updated_at, closed_native.updated_at);
    for (config, case_id) in [(&http_config, &http_id), (&native_config, &native_id)] {
        assert_eq!(
            audit(&config.control_db, case_id),
            ["case.created", "case.closed"]
        );
        assert_eq!(
            events(&config.control_db, case_id),
            ["case.notice", "case.updated"]
        );
    }

    // A source-scoped pending deletion fences case mutation, just as a
    // case-scoped pending deletion does. Neither endpoint may emit audit/events.
    for source_key in ["SOURCE-PENDING", ""] {
        for (config, case_id) in [(&http_config, &http_id), (&native_config, &native_id)] {
            Connection::open(&config.control_db)
                .unwrap()
                .execute(
                    "INSERT INTO deletion_intents(id,case_id,source_key,phase) VALUES(?,?,?,'intent')",
                    params![format!("pending-{source_key}"), case_id, source_key],
                )
                .unwrap();
        }
        let (status, response) = patch(&app, &http_id, json!({"status":"open"}), &http_closed_at);
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(response["code"], "conflict");
        assert!(matches!(
            native.update_case(
                &native_id,
                input(json!({"status":"open"}), &closed_native.updated_at)
            ),
            Err(AppError::Conflict(_))
        ));
        for (config, case_id) in [(&http_config, &http_id), (&native_config, &native_id)] {
            assert_eq!(audit(&config.control_db, case_id).len(), 2);
            assert_eq!(events(&config.control_db, case_id).len(), 2);
            Connection::open(&config.control_db)
                .unwrap()
                .execute("DELETE FROM deletion_intents WHERE case_id=?", [case_id])
                .unwrap();
        }
    }

    let (status, reopened_http) =
        patch(&app, &http_id, json!({"status":" OPEN "}), &http_closed_at);
    assert_eq!(status, StatusCode::OK);
    let reopened_native = native
        .update_case(
            &native_id,
            input(json!({"status":" OPEN "}), &closed_native.updated_at),
        )
        .unwrap();
    assert_eq!(reopened_http["status"], "open");
    assert_eq!(reopened_native.status, "open");
    for (config, case_id) in [(&http_config, &http_id), (&native_config, &native_id)] {
        assert_eq!(
            audit(&config.control_db, case_id),
            ["case.created", "case.closed", "case.reopened"]
        );
        assert_eq!(
            events(&config.control_db, case_id),
            ["case.notice", "case.updated", "case.updated"]
        );
    }

    // Restart both exclusive owners and verify the optimistic token, status,
    // audit and event journal survive rather than relying on in-memory state.
    drop(app);
    drop(native);
    let app = router(AppState::bootstrap(http_config.clone()).unwrap());
    let native = NativeCore::bootstrap(native_config.clone()).unwrap();
    let (status, persisted_http) = request(&app, Method::GET, &format!("/cases/{http_id}"), None);
    assert_eq!(status, StatusCode::OK);
    assert_eq!(persisted_http["updatedAt"], reopened_http["updatedAt"]);
    assert_eq!(persisted_http["status"], "open");
    assert_eq!(
        native.get_case(&native_id).unwrap().updated_at,
        reopened_native.updated_at
    );
    let (status, _) = patch(&app, &http_id, json!({"number":"stale"}), &http_closed_at);
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(matches!(
        native.update_case(
            &native_id,
            input(json!({"number":"stale"}), &closed_native.updated_at)
        ),
        Err(AppError::Conflict(_))
    ));
    let (status, renamed_http) = patch(
        &app,
        &http_id,
        json!({"number":"  N-3  "}),
        reopened_http["updatedAt"].as_str().unwrap(),
    );
    assert_eq!(status, StatusCode::OK);
    let renamed_native = native
        .update_case(
            &native_id,
            input(json!({"number":"  N-3  "}), &reopened_native.updated_at),
        )
        .unwrap();
    assert_eq!(renamed_http["number"], renamed_native.number);
    for (config, case_id) in [(&http_config, &http_id), (&native_config, &native_id)] {
        assert_eq!(
            audit(&config.control_db, case_id).last().unwrap(),
            "case.updated"
        );
        assert_eq!(events(&config.control_db, case_id).len(), 4);
    }
}
