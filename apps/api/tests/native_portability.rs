use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use postmortem_api::{
    AppState, Config, NativeCore,
    models::CreateCase,
    portability::{PACKAGE_MEDIA_TYPE, PortableCasePackage},
    router,
};
use serde_json::Value;
use tempfile::tempdir;
use tower::ServiceExt;

#[test]
fn portable_packages_cross_the_http_native_boundary_without_a_server_in_native() {
    // Both workspaces are disposable, and neither is the user's normal case DB.
    let temp = tempdir().unwrap();
    let native = NativeCore::bootstrap(Config::for_data_dir(temp.path().join("native"))).unwrap();
    let original = native
        .create_case(CreateCase {
            name: "Native portable transport".into(),
            number: "NP-1".into(),
            examiner: "Test examiner".into(),
            description: "Disposable".into(),
        })
        .unwrap();
    let native_package = native.export_case(&original.id).unwrap();
    let parsed: PortableCasePackage = serde_json::from_slice(&native_package).unwrap();
    assert_eq!(parsed.payload.case.id, original.id);
    let http_state = AppState::bootstrap(Config::for_data_dir(temp.path().join("http"))).unwrap();
    let app = router(http_state.clone());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let response = rt
        .block_on(
            app.clone().oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/cases/import")
                    .header(header::CONTENT_TYPE, PACKAGE_MEDIA_TYPE)
                    .body(Body::from(native_package))
                    .unwrap(),
            ),
        )
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let json: Value = serde_json::from_slice(
        &rt.block_on(response.into_body().collect())
            .unwrap()
            .to_bytes(),
    )
    .unwrap();
    assert_eq!(json["sourceCount"], 0);
    let imported_id = json["case"]["id"].as_str().unwrap();
    assert_ne!(imported_id, original.id);
    let response = rt
        .block_on(
            app.oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/cases/{imported_id}/export"))
                    .body(Body::empty())
                    .unwrap(),
            ),
        )
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], PACKAGE_MEDIA_TYPE);
    let http_package = rt
        .block_on(response.into_body().collect())
        .unwrap()
        .to_bytes();
    // Native import acquires its own admission guard on a non-executor thread.
    let round_trip = native.import_case(&http_package).unwrap();
    assert_eq!(round_trip.case.name, "Native portable transport (imported)");
    assert_eq!(
        (
            round_trip.source_count,
            round_trip.file_count,
            round_trip.artifact_count
        ),
        (0, 0, 0)
    );
    assert_eq!(round_trip.warnings.len(), 2);
    assert_eq!(
        native.get_case(&round_trip.case.id).unwrap().id,
        round_trip.case.id
    );
}
