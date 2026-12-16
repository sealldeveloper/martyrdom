use serde_json::Value;
#[test]
fn manifest_declares_expected_identity_and_outputs() {
    let value: Value = serde_json::from_str(include_str!("../technique.json")).unwrap();
    assert_eq!(value["id"], "org.martyrdom.android.activity");
    assert_eq!(value["mode"], "file");
    assert_eq!(value["executable"][0], "martyrdom-android-activity");
    let outputs = value["outputs"].as_array().unwrap();
    for expected in [
        "mobile.calendar_event",
        "mobile.application_usage",
        "media.file_record",
        "mobile.health_record",
    ] {
        assert!(outputs.iter().any(|v| v == expected));
    }
    assert_eq!(value["network"], false);
}
