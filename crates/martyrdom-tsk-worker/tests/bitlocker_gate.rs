use std::sync::{Arc, atomic::AtomicBool};

use martyrdom_tsk_worker::{
    BackendOperation, BackendResult, BitlockerRecoveryPassword, BoundaryBackend, OperationContext,
    SourceBackend, WorkerCommand,
};

const PASSWORD: &str = "000000-000000-000000-000000-000000-000000-000000-000000";

#[test]
fn recovery_password_is_validated_and_never_serialized_or_debugged() {
    let command: WorkerCommand = serde_json::from_value(serde_json::json!({
        "type": "unlock_bitlocker",
        "request_id": "unlock-1",
        "handle": "native:volume-1",
        "volume_object_id": "volume:0:0:4096",
        "recovery_password": PASSWORD
    }))
    .unwrap();
    let serialized = serde_json::to_string(&command).unwrap();
    assert!(!serialized.contains(PASSWORD));
    assert!(serialized.contains("[REDACTED]"));
    assert!(!format!("{command:?}").contains(PASSWORD));

    for invalid in [
        "123456",
        "000001-000000-000000-000000-000000-000000-000000-000000",
        "720896-000000-000000-000000-000000-000000-000000-000000",
    ] {
        let result = BitlockerRecoveryPassword::parse(invalid.to_owned());
        assert!(result.is_err(), "accepted invalid password {invalid}");
    }
}

#[test]
fn capability_and_unlock_fail_closed_without_native_libbde() {
    let mut backend = BoundaryBackend::new();
    let context = OperationContext::new(Arc::new(AtomicBool::new(false)), Arc::new(|_| {}));
    let capabilities = backend
        .execute(BackendOperation::Capabilities, &context)
        .unwrap();
    let BackendResult::Capabilities(capabilities) = capabilities else {
        panic!("unexpected result");
    };
    assert!(!capabilities.supports_bitlocker_recovery_password);
    assert!(capabilities.bitlocker_random_access_only);
    assert!(
        capabilities
            .read_only
            .decrypted_volume_is_never_materialized
    );

    let error = backend
        .execute(
            BackendOperation::UnlockBitlocker {
                handle: "native:volume-1".into(),
                volume_object_id: "volume:0:0:4096".into(),
                recovery_password: BitlockerRecoveryPassword::parse(PASSWORD.into()).unwrap(),
            },
            &context,
        )
        .unwrap_err();
    assert!(matches!(
        error.code.as_str(),
        "NATIVE_TSK_UNAVAILABLE" | "BITLOCKER_UNAVAILABLE"
    ));
    assert!(!error.message.contains(PASSWORD));
}
