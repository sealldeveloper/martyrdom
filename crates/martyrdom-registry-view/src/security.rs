use crate::HiveKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExposureDecision {
    Allow,
    Restrict(&'static str),
}

pub trait RegistryExposurePolicy: Send + Sync {
    fn decide(&self, hive_kind: HiveKind, key_path: &str, value_name: &str) -> ExposureDecision;
}

/// Conservative read-only policy. SAM and SECURITY value content is never
/// decoded into the response model. Secret-bearing paths in other hives are
/// also restricted while their key/value names, type, offsets, and lengths
/// remain available for forensic navigation.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultExposurePolicy;

impl RegistryExposurePolicy for DefaultExposurePolicy {
    fn decide(&self, hive_kind: HiveKind, key_path: &str, value_name: &str) -> ExposureDecision {
        if matches!(hive_kind, HiveKind::Sam | HiveKind::Security) {
            return ExposureDecision::Restrict("protected-hive-value");
        }

        let path = key_path.to_ascii_lowercase();
        let name = value_name.to_ascii_lowercase();
        let sensitive_path = [
            "\\policy\\secrets",
            "\\security\\policy\\secrets",
            "\\microsoft\\protect",
            "\\microsoft\\credentials",
            "\\microsoft\\vault",
            "\\credential manager",
            "\\lsa\\secrets",
        ]
        .iter()
        .any(|marker| path.contains(marker));
        let sensitive_name = [
            "ntowfpassword",
            "lmowfpassword",
            "supplementalcredentials",
            "currval",
            "oldval",
            "password",
            "passwordhash",
            "dpapiblob",
            "masterkey",
        ]
        .iter()
        .any(|marker| name == *marker || name.contains(marker));

        if sensitive_path || sensitive_name {
            ExposureDecision::Restrict("secret-bearing-registry-value")
        } else {
            ExposureDecision::Allow
        }
    }
}
