use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::PathBuf;
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.windows.efs-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Deserialize)]
pub struct InputMessage {
    pub input_id: String,
    #[serde(default)]
    pub object_id: Option<Value>,
    pub staged_path: PathBuf,
    #[serde(default)]
    pub companions: Vec<PathBuf>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
}
#[derive(Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}
#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
}
#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct DerivedFile {
    pub path: PathBuf,
    pub relative_path: String,
    pub name: String,
    pub relationship: String,
    pub parent_container: String,
    pub size: u64,
    pub sha256: String,
}
#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}
#[derive(Clone, Serialize, PartialEq, Eq, Debug)]
pub struct RecoveryStats {
    pub artifacts: u64,
    pub derived_files: u64,
    pub warnings: u64,
    pub ciphertext_bytes: u64,
    pub plaintext_bytes: u64,
    pub cancelled: bool,
}

pub struct RecoveryConfig {
    pub(crate) private_key: Option<Zeroizing<Vec<u8>>>,
    pub(crate) pem: bool,
    pub(crate) pfx_password: Option<Zeroizing<String>>,
    pub(crate) private_key_password: Option<Zeroizing<String>>,
    pub output_directory: PathBuf,
    pub output_name: Option<String>,
    pub logical_size: Option<u64>,
    pub thumbprint: Option<Vec<u8>>,
    pub max_input_bytes: u64,
}
impl RecoveryConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        let o = v
            .as_object()
            .ok_or_else(|| PluginError::InvalidConfig("config must be an object".into()))?;
        const ALLOWED: &[&str] = &[
            "privateKeyPkcs8Pem",
            "privateKeyPkcs8Hex",
            "pfxPassword",
            "privateKeyPassword",
            "outputDirectory",
            "outputName",
            "logicalSize",
            "thumbprintHex",
            "maxInputBytes",
        ];
        if o.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig(
                "unsupported config property".into(),
            ));
        }
        let private_key_password = o
            .get("privateKeyPassword")
            .map(|value| {
                value
                    .as_str()
                    .filter(|s| s.len() <= 1024 && !s.contains('\0'))
                    .map(|s| Zeroizing::new(s.to_owned()))
                    .ok_or_else(|| {
                        PluginError::InvalidConfig(
                            "privateKeyPassword must be a bounded string".into(),
                        )
                    })
            })
            .transpose()?;
        if private_key_password.is_some()
            && (!o.contains_key("privateKeyPkcs8Pem")
                || o.contains_key("privateKeyPkcs8Hex")
                || o.contains_key("pfxPassword"))
        {
            return Err(PluginError::InvalidConfig(
                "encrypted PKCS#8 requires only privateKeyPkcs8Pem and privateKeyPassword".into(),
            ));
        }
        let pfx_password = o
            .get("pfxPassword")
            .map(|value| {
                value
                    .as_str()
                    .filter(|s| s.len() <= 1024 && !s.contains('\0'))
                    .map(|s| Zeroizing::new(s.to_owned()))
                    .ok_or_else(|| {
                        PluginError::InvalidConfig("pfxPassword must be a bounded string".into())
                    })
            })
            .transpose()?;
        if pfx_password.is_some()
            && (o.contains_key("privateKeyPkcs8Pem") || o.contains_key("privateKeyPkcs8Hex"))
        {
            return Err(PluginError::InvalidConfig(
                "PFX and PKCS#8 key modes are exclusive".into(),
            ));
        }
        let (private_key, pem) = match (o.get("privateKeyPkcs8Pem"), o.get("privateKeyPkcs8Hex")) {
            (Some(_), Some(_)) => {
                return Err(PluginError::InvalidConfig(
                    "supply one private key form".into(),
                ));
            }
            (Some(x), None) => (
                Some(Zeroizing::new(
                    x.as_str()
                        .filter(|s| s.len() <= 65536)
                        .ok_or_else(|| {
                            PluginError::InvalidConfig(
                                "privateKeyPkcs8Pem must be a bounded string".into(),
                            )
                        })?
                        .as_bytes()
                        .to_vec(),
                )),
                true,
            ),
            (None, Some(x)) => {
                let s = x.as_str().filter(|s| s.len() <= 131072).ok_or_else(|| {
                    PluginError::InvalidConfig("privateKeyPkcs8Hex must be bounded hex".into())
                })?;
                (
                    Some(Zeroizing::new(hex::decode(s).map_err(|_| {
                        PluginError::InvalidConfig("privateKeyPkcs8Hex is invalid".into())
                    })?)),
                    false,
                )
            }
            _ if pfx_password.is_some() => (None, false),
            _ => {
                return Err(PluginError::InvalidConfig(
                    "a PKCS#8 private key or PFX password is required".into(),
                ));
            }
        };
        let output_directory = o
            .get("outputDirectory")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| PluginError::InvalidConfig("outputDirectory is required".into()))?;
        let output_name = o
            .get("outputName")
            .map(|x| {
                x.as_str()
                    .filter(|s| !s.is_empty() && s.len() <= 255)
                    .map(str::to_owned)
                    .ok_or_else(|| PluginError::InvalidConfig("outputName is invalid".into()))
            })
            .transpose()?;
        let logical_size = o
            .get("logicalSize")
            .map(|x| {
                x.as_u64()
                    .filter(|n| *n <= 2 * 1024 * 1024 * 1024)
                    .ok_or_else(|| PluginError::InvalidConfig("logicalSize is invalid".into()))
            })
            .transpose()?;
        let max_input_bytes = o
            .get("maxInputBytes")
            .map(|x| {
                x.as_u64()
                    .filter(|n| *n >= 512 && *n <= 2 * 1024 * 1024 * 1024)
                    .ok_or_else(|| PluginError::InvalidConfig("maxInputBytes is invalid".into()))
            })
            .transpose()?
            .unwrap_or(512 * 1024 * 1024);
        let thumbprint = o
            .get("thumbprintHex")
            .map(|x| {
                let s = x.as_str().ok_or_else(|| {
                    PluginError::InvalidConfig("thumbprintHex must be hex".into())
                })?;
                let b = hex::decode(s)
                    .map_err(|_| PluginError::InvalidConfig("thumbprintHex must be hex".into()))?;
                if !(16..=64).contains(&b.len()) {
                    return Err(PluginError::InvalidConfig(
                        "thumbprintHex length is invalid".into(),
                    ));
                }
                Ok(b)
            })
            .transpose()?;
        Ok(Self {
            private_key,
            pem,
            pfx_password,
            private_key_password,
            output_directory,
            output_name,
            logical_size,
            thumbprint,
            max_input_bytes,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("unsupported input: {0}")]
    UnsupportedInput(String),
    #[error("invalid output directory: {0}")]
    InvalidOutputDirectory(String),
    #[error("EFS recovery failed: {0}")]
    Recovery(String),
    #[error("operation cancelled")]
    Cancelled,
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON failure: {0}")]
    Json(#[from] serde_json::Error),
    #[error("protocol output exceeded {0} bytes")]
    ProtocolOutputLimit(u64),
}
impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::InvalidOutputDirectory(_) => "INVALID_OUTPUT_DIRECTORY",
            Self::Recovery(_) => "RECOVERY_FAILED",
            Self::Cancelled => "CANCELLED",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "PROTOCOL_ERROR",
            Self::ProtocolOutputLimit(_) => "OUTPUT_LIMIT",
        }
    }
    pub fn recoverable(&self) -> bool {
        matches!(
            self,
            Self::UnsupportedInput(_) | Self::Recovery(_) | Self::Cancelled
        )
    }
}
