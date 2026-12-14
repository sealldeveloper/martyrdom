//! Archive adapter capability registry.
//!
//! ZIP/OOXML, TAR and GZIP are implemented in-process. RAR and 7z are
//! deliberately represented as unavailable adapters rather than shelling out
//! to an ambient executable. A future coordinator can inject sandboxed adapter
//! implementations that satisfy the same bounded member-stream contract.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerFormat {
    Zip,
    Ooxml,
    Tar,
    Gzip,
    SevenZip,
    Rar,
}

impl ContainerFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::Ooxml => "ooxml",
            Self::Tar => "tar",
            Self::Gzip => "gzip",
            Self::SevenZip => "7z",
            Self::Rar => "rar",
        }
    }

    pub const fn built_in(self) -> bool {
        matches!(self, Self::Zip | Self::Ooxml | Self::Tar | Self::Gzip)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdapterPlan {
    pub format: ContainerFormat,
    pub available: bool,
    pub implementation: &'static str,
    pub required_contract: &'static str,
}

pub fn adapter_plan(format: ContainerFormat) -> AdapterPlan {
    let (available, implementation) = match format {
        ContainerFormat::Zip | ContainerFormat::Ooxml => (true, "builtin-zip"),
        ContainerFormat::Tar => (true, "builtin-tar"),
        ContainerFormat::Gzip => (true, "builtin-gzip"),
        ContainerFormat::SevenZip => (false, "sandboxed-7z-adapter-required"),
        ContainerFormat::Rar => (false, "sandboxed-rar-adapter-required"),
    };
    AdapterPlan {
        format,
        available,
        implementation,
        required_contract: "bounded member streams; no network; no inherited environment; explicit encrypted-entry status; normalized member names; cancellation before and during reads",
    }
}
