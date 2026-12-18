//! Typed error model for headless workbench engines.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkbenchErrorKind {
    InvalidArgument,
    NotFound,
    BadRequest,
    Conflict,
    RangeNotSatisfiable,
    PayloadTooLarge,
    Unavailable,
    Canceled,
    Io,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkbenchError {
    pub kind: WorkbenchErrorKind,
    pub message: String,
}

impl WorkbenchError {
    pub fn new(kind: WorkbenchErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn canceled() -> Self {
        Self::new(WorkbenchErrorKind::Canceled, "Operation canceled")
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(WorkbenchErrorKind::NotFound, message)
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(WorkbenchErrorKind::BadRequest, message)
    }

    pub fn invalid_arg(message: impl Into<String>) -> Self {
        Self::new(WorkbenchErrorKind::InvalidArgument, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(WorkbenchErrorKind::Conflict, message)
    }

    pub fn range_not_satisfiable(message: impl Into<String>) -> Self {
        Self::new(WorkbenchErrorKind::RangeNotSatisfiable, message)
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(WorkbenchErrorKind::Unavailable, message)
    }

    pub fn payload_too_large(message: impl Into<String>) -> Self {
        Self::new(WorkbenchErrorKind::PayloadTooLarge, message)
    }

    pub fn io(message: impl Into<String>) -> Self {
        Self::new(WorkbenchErrorKind::Io, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(WorkbenchErrorKind::Internal, message)
    }

    /// Best-effort classifier for legacy string-typed workbench errors.
    pub fn from_message(msg: impl Into<String>) -> Self {
        let message = msg.into();
        let lower = message.to_ascii_lowercase();
        let kind = if lower.contains("cancel") {
            WorkbenchErrorKind::Canceled
        } else if lower.contains("not found")
            || lower.contains("no longer present")
            || lower.contains("does not exist")
            || lower.contains("no such file")
        {
            WorkbenchErrorKind::NotFound
        } else if lower.contains("exceeds")
            || lower.contains("too large")
            || lower.contains("payload too large")
            || lower.contains("size limit")
            || lower.contains("memory limit")
            || lower.contains("supports up to")
            || lower.contains("resource_limit")
        {
            WorkbenchErrorKind::PayloadTooLarge
        } else if lower.contains("range not satisfiable")
            || lower.contains("out of range")
            || lower.contains("offset beyond")
        {
            WorkbenchErrorKind::RangeNotSatisfiable
        } else if lower.contains("unavailable")
            || lower.contains("requires ")
            || lower.contains("linux-only")
            || lower.contains("disabled")
            || lower.contains("not supported")
            || lower.contains("unsupported")
            || lower.contains("not implemented")
        {
            WorkbenchErrorKind::Unavailable
        } else if lower.contains("conflict")
            || lower.contains("outside registered evidence")
            || lower.contains("already exists")
            || lower.contains("no overwrite")
            || lower.contains("changed during")
            || lower.contains("scope changed")
            || lower.contains("incomplete or changed")
            || lower.contains("inconsistent evidence")
            || lower.contains("lacked a stable watermark")
        {
            WorkbenchErrorKind::Conflict
        } else if lower.contains("invalid")
            || lower.contains("is required")
            || lower.contains("are required")
            || lower.contains("must be")
            || lower.contains("select a ")
            || lower.contains("select two ")
            || lower.contains("unsafe ")
            || lower.contains("choose an existing")
            || lower.contains("not a plain directory")
            || lower.contains("reparse point")
        {
            WorkbenchErrorKind::InvalidArgument
        } else if lower.contains("bad request")
            || lower.contains("empty file")
            || lower.contains("unknown file size")
            || lower.contains("unknown size")
            || lower.contains("cannot extract links")
        {
            WorkbenchErrorKind::BadRequest
        } else if lower.contains("i/o error")
            || lower.contains("io error")
            || lower.contains("cannot write")
            || lower.contains("cannot read")
            || lower.contains("cannot create")
            || lower.contains("cannot remove")
            || lower.contains("cannot inspect")
            || lower.contains("cannot finish")
            || lower.contains("permission denied")
        {
            WorkbenchErrorKind::Io
        } else {
            WorkbenchErrorKind::Internal
        };
        Self { kind, message }
    }
}

impl fmt::Display for WorkbenchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for WorkbenchError {}

impl From<WorkbenchError> for String {
    fn from(err: WorkbenchError) -> Self {
        err.message
    }
}

impl From<std::io::Error> for WorkbenchError {
    fn from(err: std::io::Error) -> Self {
        let kind = match err.kind() {
            std::io::ErrorKind::NotFound => WorkbenchErrorKind::NotFound,
            std::io::ErrorKind::AlreadyExists => WorkbenchErrorKind::Conflict,
            _ => WorkbenchErrorKind::Io,
        };
        Self {
            kind,
            message: err.to_string(),
        }
    }
}

impl From<martyrdom_api::AppError> for WorkbenchError {
    fn from(err: martyrdom_api::AppError) -> Self {
        let kind = match &err {
            martyrdom_api::AppError::NotFound(_) => WorkbenchErrorKind::NotFound,
            martyrdom_api::AppError::BadRequest(_) => WorkbenchErrorKind::BadRequest,
            martyrdom_api::AppError::Conflict(_) => WorkbenchErrorKind::Conflict,
            martyrdom_api::AppError::RangeNotSatisfiable(_) => {
                WorkbenchErrorKind::RangeNotSatisfiable
            }
            martyrdom_api::AppError::PayloadTooLarge(_) => WorkbenchErrorKind::PayloadTooLarge,
            martyrdom_api::AppError::Unavailable(_) => WorkbenchErrorKind::Unavailable,
            martyrdom_api::AppError::Io(io_err) => match io_err.kind() {
                std::io::ErrorKind::NotFound => WorkbenchErrorKind::NotFound,
                std::io::ErrorKind::AlreadyExists => WorkbenchErrorKind::Conflict,
                _ => WorkbenchErrorKind::Io,
            },
            martyrdom_api::AppError::Sqlite(_)
            | martyrdom_api::AppError::DuckDb(_)
            | martyrdom_api::AppError::Json(_)
            | martyrdom_api::AppError::Task(_)
            | martyrdom_api::AppError::Internal(_) => WorkbenchErrorKind::Internal,
        };
        Self {
            kind,
            message: err.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_app_errors_and_io_errors() {
        assert_eq!(
            WorkbenchError::from(martyrdom_api::AppError::NotFound("file".into())).kind,
            WorkbenchErrorKind::NotFound
        );
        assert_eq!(
            WorkbenchError::from(martyrdom_api::AppError::BadRequest("bad".into())).kind,
            WorkbenchErrorKind::BadRequest
        );
        assert_eq!(
            WorkbenchError::from(martyrdom_api::AppError::Conflict("conflict".into())).kind,
            WorkbenchErrorKind::Conflict
        );
        assert_eq!(
            WorkbenchError::from(martyrdom_api::AppError::RangeNotSatisfiable("eof".into())).kind,
            WorkbenchErrorKind::RangeNotSatisfiable
        );
        assert_eq!(
            WorkbenchError::from(martyrdom_api::AppError::PayloadTooLarge("big".into())).kind,
            WorkbenchErrorKind::PayloadTooLarge
        );
        assert_eq!(
            WorkbenchError::from(martyrdom_api::AppError::Unavailable("off".into())).kind,
            WorkbenchErrorKind::Unavailable
        );
        assert_eq!(
            WorkbenchError::from(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "missing"
            ))
            .kind,
            WorkbenchErrorKind::NotFound
        );
        assert_eq!(
            WorkbenchError::from(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "exists"
            ))
            .kind,
            WorkbenchErrorKind::Conflict
        );
        assert_eq!(
            WorkbenchError::from(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "denied"
            ))
            .kind,
            WorkbenchErrorKind::Io
        );
    }

    #[test]
    fn classifies_legacy_messages() {
        assert_eq!(
            WorkbenchError::from_message("Extraction canceled").kind,
            WorkbenchErrorKind::Canceled
        );
        assert_eq!(
            WorkbenchError::from_message("File not found: abc").kind,
            WorkbenchErrorKind::NotFound
        );
        assert_eq!(
            WorkbenchError::from_message("Structured preview exceeds size limit").kind,
            WorkbenchErrorKind::PayloadTooLarge
        );
        assert_eq!(
            WorkbenchError::from_message("Expanded property list too large").kind,
            WorkbenchErrorKind::PayloadTooLarge
        );
        assert_eq!(
            WorkbenchError::from_message("Extraction requires a disk image source").kind,
            WorkbenchErrorKind::Unavailable
        );
        assert_eq!(
            WorkbenchError::from_message("Live memory snapshots are linux-only").kind,
            WorkbenchErrorKind::Unavailable
        );
        assert_eq!(
            WorkbenchError::from_message("Path is outside registered evidence root").kind,
            WorkbenchErrorKind::Conflict
        );
        assert_eq!(
            WorkbenchError::from_message("Cannot create /tmp/x (no overwrite): File exists").kind,
            WorkbenchErrorKind::Conflict
        );
        assert_eq!(
            WorkbenchError::from_message("Invalid destination path").kind,
            WorkbenchErrorKind::InvalidArgument
        );
        assert_eq!(
            WorkbenchError::from_message("Unexpected internal failure").kind,
            WorkbenchErrorKind::Internal
        );
    }
}
