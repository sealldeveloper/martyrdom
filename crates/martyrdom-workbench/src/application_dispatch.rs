//! Conservative native Application dispatch matching the live workbench's
//! MIME-first, generic-MIME-only filename fallback. This classifies a viewer;
//! it never authorizes a decoder, evidence read, URL, or executable content.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ApplicationViewerKind {
    Image,
    Audio,
    Video,
    Sqlite,
    Plist,
    Html,
    Registry,
    Unsupported,
}

fn normalized_mime(mime: &str) -> String {
    mime.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn generic(mime: &str) -> bool {
    matches!(
        mime,
        "" | "application/octet-stream" | "application/x-empty" | "text/plain"
    )
}

fn extension(base: &str) -> &str {
    base.rsplit_once('.')
        .filter(|(stem, extension)| !stem.is_empty() && !extension.is_empty())
        .map(|(_, extension)| extension)
        .unwrap_or("")
}

/// Return constant demuxer names, never a command argument from evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaFormat {
    pub audio_only: bool,
    pub demuxer: &'static str,
}

impl<'de> Deserialize<'de> for MediaFormat {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RawMediaFormat {
            audio_only: bool,
            demuxer: String,
        }
        let raw = RawMediaFormat::deserialize(deserializer)?;
        let demuxer = match raw.demuxer.as_str() {
            "aac" => "aac",
            "flac" => "flac",
            "mp3" => "mp3",
            "mov" => "mov",
            "ogg" => "ogg",
            "wav" => "wav",
            "matroska" => "matroska",
            "mpeg" => "mpeg",
            "avi" => "avi",
            other => {
                return Err(serde::de::Error::unknown_variant(
                    other,
                    &[
                        "aac", "flac", "mp3", "mov", "ogg", "wav", "matroska", "mpeg", "avi",
                    ],
                ));
            }
        };
        Ok(Self {
            audio_only: raw.audio_only,
            demuxer,
        })
    }
}

pub fn media_format(mime: &str, name: &str) -> Option<MediaFormat> {
    let mime = normalized_mime(mime);
    let (audio_only, demuxer) = match mime.as_str() {
        "audio/aac" => (true, "aac"),
        "audio/flac" => (true, "flac"),
        "audio/mpeg" => (true, "mp3"),
        "audio/mp4" => (true, "mov"),
        "audio/ogg" => (true, "ogg"),
        "audio/wav" | "audio/x-wav" => (true, "wav"),
        "audio/webm" => (true, "matroska"),
        "video/mp4" | "video/quicktime" => (false, "mov"),
        "video/mpeg" => (false, "mpeg"),
        "video/ogg" => (false, "ogg"),
        "video/webm" | "video/x-matroska" => (false, "matroska"),
        "video/x-msvideo" => (false, "avi"),
        other if generic(other) => {
            let lower = name.rsplit(['/', '\\']).next()?.to_ascii_lowercase();
            match extension(&lower) {
                "aac" => (true, "aac"),
                "flac" => (true, "flac"),
                "m4a" => (true, "mov"),
                "mp3" => (true, "mp3"),
                "oga" | "ogg" => (true, "ogg"),
                "wav" => (true, "wav"),
                "weba" => (true, "matroska"),
                "avi" => (false, "avi"),
                "m4v" | "mov" | "mp4" => (false, "mov"),
                "mkv" | "webm" => (false, "matroska"),
                "mpeg" | "mpg" => (false, "mpeg"),
                "ogv" => (false, "ogg"),
                _ => return None,
            }
        }
        _ => return None,
    };
    Some(MediaFormat {
        audio_only,
        demuxer,
    })
}

pub fn infer_application_viewer_kind(mime: &str, name: &str) -> ApplicationViewerKind {
    use ApplicationViewerKind as Kind;
    if let Some(format) = media_format(mime, name) {
        return if format.audio_only {
            Kind::Audio
        } else {
            Kind::Video
        };
    }
    let mime = normalized_mime(mime);
    match mime.as_str() {
        "image/bmp" | "image/gif" | "image/jpeg" | "image/png" | "image/tiff" | "image/webp" => {
            return Kind::Image;
        }
        "application/vnd.sqlite3" | "application/x-sqlite3" => return Kind::Sqlite,
        "application/x-apple-binary-plist" | "application/x-plist" | "text/x-apple-plist+xml" => {
            return Kind::Plist;
        }
        "application/xhtml+xml" | "text/html" => return Kind::Html,
        "application/x-windows-registry-hive" | "application/vnd.microsoft.registry" => {
            return Kind::Registry;
        }
        other if generic(other) => {}
        // A specifically typed but unsupported MIME must not be reinterpreted
        // using an attacker-controlled filename.
        _ => return Kind::Unsupported,
    }
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let lower = base.to_ascii_lowercase();
    match extension(&lower) {
        "bmp" | "gif" | "jpeg" | "jpg" | "png" | "tif" | "tiff" | "webp" => Kind::Image,
        "db" | "db3" | "sqlite" | "sqlite3" => Kind::Sqlite,
        "plist" => Kind::Plist,
        "htm" | "html" | "xhtml" => Kind::Html,
        "regf" => Kind::Registry,
        _ if matches!(
            lower.as_str(),
            "sam" | "security" | "software" | "system" | "ntuser.dat" | "usrclass.dat" | "default"
        ) =>
        {
            Kind::Registry
        }
        _ => Kind::Unsupported,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ApplicationViewerKind as Kind;

    #[test]
    fn trusted_mime_precedes_extension_and_specific_unsupported_blocks_fallback() {
        assert_eq!(
            infer_application_viewer_kind("image/png; charset=binary", "a.html"),
            Kind::Image
        );
        assert_eq!(
            infer_application_viewer_kind("application/pdf", "a.png"),
            Kind::Unsupported
        );
        assert_eq!(
            infer_application_viewer_kind("image/svg+xml", "a.html"),
            Kind::Unsupported
        );
        assert_eq!(
            infer_application_viewer_kind("application/x-sqlite3", "a.jpg"),
            Kind::Sqlite
        );
    }

    #[test]
    fn generic_mime_fallback_handles_windows_paths_and_all_live_families() {
        for (mime, name, expected) in [
            (
                "application/octet-stream",
                r"C:\files\portrait.TIFF",
                Kind::Image,
            ),
            ("application/x-empty", "/music/track.MP3", Kind::Audio),
            ("text/plain", "movie.MKV", Kind::Video),
            ("", "database.sqlite3", Kind::Sqlite),
            ("text/plain", "Info.PLIST", Kind::Plist),
            ("application/octet-stream", "page.xhtml", Kind::Html),
            ("application/octet-stream", "NTUSER.DAT", Kind::Registry),
            ("application/x-empty", "arbitrary.regf", Kind::Registry),
        ] {
            assert_eq!(
                infer_application_viewer_kind(mime, name),
                expected,
                "{mime} {name}"
            );
        }
    }

    #[test]
    fn unsupported_and_hidden_files_do_not_gain_a_viewer() {
        assert_eq!(infer_application_viewer_kind("", ".png"), Kind::Unsupported);
        assert_eq!(
            infer_application_viewer_kind("", "name."),
            Kind::Unsupported
        );
        assert_eq!(
            infer_application_viewer_kind("", "notes.txt"),
            Kind::Unsupported
        );
        assert_eq!(
            infer_application_viewer_kind("video/x-unknown", "movie.mp4"),
            Kind::Unsupported
        );
    }

    #[test]
    fn serde_round_trip_preserves_constant_demuxers() {
        let kind_json = serde_json::to_string(&Kind::Sqlite).unwrap();
        assert_eq!(kind_json, "\"sqlite\"");
        assert_eq!(
            serde_json::from_str::<Kind>(&kind_json).unwrap(),
            Kind::Sqlite
        );

        let format = media_format("video/webm", "clip.webm").unwrap();
        let json = serde_json::to_string(&format).unwrap();
        let decoded: MediaFormat = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, format);
        assert!(
            serde_json::from_str::<MediaFormat>(r#"{"audioOnly":false,"demuxer":"evil"}"#).is_err()
        );
    }
}
