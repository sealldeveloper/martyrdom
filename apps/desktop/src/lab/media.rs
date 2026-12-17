//! Bounded local media tools; native Whisper model picker stays in desktop UI.
#[allow(unused_imports)]
pub use martyrdom_workbench::lab::media::*;

pub(super) fn local_model() -> super::Result<std::path::PathBuf> {
    select_model(std::env::var_os("MARTYRDOM_WHISPER_MODEL"), || {
        rfd::FileDialog::new()
            .set_title("Select a trusted Whisper model (never select evidence)")
            .add_filter("Whisper checkpoint", &["pt"])
            .pick_file()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    #[ignore = "requires isolated X11 display and scripts/test_model_picker_linux.sh"]
    fn native_model_picker() {
        assert!(std::env::var_os("MARTYRDOM_WHISPER_MODEL").is_none());
        let expected = std::path::PathBuf::from(std::env::var_os("LAB_PICKER_FIXTURE").unwrap());
        assert!(local_model().unwrap_err().contains("cancelled"));
        let selected = local_model().unwrap();
        assert_eq!(selected, expected);
        if std::env::var_os("LAB_PICKER_SPEECH").is_some() {
            check_speech(&selected);
        }
    }

    fn check_speech(model: &std::path::Path) {
        let mut speech = Command::new("espeak-ng");
        speech.args([
            "--stdout",
            "-v",
            "en-us",
            "-s",
            "135",
            "The quick brown fox jumps over the lazy dog.",
        ]);
        let audio = invoke(speech, 10, 1024 * 1024).unwrap();
        let rows = transcribe(&audio, model).unwrap();
        let text = rows[1..].join(" ").to_ascii_lowercase();
        assert!(
            text.contains("fox") && text.contains("dog") && text.contains("00:"),
            "{text}"
        );
    }
}
