//! Fixed local media pipelines. FFmpeg gets a seekable descriptor, not a URL.
use super::Result;
use std::{
    fs::File,
    io::{Read, Seek, Write},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub(super) fn invoke(mut cmd: Command, seconds: u64, limit: u64) -> Result<Vec<u8>> {
    let name = cmd.get_program().to_string_lossy().into_owned();
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{name}: {e}"))?;
    let pipe = child.stdout.take().unwrap();
    let output = std::thread::spawn(move || {
        let mut buf = Vec::new();
        pipe.take(limit + 1).read_to_end(&mut buf).map(|_| buf)
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(status)) => {
                return Err(format!(
                    "{name} failed ({status}); check local codec or model support"
                ));
            }
            Ok(None) if start.elapsed() < Duration::from_secs(seconds) => {
                std::thread::sleep(Duration::from_millis(30))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{name} timed out"));
            }
        }
    }
    let bytes = output
        .join()
        .map_err(|_| "Media reader stopped")?
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err("Media output limit".into());
    }
    Ok(bytes)
}
fn source(tool: &str, data: &[u8]) -> Result<Command> {
    let input = (|| -> std::io::Result<File> {
        let mut input = tempfile::tempfile()?;
        input.write_all(data)?;
        input.rewind()?;
        Ok(input)
    })()
    .map_err(|e| e.to_string())?;
    let mut cmd = Command::new(tool);
    cmd.stdin(input).args([
        "-v",
        "error",
        "-max_alloc",
        "67108864",
        "-protocol_whitelist",
        "fd",
        "-format_whitelist",
        "mov,matroska,webm,avi,mp3,wav,ogg,flac,aac,mpeg,mpegts,asf",
        "-threads",
        "2",
        "-fd",
        "0",
        "-i",
        "fd:",
    ]);
    Ok(cmd)
}
pub(crate) fn video(data: &[u8]) -> Result<(Vec<String>, image::RgbImage)> {
    let mut probe = source("ffprobe", data)?;
    probe.args([
        "-show_entries",
        "stream=codec_name,codec_type,width,height,avg_frame_rate:format=duration,format_name",
        "-of",
        "default=noprint_wrappers=1",
    ]);
    let mut lines: Vec<_> = String::from_utf8_lossy(&invoke(probe, 12, 65536)?)
        .lines()
        .map(str::to_owned)
        .collect();
    let duration = lines
        .iter()
        .find_map(|s| s.strip_prefix("duration=")?.parse::<f64>().ok())
        .filter(|d| d.is_finite() && *d > 0.)
        .unwrap_or(60.)
        .min(300.);
    let mut cmd = source("ffmpeg", data)?;
    let rate = (120. / duration).clamp(0.4, 12.);
    let filter = format!(
        "fps={rate:.6},scale=192:108:force_original_aspect_ratio=decrease,pad=192:108:(ow-iw)/2:(oh-ih)/2"
    );
    cmd.args([
        "-map",
        "0:v:0",
        "-an",
        "-sn",
        "-vf",
        &filter,
        "-frames:v",
        "120",
        "-pix_fmt",
        "rgb24",
        "-f",
        "rawvideo",
        "pipe:1",
    ]);
    const FRAME: usize = 192 * 108 * 3;
    let bytes = invoke(cmd, 40, (FRAME * 120) as u64)?;
    let frames: Vec<_> = bytes.chunks_exact(FRAME).collect();
    if frames.is_empty() {
        return Err("No decodable video frames".into());
    }
    let mut picks = vec![0];
    for (i, pair) in frames.windows(2).enumerate() {
        let delta = pair[0]
            .iter()
            .zip(pair[1])
            .step_by(9)
            .map(|(a, b)| a.abs_diff(*b) as usize)
            .sum::<usize>()
            * 9
            / FRAME;
        if delta > 35 {
            lines.push(format!(
                "Possible scene change · {:.2} s · mean sample difference {delta}",
                (i + 1) as f64 / rate
            ));
            if picks.len() < 12 {
                picks.push(i + 1);
            }
        }
    }
    for i in 0..12 {
        let n = i * frames.len() / 12;
        if picks.len() < 12 && !picks.contains(&n) {
            picks.push(n);
        }
    }
    picks.sort_unstable();
    let mut sheet = image::RgbImage::new(576, 108 * picks.len().div_ceil(3) as u32);
    lines.push(format!(
        "{} samples at {rate:.2} fps · approximate scene keyframes, up to first 300 s",
        frames.len()
    ));
    for (i, &n) in picks.iter().enumerate() {
        let frame = image::RgbImage::from_raw(192, 108, frames[n].to_vec()).unwrap();
        image::imageops::replace(
            &mut sheet,
            &frame,
            192 * (i % 3) as i64,
            108 * (i / 3) as i64,
        );
        lines.push(format!("Frame {} · {:.2} s", i + 1, n as f64 / rate));
    }
    Ok((lines, sheet))
}
fn select_model(
    configured: Option<std::ffi::OsString>,
    pick: impl FnOnce() -> Option<std::path::PathBuf>,
) -> Result<std::path::PathBuf> {
    let model = configured
        .map(std::path::PathBuf::from)
        .or_else(pick)
        .ok_or("Transcription cancelled; no model selected")?;
    if !model.is_absolute() || !model.is_file() || model.extension().is_none_or(|ext| ext != "pt") {
        return Err(
            "Choose a trusted local .pt model or set MARTYRDOM_WHISPER_MODEL to its absolute path"
                .into(),
        );
    }
    Ok(model)
}
pub(super) fn local_model() -> Result<std::path::PathBuf> {
    select_model(std::env::var_os("MARTYRDOM_WHISPER_MODEL"), || {
        rfd::FileDialog::new()
            .set_title("Select a trusted Whisper model (never select evidence)")
            .add_filter("Whisper checkpoint", &["pt"])
            .pick_file()
    })
}
pub(super) fn transcribe(data: &[u8], model: &std::path::Path) -> Result<Vec<String>> {
    let temp = super::private_workspace().map_err(|e| e.to_string())?;
    let wav = temp.path().join("clip.wav");
    normalize_audio(data, &wav)?;
    let mut cli = Command::new("whisper");
    cli.stdin(Stdio::null())
        .arg(&wav)
        .arg("--model")
        .arg(model)
        .args([
            "--device",
            "cpu",
            "--threads",
            "3",
            "--fp16",
            "False",
            "--verbose",
            "False",
            "--output_format",
            "tsv",
            "--output_dir",
        ])
        .arg(temp.path());
    invoke(cli, 300, 65536)?;
    let mut text = String::new();
    File::open(temp.path().join("clip.tsv"))
        .and_then(|f| f.take(524289).read_to_string(&mut text))
        .map_err(|e| e.to_string())?;
    transcript(&text)
}
fn normalize_audio(data: &[u8], wav: &std::path::Path) -> Result<()> {
    let mut decode = source("ffmpeg", data)?;
    decode
        .args([
            "-map",
            "0:a:0",
            "-vn",
            "-sn",
            "-t",
            "300",
            "-ac",
            "1",
            "-ar",
            "16000",
            "-c:a",
            "pcm_s16le",
        ])
        .arg(wav);
    invoke(decode, 25, 4096)?;
    Ok(())
}
fn timestamp(ms: u32) -> String {
    format!("{:02}:{:02}.{:03}", ms / 60000, (ms / 1000) % 60, ms % 1000)
}
fn transcript(text: &str) -> Result<Vec<String>> {
    if text.len() > 524288 {
        return Err("Transcript exceeds 512 KiB".into());
    }
    let mut lines = text.lines();
    if lines.next() != Some("start\tend\ttext") {
        return Err("Unrecognized Whisper TSV header".into());
    }
    let mut rows =
        vec!["Machine transcript · first 300 s · mm:ss.mmm · verify against audio".into()];
    for line in lines.filter(|s| !s.trim().is_empty()) {
        let mut fields = line.splitn(3, '\t');
        let start = fields
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or("Invalid start time")?;
        let end = fields
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or("Invalid end time")?;
        if start > end {
            return Err("Reversed transcription interval".into());
        }
        let segment = fields.next().ok_or("Missing transcript segment")?.trim();
        if !segment.is_empty() {
            rows.push(format!(
                "{} – {} · {segment}",
                timestamp(start),
                timestamp(end)
            ));
        }
    }
    if rows.len() == 1 {
        return Err("No speech recognized".into());
    }
    Ok(rows)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn model_selection_handles_cancel_and_local_paths() {
        let dir = tempfile::tempdir().unwrap();
        let checkpoint = dir.path().join("test model.pt");
        let other = dir.path().join("notes.txt");
        std::fs::write(&checkpoint, []).unwrap();
        std::fs::write(&other, []).unwrap();
        assert!(
            select_model(None, || None)
                .unwrap_err()
                .contains("cancelled")
        );
        for invalid in [other, dir.path().join("missing.pt"), "relative.pt".into()] {
            assert!(select_model(None, || Some(invalid)).is_err());
        }
        assert_eq!(
            select_model(None, || Some(checkpoint.clone())).unwrap(),
            checkpoint
        );
        assert_eq!(
            select_model(Some(checkpoint.clone().into_os_string()), || panic!(
                "unexpected picker"
            ))
            .unwrap(),
            checkpoint
        );
        assert!(select_model(Some("base.en".into()), || panic!("unexpected picker")).is_err());
    }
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
    #[test]
    fn transcript_intervals() {
        let rows = transcript("start\tend\ttext\r\n100\t63004\tExample phrase\r\n").unwrap();
        assert_eq!(rows[1], "00:00.100 – 01:03.004 · Example phrase");
        assert!(transcript("start\tend\ttext\n20\t10\tBad").is_err());
        assert!(transcript("start\tend\ttext\n0\t100\t  ").is_err());
    }
    #[test]
    #[ignore = "requires a trusted local Whisper checkpoint, espeak-ng, ffmpeg and whisper"]
    fn offline_speech_fixture() {
        assert!(
            std::env::var_os("MARTYRDOM_WHISPER_MODEL").is_some(),
            "Set the test checkpoint before starting this integration test"
        );
        check_speech(&local_model().unwrap());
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
    #[test]
    #[ignore = "requires local ffmpeg"]
    fn stereo_to_whisper_audio() {
        let mut cmd = Command::new("ffmpeg");
        cmd.args([
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=420:duration=1",
            "-ac",
            "2",
            "-ar",
            "44100",
            "-f",
            "wav",
            "pipe:1",
        ]);
        let data = invoke(cmd, 10, 256 * 1024).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.wav");
        normalize_audio(&data, &path).unwrap();
        let bytes = std::fs::read(path).unwrap();
        assert_eq!(&bytes[0..4], b"RIFF");
        assert_eq!(&bytes[22..24], &1u16.to_le_bytes());
        assert_eq!(&bytes[24..28], &16000u32.to_le_bytes());
        assert_eq!(&bytes[34..36], &16u16.to_le_bytes());
    }
    #[test]
    #[ignore = "requires local ffmpeg and ffprobe"]
    fn two_scenes() {
        let mut cmd = Command::new("ffmpeg");
        cmd.args([
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            "color=black:s=192x108:d=1",
            "-f",
            "lavfi",
            "-i",
            "color=white:s=192x108:d=1",
            "-filter_complex",
            "[0:v][1:v]concat=n=2:v=1:a=0",
            "-c:v",
            "ffv1",
            "-f",
            "matroska",
            "pipe:1",
        ]);
        let data = invoke(cmd, 10, 1024 * 1024).unwrap();
        let (lines, sheet) = video(&data).unwrap();
        assert!(lines.iter().any(|l| l.contains("scene change")));
        assert_eq!(sheet.width(), 576);
    }
}
