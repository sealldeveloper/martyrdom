use martyrdom_recovery::{Input, Result, run};
use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
fn execute(i: &Input, cmd: &mut Command, stage: &str) -> Result {
    let mut child = cmd
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Cannot start {stage}: {e}"))?;
    let now = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                return Err(format!("{stage} failed: {status}").into());
            }
            return Ok(());
        }
        if i.check().is_err() || now.elapsed() > Duration::from_secs(1650) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Transcription cancelled or timed out".into());
        }
        std::thread::sleep(Duration::from_millis(100))
    }
}
fn main() -> Result {
    run(|i| {
        let model = PathBuf::from(
            std::env::var_os("MARTYRDOM_WHISPER_MODEL")
                .ok_or("Set MARTYRDOM_WHISPER_MODEL to an absolute local whisper.cpp model path")?,
        );
        if !model.is_absolute() || !model.is_file() {
            return Err("Missing local Whisper model".into());
        }
        let dir = tempfile::tempdir()?;
        let wav = dir.path().join("audio.wav");
        let out = dir.path().join("result");
        // Only allow the supplied stream as decoder input; no playlist or network fetches.
        execute(
            i,
            Command::new("ffmpeg")
                .stdin(fs::File::open(&i.path)?)
                .args([
                    "-nostdin",
                    "-v",
                    "error",
                    "-protocol_whitelist",
                    "pipe",
                    "-i",
                    "pipe:0",
                    "-map",
                    "0:a:0",
                    "-vn",
                    "-ac",
                    "1",
                    "-ar",
                    "16000",
                    "-t",
                    "3601",
                    "-c:a",
                    "pcm_s16le",
                ])
                .arg(&wav),
            "ffmpeg",
        )?;
        if wav.metadata()?.len() > 3600 * 32000 + 1024 {
            i.warn("Audio exceeds one hour; only the first 3601 seconds were decoded")
        }
        execute(
            i,
            Command::new("whisper-cli")
                .stdin(Stdio::null())
                .arg("-m")
                .arg(&model)
                .arg("-f")
                .arg(wav)
                .args(["-l", "auto", "-oj", "-of"])
                .arg(&out),
            "whisper-cli",
        )?;
        let path = out.with_extension("json");
        if path.metadata()?.len() > 32 << 20 {
            return Err("Transcript exceeds output limit".into());
        }
        let data: Value = serde_json::from_slice(&fs::read(path)?)?;
        for (n, s) in data["transcription"]
            .as_array()
            .ok_or("Invalid transcript")?
            .iter()
            .enumerate()
        {
            let a = s["offsets"]["from"]
                .as_u64()
                .ok_or("Missing start offset")?;
            let b = s["offsets"]["to"].as_u64().ok_or("Missing end offset")?;
            if b < a {
                return Err("Invalid segment range".into());
            }
            let text = s["text"].as_str().ok_or("Missing transcript text")?.trim();
            if text.is_empty() {
                continue;
            }
            i.record("audio.transcript","Media",None,json!({"start_ms":a,"end_ms":b,"text":text,"language":data["result"]["language"],"model":model.file_name().and_then(|n|n.to_str())}),json!({"segment_index":n}))?
        }
        Ok(())
    })
}
