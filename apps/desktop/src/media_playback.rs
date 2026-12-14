//! User-initiated Application playback. The helper receives a single complete
//! evidence snapshot over stdin. It never receives a path, URL or case metadata.
//! This is process separation and protocol restriction, not an OS sandbox.
use crate::application_dispatch::{MediaFormat, media_format};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const MAX_BYTES: u64 = 4 * 1024 * 1024;
const PLAYER_ERROR: &str = "Local playback failed. Check the media, codec, output device and ffplay installation. Some containers require seekable input and cannot play over stdin.";
const TIMEOUT: Duration = Duration::from_secs(30 * 60);
type Outcome = Result<(), &'static str>;

#[derive(Clone)]
pub struct Clip {
    format: MediaFormat,
    bytes: Arc<Vec<u8>>,
}

impl Clip {
    pub fn prepare(
        mime: &str,
        name: &str,
        indexed_size: Option<u64>,
        returned_mime: &str,
        offset: u64,
        total: u64,
        bytes: Vec<u8>,
    ) -> Result<Self, &'static str> {
        let format = media_format(mime, name).ok_or("Unsupported media format.")?;
        if !(1..=MAX_BYTES).contains(&total)
            || Some(total) != indexed_size
            || offset != 0
            || bytes.len() as u64 != total
            || mime != returned_mime
        {
            return Err("Media changed or was incomplete; no playback is available.");
        }
        Ok(Self {
            format,
            bytes: Arc::new(bytes),
        })
    }

    pub fn play_label(&self) -> &'static str {
        if self.format.audio_only {
            "Play audio"
        } else {
            "Play video"
        }
    }
}

// Do not search PATH, the workspace, or the application's current directory.
fn executable() -> Option<PathBuf> {
    #[cfg(windows)]
    let paths = [std::env::current_exe().ok()?.with_file_name("ffplay.exe")];
    #[cfg(target_os = "macos")]
    let paths = [
        PathBuf::from("/opt/homebrew/bin/ffplay"),
        PathBuf::from("/usr/local/bin/ffplay"),
    ];
    #[cfg(not(any(windows, target_os = "macos")))]
    let paths = [PathBuf::from("/usr/bin/ffplay")];
    paths.into_iter().find(|p| p.is_absolute() && p.is_file())
}

fn player_command(path: &Path, format: MediaFormat) -> Command {
    let mut cmd = Command::new(path);
    // Avoid inherited FFREPORT, SDL disk output, case environment and loader overrides.
    cmd.env_clear();
    for key in [
        "HOME",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "XDG_RUNTIME_DIR",
        "SystemRoot",
        "USERPROFILE",
    ] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    if let Some(parent) = path.parent() {
        cmd.current_dir(parent);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW (no console)
    }
    let whitelist = match format.demuxer {
        "mov" => "mov,mp4,m4a,3gp,3g2,mj2",
        "matroska" => "matroska,webm",
        other => other,
    };
    cmd.args([
        "-hide_banner",
        "-nostats",
        "-loglevel",
        "error",
        "-autoexit",
        "-sn",
        "-max_alloc",
        "67108864",
        "-max_pixels",
        "8388608",
        "-threads",
        "2",
        "-protocol_whitelist",
        "pipe",
        "-format_whitelist",
        whitelist,
        "-f",
        format.demuxer,
    ]);
    if format.demuxer == "mov" {
        cmd.args(["-enable_drefs", "0", "-use_absolute_path", "0"]);
    }
    if format.audio_only {
        cmd.args(["-nodisp", "-vn"]);
    } else {
        cmd.args([
            "-window_title",
            "Martyrdom local media",
            "-x",
            "960",
            "-y",
            "540",
        ]);
    }
    cmd.args(["-i", "pipe:0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    cmd
}

struct Reap(Child);
impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn supervise(mut command: Command, clip: Clip, stop: mpsc::Receiver<()>) -> Outcome {
    if stop.try_recv() != Err(mpsc::TryRecvError::Empty) {
        return Ok(());
    }
    let mut child = Reap(command.spawn().map_err(|_| PLAYER_ERROR)?);
    let mut input = child.0.stdin.take().ok_or(PLAYER_ERROR)?;
    let mut errors = child.0.stderr.take().ok_or(PLAYER_ERROR)?;
    // Don't block cancellation on pipe backpressure. ffplay can exit successfully
    // even on decode failure; drain errors without storing/displaying their text.
    let drain = thread::Builder::new()
        .spawn(move || io::copy(&mut errors, &mut io::sink()))
        .map_err(|_| PLAYER_ERROR)?;
    let write = thread::Builder::new()
        .spawn(move || input.write_all(&clip.bytes))
        .map_err(|_| PLAYER_ERROR)?;
    let started = Instant::now();
    let result = loop {
        match child.0.try_wait() {
            Ok(Some(status)) if status.success() => break Ok(()),
            Ok(Some(_)) | Err(_) => break Err(PLAYER_ERROR),
            Ok(None) => {}
        }
        if started.elapsed() >= TIMEOUT {
            break Err("Playback stopped at the 30-minute safety limit.");
        }
        if stop.recv_timeout(Duration::from_millis(40)) != Err(mpsc::RecvTimeoutError::Timeout) {
            break Ok(());
        }
    };
    drop(child); // kill and reap before joining either pipe, even on timeout
    let written = matches!(write.join(), Ok(Ok(())));
    let clean = matches!(drain.join(), Ok(Ok(0)));
    result?;
    if written && clean {
        Ok(())
    } else {
        Err(PLAYER_ERROR)
    }
}

#[derive(Default)]
pub struct Player {
    stop: Option<mpsc::Sender<()>>,
    task: Option<JoinHandle<Outcome>>,
    pub error: Option<&'static str>,
}

impl Player {
    pub fn busy(&self) -> bool {
        self.task.is_some()
    }

    pub fn start(&mut self, clip: Clip) {
        if self.busy() {
            return;
        }
        self.error = None;
        let (tx, rx) = mpsc::channel();
        let task = thread::Builder::new()
            .name("local-media".into())
            .spawn(move || {
                let path = executable().ok_or(
                    "Playback unavailable. Install ffplay in the platform's supported location.",
                )?;
                supervise(player_command(&path, clip.format), clip, rx)
            });
        match task {
            Ok(handle) => {
                self.task = Some(handle);
                self.stop = Some(tx);
            }
            Err(_) => self.error = Some(PLAYER_ERROR),
        }
    }

    pub fn stop(&mut self) {
        self.stop = None; // disconnect wakes the supervisor without blocking the UI
        self.error = None;
    }

    pub fn poll(&mut self) {
        if self.task.as_ref().is_some_and(JoinHandle::is_finished)
            && let Some(task) = self.task.take()
        {
            let result = task.join().unwrap_or(Err(PLAYER_ERROR));
            // A cancelled request cannot post an error to another selection.
            if self.stop.take().is_some() {
                self.error = result.err();
            }
        }
    }
}

impl Drop for Player {
    fn drop(&mut self) {
        self.stop();
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_a_single_complete_nonempty_matching_read() {
        let valid = |size, mime, offset, total, len| {
            Clip::prepare(
                "audio/wav",
                "sample",
                size,
                mime,
                offset,
                total,
                vec![0; len],
            )
            .is_ok()
        };
        assert!(valid(Some(4), "audio/wav", 0, 4, 4));
        assert!(!valid(None, "audio/wav", 0, 4, 4));
        assert!(!valid(Some(4), "video/mp4", 0, 4, 4));
        assert!(!valid(Some(4), "audio/wav", 1, 4, 4));
        assert!(!valid(Some(4), "audio/wav", 0, 3, 3));
        assert!(!valid(Some(4), "audio/wav", 0, 4, 3));
        assert!(!valid(Some(0), "audio/wav", 0, 0, 0));
        assert!(!valid(
            Some(MAX_BYTES + 1),
            "audio/wav",
            0,
            MAX_BYTES + 1,
            MAX_BYTES as usize + 1
        ));
    }

    #[test]
    fn live_media_allowlist_forces_a_single_demuxer_and_pipe_only() {
        for (mime, demuxer) in [
            ("audio/aac", "aac"),
            ("audio/flac", "flac"),
            ("audio/mpeg", "mp3"),
            ("audio/mp4", "mov"),
            ("audio/ogg", "ogg"),
            ("audio/wav", "wav"),
            ("audio/x-wav", "wav"),
            ("audio/webm", "matroska"),
            ("video/mp4", "mov"),
            ("video/mpeg", "mpeg"),
            ("video/ogg", "ogg"),
            ("video/quicktime", "mov"),
            ("video/webm", "matroska"),
            ("video/x-matroska", "matroska"),
            ("video/x-msvideo", "avi"),
        ] {
            let format = media_format(mime, "https://invalid.example/private.mp3").unwrap();
            assert_eq!(format.demuxer, demuxer);
            assert_eq!(format.audio_only, mime.starts_with("audio/"));
            let cmd = player_command(Path::new("/test/ffplay"), format);
            let args: Vec<_> = cmd.get_args().map(|s| s.to_str().unwrap()).collect();
            assert!(args.ends_with(&["-i", "pipe:0"]));
            assert!(args.windows(2).any(|p| p == ["-f", demuxer]));
            assert!(
                args.windows(2)
                    .any(|p| p == ["-protocol_whitelist", "pipe"])
            );
            assert!(args.windows(2).any(|p| p[0] == "-format_whitelist" && p[1].split(',').next() == Some(demuxer)));
            assert!(args.iter().all(|arg| !arg.contains("private")));
            if demuxer == "mov" {
                assert!(args.windows(2).any(|p| p == ["-enable_drefs", "0"]));
            }
        }
        assert_eq!(
            media_format("text/plain", "clip.M4A"),
            media_format("AUDIO/MP4; charset=x", "")
        );
        assert!(media_format("application/x-mpegurl", "clip.mp4").is_none());
        assert!(media_format("", ".mp4").is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires Linux ffmpeg + ffplay, libvpx and SDL dummy devices"]
    fn synthetic_pipe_playback_and_malformed_input() {
        for (mime, source, codec, container) in [
            ("audio/wav", "sine=duration=0.1", "pcm_s16le", "wav"),
            (
                "video/webm",
                "color=black:duration=0.1:size=96x96",
                "libvpx",
                "webm",
            ),
        ] {
            let generated = Command::new("/usr/bin/ffmpeg")
                .args([
                    "-nostdin",
                    "-loglevel",
                    "error",
                    "-f",
                    "lavfi",
                    "-i",
                    source,
                    "-c",
                    codec,
                    "-f",
                    container,
                    "pipe:1",
                ])
                .output()
                .unwrap();
            assert!(generated.status.success());
            for (bytes, valid) in [(generated.stdout, true), (vec![0; 512], false)] {
                let size = bytes.len() as u64;
                let clip = Clip::prepare(mime, "", Some(size), mime, 0, size, bytes).unwrap();
                let mut cmd = player_command(&executable().unwrap(), clip.format);
                cmd.env("SDL_AUDIODRIVER", "dummy")
                    .env("SDL_VIDEODRIVER", "dummy");
                let (_tx, rx) = mpsc::channel();
                assert_eq!(supervise(cmd, clip, rx).is_ok(), valid, "{mime}");
            }
        }
    }

    #[test]
    fn cancelled_before_spawn_never_launches_a_helper() {
        let (tx, rx) = mpsc::channel();
        drop(tx);
        let clip = Clip::prepare("video/mp4", "", Some(1), "video/mp4", 0, 1, vec![1]).unwrap();
        assert_eq!(
            supervise(Command::new("not-a-real-helper"), clip, rx),
            Ok(())
        );
    }
}
