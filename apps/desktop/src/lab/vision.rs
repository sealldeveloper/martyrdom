use super::{Action, Report, Result};
use crate::safe_preview::{PreviewEvidence, SafePreview, decode_preview_for_file};
use std::{
    io::Read,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

// The inspector's automatic preview has a 1 MP ceiling. Explicit still-image
// analysis accepts larger PNG/JPEG inputs on the single bounded analysis worker.
pub(crate) fn raster(
    data: &[u8],
    name: &str,
    mime: &str,
    returned: &str,
) -> Result<image::RgbaImage> {
    if matches!(mime, "image/png" | "image/jpeg") {
        if mime != returned || data.len() > 16 * 1024 * 1024 {
            return Err("Image MIME mismatch or encoded size over 16 MiB".into());
        }
        let expected = if mime == "image/png" {
            image::ImageFormat::Png
        } else {
            image::ImageFormat::Jpeg
        };
        if image::guess_format(data).ok() != Some(expected) {
            return Err("Image signature mismatch".into());
        }
        let reader = || {
            let mut reader = image::ImageReader::with_format(std::io::Cursor::new(data), expected);
            let mut limits = image::Limits::default();
            limits.max_image_width = Some(8192);
            limits.max_image_height = Some(8192);
            limits.max_alloc = Some(128 * 1024 * 1024);
            reader.limits(limits);
            reader
        };
        let (w, h) = reader().into_dimensions().map_err(|e| e.to_string())?;
        if w == 0 || h == 0 || w > 8192 || h > 8192 || u64::from(w) * u64::from(h) > 16_000_000 {
            return Err("Image dimensions exceed analysis limits".into());
        }
        return reader()
            .decode()
            .map(|image| image.into_rgba8())
            .map_err(|e| e.to_string());
    }
    let input = PreviewEvidence {
        bytes: data,
        indexed_size: data.len() as u64,
        returned_total: data.len() as u64,
        returned_offset: 0,
        indexed_mime: mime,
        returned_mime: returned,
    };
    let SafePreview::Image(pixels) =
        decode_preview_for_file(input, name).map_err(|e| format!("Image preflight: {e:?}"))?
    else {
        return Err("Choose a supported raster image".into());
    };
    image::RgbaImage::from_raw(pixels.width, pixels.height, pixels.rgba)
        .ok_or_else(|| "Invalid image buffer".into())
}

pub(super) fn analyze(
    action: &Action,
    data: &[u8],
    name: &str,
    mime: &str,
    returned: &str,
) -> Result<Report> {
    let image = raster(data, name, mime, returned)?;
    let lines = recognize(&image, matches!(action, Action::Barcode))?;
    Ok(Report {
        lines,
        tables: vec![],
        more: false,
        sheet: None,
    })
}

pub(super) fn pdf(data: &[u8], page: u32, codes: bool) -> Result<Report> {
    use std::io::{Seek, Write};
    if !data.starts_with(b"%PDF-") || !(1..=100000).contains(&page) {
        return Err("Expected a PDF and a positive page number".into());
    }
    let mut input = tempfile::tempfile().map_err(|e| e.to_string())?;
    input
        .write_all(data)
        .and_then(|_| input.rewind())
        .map_err(|e| e.to_string())?;
    let mut cmd = Command::new("pdftoppm");
    let number = page.to_string();
    cmd.stdin(input).args([
        "-f",
        &number,
        "-l",
        &number,
        "-singlefile",
        "-scale-to",
        "1024",
        "-png",
        "-",
    ]);
    let png = super::media::invoke(cmd, 20, 16 << 20)?;
    let mut report = analyze(
        if codes {
            &Action::Barcode
        } else {
            &Action::Ocr
        },
        &png,
        "page.png",
        "image/png",
        "image/png",
    )?;
    report.lines.insert(
        0,
        format!("PDF page {page} · verify recognition against original"),
    );
    Ok(report)
}

// Pass only a normalized raster, never a user-controlled path, PDF, URL or image metadata.
pub(crate) fn recognize(image: &image::RgbaImage, codes: bool) -> Result<Vec<String>> {
    let temp = super::private_workspace().map_err(|e| e.to_string())?;
    let png = temp.path().join("image.png");
    image.save(&png).map_err(|e| e.to_string())?;
    let tool = if codes { "zbarimg" } else { "tesseract" };
    let mut cmd = Command::new(tool);
    if codes {
        cmd.args(["--quiet", "--nodbus"]).arg(&png);
    } else {
        cmd.arg(&png)
            .args(["stdout", "--psm", "6"])
            .env("OMP_THREAD_LIMIT", "2");
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Cannot start local {tool}: {e}"))?;
    let stdout = child.stdout.take().unwrap();
    let output = std::thread::spawn(move || {
        let mut buf = vec![];
        stdout.take(262145).read_to_end(&mut buf).map(|_| buf)
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() < Duration::from_secs(20) => {
                std::thread::sleep(Duration::from_millis(25))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{tool} timed out or stopped responding"));
            }
        }
    };
    let bytes = output
        .join()
        .map_err(|_| "Reader stopped")?
        .map_err(|e| e.to_string())?;
    if bytes.len() > 262144 {
        return Err("Recognition exceeded 256 KiB".into());
    }
    if codes && status.code() == Some(4) {
        return Ok(vec!["No barcode recognized".into()]);
    }
    if !status.success() {
        return Err(format!("{tool} failed: {status}"));
    }
    let mut lines: Vec<String> = String::from_utf8_lossy(&bytes)
        .lines()
        .map(str::to_owned)
        .collect();
    if lines.is_empty() {
        lines.push("No text recognized".into());
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn full_hd_still_with_mime_checks() {
        let mut png = std::io::Cursor::new(Vec::new());
        image::RgbImage::new(1920, 1080)
            .write_to(&mut png, image::ImageFormat::Png)
            .unwrap();
        let bytes = png.into_inner();
        assert_eq!(
            raster(&bytes, "capture.png", "image/png", "image/png")
                .unwrap()
                .dimensions(),
            (1920, 1080)
        );
        assert!(raster(&bytes, "capture.png", "image/png", "image/jpeg").is_err());
        assert!(raster(&bytes, "capture.jpg", "image/jpeg", "image/jpeg").is_err());
    }
    #[test]
    #[ignore = "requires pdftoppm, tesseract and a synthetic scanned PDF"]
    fn scanned_pdf() {
        let path =
            std::path::PathBuf::from(std::env::var_os("LAB_FIXTURES").unwrap()).join("scan.pdf");
        let bytes = std::fs::read(path).unwrap();
        let report = pdf(&bytes, 2, false).unwrap();
        assert!(report.lines[0].contains("page 2"));
        assert!(report.lines[1..].join(" ").contains("EVIDENCE"));
        assert!(pdf(&bytes, 3, false).is_err());
    }
    #[test]
    #[ignore = "requires local zbarimg and tesseract"]
    fn local_readers() {
        for (name, codes, needle) in [("qr", true, "Martyrdom"), ("ocr", false, "EVIDENCE")] {
            let file = std::path::PathBuf::from(std::env::var_os("LAB_FIXTURES").unwrap())
                .join(format!("{name}.png"));
            let img = image::open(file).unwrap().to_rgba8();
            let result = recognize(&img, codes).unwrap();
            assert!(result.join(" ").contains(needle), "{result:?}");
        }
    }
}
