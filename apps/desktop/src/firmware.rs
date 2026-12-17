//! Offline, Linux-only firmware import. Tools never get a writable host directory.
use eframe::egui;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{self, Read, Write, Seek, SeekFrom},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc::{self, Receiver},
    time::{Duration, UNIX_EPOCH},
};

mod inventory;
mod overlay;
const LIMIT: u64 = 512 * 1024 * 1024;
fn invalid(reason: &str) -> io::Error { io::Error::other(reason) }

fn tool(image: &Path, args: &[&str], limit: u64) -> io::Result<Vec<u8>> {
    let mut command = Command::new("/usr/bin/timeout");
    command.env_clear().env("PATH", "/usr/bin").env("HOME", "/tmp").env("LC_ALL", "C")
        .args(["-k", "2", "120", "/usr/bin/prlimit", "--as=805306368", "--cpu=90", "--core=0", "--",
            "/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib64", "/lib64", "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/bin", "/bin", "--dev", "/dev", "--size", "536870912", "--tmpfs", "/tmp"]);
    if matches!(args.last(), Some(&"JFFS2" | &"UBIFS" | &"UBI")) {
        let readers = std::env::var_os("MARTYRDOM_FIRMWARE_READERS").map(PathBuf::from).unwrap_or_default();
        let script = if args.last() == Some(&"JFFS2") { "jefferson" } else { "ubireader_extract_files" };
        if !readers.is_absolute() || !readers.join("bin").join(script).is_file() {
            return Err(invalid(&format!("Set MARTYRDOM_FIRMWARE_READERS to a trusted installation containing bin/{script}")));
        }
        command.arg("--ro-bind").arg(readers).arg("/readers");
    }
    let mut child = command.arg("--ro-bind").arg(image).args(["/image", "--chdir", "/tmp", "--"]).args(args).arg("/image")
        .stdin(Stdio::null()).stderr(Stdio::null()).stdout(Stdio::piped()).spawn()?;
    let mut data = Vec::new();
    let result = child.stdout.take().unwrap().take(limit + 1).read_to_end(&mut data);
    let status = child.wait()?;
    result?;
    if data.len() as u64 > limit { return Err(invalid("Tool output exceeds import limit")); }
    if !status.success() {
        return Err(invalid(&format!("{} failed. Check the image, tool version and Bubblewrap access.", args[0])));
    }
    Ok(data)
}

struct Scan {
    image: tempfile::NamedTempFile,
    digest: String,
    roots: Vec<(u64, u64, &'static str)>,
    entropy: Vec<f32>,
    length: u64,
    other: Vec<(u64, &'static str)>,
}

fn scan(path: &Path) -> io::Result<Scan> {
    if !path.is_absolute() || !path.symlink_metadata()?.is_file() {
        return Err(invalid("Select a regular firmware dump by absolute path"));
    }
    let input = File::open(path)?;
    let meta = input.metadata()?;
    if !meta.is_file() || !(1..=LIMIT).contains(&meta.len()) { return Err(invalid("Expected 1 byte to 512 MiB")); }
    let mut image = tempfile::NamedTempFile::new()?;
    let mut hash = Sha256::new();
    let mut buf = [0; 65536];
    let mut reader = (&input).take(LIMIT + 1);
    let mut entropy = Vec::new();
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 { break; }
        let mut freq = [0u32; 256];
        for &v in &buf[..n] { freq[v as usize] += 1; }
        entropy.push(freq.into_iter().filter(|&c| c > 0).map(|c| {
            let p = c as f32 / n as f32;
            -p * p.log2()
        }).sum());
        hash.update(&buf[..n]);
        image.write_all(&buf[..n])?;
    }
    if image.as_file().metadata()?.len() != meta.len() || input.metadata()?.modified()? != meta.modified()? {
        return Err(invalid("Dump changed during scan"));
    }
    let listing = tool(image.path(), &["/usr/bin/binwalk", "-B"], 4 << 20)?;
    let mut roots = Vec::new();
    let mut other = Vec::new();
    let length = meta.len();
    if length >= 512 {
        image.seek(SeekFrom::Start(0))?;
        image.read_exact(&mut buf[..512])?;
        if buf[510..512] == [0x55,0xaa] && (&buf[54..57] == b"FAT" || &buf[82..85] == b"FAT") {
            roots.push((0, 0, "FAT"));
        }
    }
    for line in String::from_utf8_lossy(&listing).lines() {
        let mut fields = line.split_whitespace();
        let Some(offset) = fields.next().and_then(|v| v.parse::<u64>().ok()) else { continue };
        if offset >= meta.len() || fields.next().and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"),16).ok()) != Some(offset) { continue; }
        let kind = fields.next().unwrap_or("").to_ascii_lowercase();
        if kind == "squashfs" && meta.len() - offset >= 96 {
            let mut header = [0; 96];
            image.seek(SeekFrom::Start(offset))?;
            image.read_exact(&mut header)?;
            let size = u64::from_le_bytes(header[40..48].try_into().unwrap());
            if &header[..4] == b"hsqs" && header[28..32] == [4,0,0,0] && (96..=meta.len()-offset).contains(&size) {
                roots.push((offset, size, "SquashFS 4"));
                continue;
            }
        }
        let last = roots.last().map(|r| r.2);
        let format = match kind.as_str() {
            "jffs2" if last != Some("JFFS2") => "JFFS2",
            "ubi" if last != Some("UBI") && line.contains("erase count") => "UBI",
            "ubifs" if last != Some("UBI") && line.contains("superblock node") => "UBIFS",
            "cramfs" => "CramFS",
            "linux" if line.contains("EXT filesystem") => "Ext",
            _ => {
                if other.len() < 32 && let Some(label) = ["uimage", "gzip", "xz", "lzma", "device", "squashfs", "romfs", "yaffs"].into_iter().find(|s| kind.starts_with(s)) {
                    other.push((offset, label));
                }
                continue;
            }
        };
        roots.push((offset, 0, format));
    }
    if roots.len() > 64 { return Err(invalid("Too many filesystem candidates")); }
    roots.sort_unstable();
    let mut end = length;
    for (offset, size, _) in roots.iter_mut().rev() {
        if *size == 0 { *size = end - *offset; }
        end = *offset;
    }
    Ok(Scan { image, digest: format!("{:x}", hash.finalize()), roots, other, entropy, length })
}

// Read unsquashfs pseudo records and their contiguous payload. Never let the
// decoder create files, links, device nodes, ownership or executable bits.
fn materialize(data: &[u8], root: &Path) -> io::Result<(usize, usize)> {
    const MARKER: &[u8] = b"\n#\n# START OF DATA - DO NOT MODIFY\n#\n";
    let end = data[..data.len().min(8 << 20)].windows(MARKER.len()).position(|v| v == MARKER)
        .ok_or_else(|| invalid("Invalid or oversized filesystem list"))?;
    let listing = std::str::from_utf8(&data[..end]).map_err(|_| invalid("Non-UTF-8 filesystem path"))?;
    let payload = &data[end+MARKER.len()..];
    let mut cursor = 0;
    let (mut files, mut skipped) = (0, 0);
    fs::create_dir(root)?;
    for (i, line) in listing.lines().enumerate() {
        if i >= 50000 || line.len() > 4096 { return Err(invalid("Filesystem record limit exceeded")); }
        let mut chars = line.chars();
        let mut name = String::new();
        loop {
            match chars.next() {
                Some(' ') => break,
                Some('\\') => match chars.next() {
                    Some(' ') => name.push(' '),
                    _ => return Err(invalid("Unsupported path escape")),
                },
                Some(c) if !c.is_control() => name.push(c),
                _ => return Err(invalid("Invalid filesystem path")),
            }
        }
        let mut fields = chars.as_str().split_whitespace();
        let kind = fields.next().ok_or_else(|| invalid("Missing record type"))?;
        if i == 0 && name == "/" && kind == "D" { continue; }
        if name.split('/').count() > 64 || name.split('/').any(|s| matches!(s, ""|"."|"..") || s.len()>255) {
            return Err(invalid("Unsafe filesystem path"));
        }
        let path = root.join(&name);
        match kind {
            "D" => fs::create_dir(path)?,
            "R" => {
                let mut number = || fields.next().and_then(|v| v.parse::<usize>().ok()).ok_or_else(|| invalid("Invalid file metadata"));
                let mtime = number()?;
                for _ in 0..3 { number()?; }
                let size = number()?;
                if number()? != cursor || size > payload.len()-cursor || mtime > u32::MAX as usize { return Err(invalid("Invalid filesystem data range")); }
                let mut file = File::create_new(path)?;
                file.write_all(&payload[cursor..cursor+size])?;
                file.set_modified(UNIX_EPOCH + Duration::from_secs(mtime as u64))?;
                cursor += size;
                files += 1;
            }
            "L"|"S"|"B"|"C"|"I" => skipped += 1,
            _ => return Err(invalid("Unsupported filesystem record")),
        }
    }
    if cursor != payload.len() || files == 0 { return Err(invalid("Incomplete or empty filesystem")); }
    Ok((files, skipped))
}

struct Prepared { folder: tempfile::TempDir, files: usize, skipped: usize, offset: u64, label: String }

fn unpack(scan: &Scan, index: usize, root: &Path) -> io::Result<(usize, usize)> {
    let (offset, size, kind) = scan.roots[index];
    let mut source = scan.image.reopen()?;
    source.seek(SeekFrom::Start(offset))?;
    let mut slice = tempfile::NamedTempFile::new()?;
    if io::copy(&mut source.take(size), &mut slice)? != size { return Err(invalid("Short filesystem slice")); }
    let data = if kind == "SquashFS 4" {
        tool(slice.path(), &["/usr/bin/unsquashfs", "-strict-errors", "-no-xattrs", "-no-progress", "-processors", "1", "-pf", "-"], LIMIT)?
    } else {
        tool(slice.path(), &["/usr/bin/python3", "-I", "-c", include_str!("firmware/layers.py"), kind], LIMIT)?
    };
    materialize(&data, root)
}

fn extract(scan: &Scan, index: usize, parent: &Path, original: &str, second: Option<usize>, compare: bool) -> io::Result<Prepared> {
    if !parent.is_absolute() || !parent.is_dir() { return Err(invalid("Choose an existing output folder outside the case workspace")); }
    let (offset, size, kind) = scan.roots[index];
    let folder = tempfile::Builder::new().prefix("martyrdom-firmware-").tempdir_in(parent)?;
    let (mut files, mut skipped) = unpack(scan, index, &folder.path().join(if second.is_some() { "factory" } else { "rootfs" }))?;
    let mut comparison = serde_json::Value::Null;
    let mut label = kind.to_owned();
    if let Some(i) = second {
        if index == i || (!compare && scan.roots[i].2 == "UBI") { return Err(invalid("Choose a distinct, single-volume overlay")); }
        skipped += unpack(scan, i, &folder.path().join("second"))?.1;
        (files, comparison) = overlay::merge(folder.path(), compare)?;
        label = format!("{} 0x{:X}", if compare { "Snapshot" } else { "Overlay" }, scan.roots[i].0);
    }
    fs::write(folder.path().join("firmware.json"), serde_json::to_vec_pretty(&serde_json::json!({
        "source":original,"sha256":scan.digest,"offset":offset,"sliceBytes":size,"format":kind,
        "second":second.map(|i| scan.roots[i]),"comparison":comparison,"entropy64KiB":scan.entropy,
        "timestampNote":"JFFS2 mtimes unavailable (zero); other times as reported by decoder",
        "inventory":inventory::inspect(folder.path())?,
        "regularFiles":files,"skippedLinksAndSpecialFiles":skipped,"candidates":scan.roots,"otherSignatures":scan.other
    }))?)?;
    Ok(Prepared { folder, files, skipped, offset, label })
}

#[derive(Default)]
pub struct Dialog {
    source: String,
    destination: String,
    scan: Option<Scan>,
    index: usize,
    second: Option<usize>,
    compare: bool,
    pending: Option<Receiver<io::Result<Outcome>>>,
    error: Option<String>,
}
enum Outcome { Scanned(Scan), Prepared(Prepared) }

#[cfg(test)]
mod tests;
impl Dialog {
    fn start(&mut self, ctx: egui::Context, f: impl FnOnce() -> io::Result<Outcome> + Send + 'static) {
        let (tx, rx) = mpsc::channel();
        self.pending = Some(rx);
        self.error = None;
        std::thread::spawn(move || { let _ = tx.send(f()); ctx.request_repaint(); });
    }
    pub fn ui(&mut self, ui: &mut egui::Ui, path: &str) -> Option<(String, String)> {
        if self.source != path { *self = Self { source: path.into(), ..Self::default() }; }
        ui.weak("Binwalk · Flash filesystems · up to 512 MiB");
        if let Some(rx) = &self.pending {
            let result = match rx.try_recv() {
                Ok(result) => result,
                Err(mpsc::TryRecvError::Empty) => { ui.horizontal(|ui| { ui.spinner(); ui.label("Reading firmware…"); }); return None; }
                Err(_) => Err(invalid("Firmware worker stopped")),
            };
            self.pending = None;
            match result {
                Ok(Outcome::Scanned(scan)) => self.scan = Some(scan),
                Ok(Outcome::Prepared(out)) => {
                    let root = out.folder.path().join("rootfs");
                    let name = format!("Firmware · {} · base 0x{:X} · {} files · {} skipped", out.label, out.offset, out.files, out.skipped);
                    let root = root.to_str()?.to_owned();
                    let _ = out.folder.keep();
                    return Some((root, name));
                }
                Err(e) => self.error = Some(e.to_string()),
            }
        }
        if ui.add_enabled(!path.is_empty(), egui::Button::new("Scan firmware")).clicked() {
            self.scan = None;
            self.index = 0;
            self.second = None;
            let source = self.source.clone();
            self.start(ui.ctx().clone(), move || scan(Path::new(&source)).map(Outcome::Scanned));
        }
        if let Some(scan) = &self.scan {
            ui.small(format!("SHA-256: {}", scan.digest));
            for (offset, kind) in &scan.other { ui.weak(format!("{kind} at 0x{offset:X} · detection only")); }
            let (rect, response) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 24.), egui::Sense::click());
            let x = |v: u64| rect.left() + rect.width() * (v as f32 / scan.length as f32);
            ui.painter().rect_filled(rect, 2., ui.visuals().extreme_bg_color);
            for (i,&(start,len,_)) in scan.roots.iter().enumerate() {
                let area = egui::Rect::from_x_y_ranges(x(start)..=x(start+len), rect.y_range());
                ui.painter().rect_filled(area, 1., if self.index == i { ui.visuals().selection.bg_fill } else { ui.visuals().widgets.inactive.bg_fill });
                if response.clicked() && response.interact_pointer_pos().is_some_and(|p| area.contains(p)) { self.index = i; }
            }
            for (i, &h) in scan.entropy.iter().enumerate() {
                let left = i as u64 * 65536;
                ui.painter().hline(x(left)..=x((left+65536).min(scan.length)), rect.bottom()-2.-h*2.5, (1.,ui.visuals().text_color()));
            }
            if let Some(pos) = response.hover_pos() {
                let at = (((pos.x-rect.left()) / rect.width() * scan.length as f32) as u64).min(scan.length-1);
                if let Some(h) = scan.entropy.get(at as usize / 65536) { response.on_hover_text(format!("0x{at:X} · entropy {h:.2} bits/byte (64 KiB window)")); }
            }
            if scan.roots.is_empty() { ui.label("No supported filesystem found."); }
            else {
                for (i,(offset, size, kind)) in scan.roots.iter().enumerate() {
                    ui.radio_value(&mut self.index, i, format!("{kind} · 0x{offset:X} · {size} byte slice"));
                }
                if self.second == Some(self.index) { self.second = None; }
                if scan.roots.len() > 1 {
                    egui::ComboBox::from_label("Second layer").selected_text(self.second.map(|i| format!("{} 0x{:X}",scan.roots[i].2,scan.roots[i].0)).unwrap_or_else(|| "None".into())).show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.second,None,"None");
                        for (i,(offset,_,kind)) in scan.roots.iter().enumerate() {
                            if self.index != i { ui.selectable_value(&mut self.second,Some(i),format!("{kind} 0x{offset:X}")); }
                        }
                    });
                    if self.second.is_some() {
                        ui.horizontal(|ui| {
                            ui.radio_value(&mut self.compare,false,"Apply overlay");
                            ui.radio_value(&mut self.compare,true,"Compare full snapshots");
                        });
                        ui.weak("Regular files only. Overlay uses .wh. markers, not device nodes or xattrs. Both layers are saved separately.");
                    }
                }
                ui.label("Save a permanent copy outside the workspace. Only regular files and directories are imported. Keep this folder for analysis, even after closing the case.");
                ui.horizontal(|ui| {
                    if ui.button("Output folder…").clicked() && let Some(p) = rfd::FileDialog::new().pick_folder() {
                        self.destination = p.to_str().unwrap_or_default().into();
                    }
                    ui.add(egui::TextEdit::singleline(&mut self.destination).desired_width(f32::INFINITY));
                });
                if ui.add_enabled(!self.destination.is_empty(), egui::Button::new("Extract and review directory")).clicked() {
                    let scan = self.scan.take().unwrap();
                    let index = self.index;
                    let parent = PathBuf::from(&self.destination);
                    let source = self.source.clone();
                    let (second,compare) = (self.second,self.compare);
                    self.start(ui.ctx().clone(), move || extract(&scan, index, &parent, &source, second, compare).map(Outcome::Prepared));
                }
            }
        }
        if let Some(error) = &self.error { ui.colored_label(ui.visuals().error_fg_color, error); }
        None
    }
}
