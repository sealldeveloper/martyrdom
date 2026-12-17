//! Local record readers. No links, alarm actions or printer instructions are executed.
use super::{LabReport, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Reader {
    Calendar,
    Notes,
    Printer,
    Document,
    Book,
    Model,
    Gaming,
    Developer,
    Vm,
    Cloud,
    Backup,
    Torrent,
    Fitness,
}

impl Reader {
    pub const ALL: [Self; 13] = [
        Self::Calendar,
        Self::Notes,
        Self::Printer,
        Self::Document,
        Self::Book,
        Self::Model,
        Self::Gaming,
        Self::Developer,
        Self::Vm,
        Self::Cloud,
        Self::Backup,
        Self::Torrent,
        Self::Fitness,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::Calendar => "calendar",
            Self::Notes => "notes",
            Self::Printer => "printer",
            Self::Document => "document",
            Self::Book => "book",
            Self::Model => "model",
            Self::Gaming => "gaming",
            Self::Developer => "developer",
            Self::Vm => "vm",
            Self::Cloud => "cloud",
            Self::Backup => "backup",
            Self::Torrent => "torrent",
            Self::Fitness => "fitness",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        let normalized = id.trim().to_ascii_lowercase();
        Self::ALL
            .into_iter()
            .find(|reader| reader.id() == normalized)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Calendar => "Calendar · iCalendar events, tasks & reminders",
            Self::Notes => "Notes · Markdown, Sticky Notes & Apple Notes",
            Self::Printer => "Print history · CUPS, PJL & PostScript",
            Self::Document => "Document history · Office & OpenDocument",
            Self::Book => "E-books · EPUB, XML & Kobo reading records",
            Self::Model => "3D models · STL, OBJ & 3MF",
            Self::Gaming => "Gaming · Steam, Epic & Minecraft",
            Self::Developer => "Developer activity · Git reflogs & IDE workspaces",
            Self::Vm => "Virtualization · VirtualBox, VMware, WSL & Hyper-V exports",
            Self::Cloud => "Cloud sync · OneDrive, Dropbox, Google Drive & iCloud",
            Self::Backup => "Backup catalogs · Apple mobile, Duplicati & versions",
            Self::Torrent => "Torrent · metadata & resume history",
            Self::Fitness => "Fitness & health · GPX, TCX, FIT & Apple Health",
        }
    }

    pub fn read(self, data: &[u8]) -> Result<LabReport> {
        if matches!(self, Self::Notes | Self::Book) && data.starts_with(b"SQLite format 3\0") {
            return super::sqlite_records(data, self);
        }
        let lines = match self {
            Self::Calendar => calendar(data)?,
            Self::Notes => notes(data)?,
            Self::Printer => print_history(data)?,
            Self::Cloud | Self::Backup => return super::sqlite_records(data, self),
            Self::Torrent => super::torrent::read(data)?,
            Self::Fitness => super::fitness::read(data)?,
            Self::Gaming | Self::Developer | Self::Vm => super::activity::read(self, data)?,
            Self::Document | Self::Book | Self::Model => {
                super::packages::read(self, data).map_err(|e| e.to_string())?
            }
        };
        Ok(LabReport::from_lines(lines))
    }
}

#[derive(Default)]
struct Output(Vec<String>, usize);
impl Output {
    fn add(&mut self, line: String) {
        if self.full() {
            return;
        }
        self.1 += line.len();
        self.0.push(line);
    }
    fn full(&self) -> bool {
        self.0.len() >= 1000 || self.1 >= 256 * 1024
    }
    fn finish(mut self) -> Result<Vec<String>> {
        if self.0.is_empty() {
            return Err("No supported records found".into());
        }
        if self.full() {
            self.0
                .push("Display limit reached · remaining records not shown".into());
        }
        Ok(self.0)
    }
}
fn text(data: &[u8]) -> Result<&str> {
    if data.len() > 16 << 20 {
        return Err("Text record limit: 16 MiB".into());
    }
    std::str::from_utf8(data)
        .map(|s| s.trim_start_matches('\u{feff}'))
        .map_err(|_| "Expected UTF-8 text".into())
}
fn calendar(data: &[u8]) -> Result<Vec<String>> {
    let source = text(data)?;
    let mut unfolded = String::with_capacity(source.len());
    for line in source.lines() {
        if let Some(rest) = line.strip_prefix([' ', '\t']) {
            unfolded.push_str(rest);
        } else {
            unfolded.push('\n');
            unfolded.push_str(line);
        }
    }
    let mut stack = Vec::new();
    let mut out = Output::default();
    for line in unfolded.lines().filter(|s| !s.is_empty()) {
        if line.len() > 65536 {
            return Err("Calendar property exceeds 64 KiB".into());
        }
        let mut quoted = false;
        let Some((key, value)) = line.split_once(|c| {
            if c == '"' {
                quoted = !quoted;
            }
            c == ':' && !quoted
        }) else {
            return Err("Malformed iCalendar property".into());
        };
        let field = key
            .split(';')
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase();
        match field.as_str() {
            "BEGIN" => {
                if stack.len() >= 16 {
                    return Err("Too many nested components".into());
                }
                let kind = value.to_ascii_uppercase();
                if matches!(kind.as_str(), "VEVENT" | "VTODO" | "VJOURNAL" | "VALARM") {
                    out.add(format!("── {kind} ──"));
                }
                stack.push(kind);
            }
            "END" => {
                if stack.pop().as_deref() != Some(&value.to_ascii_uppercase()) {
                    return Err("Mismatched calendar components".into());
                }
            }
            "UID" | "SUMMARY" | "DTSTART" | "DTEND" | "DURATION" | "DUE" | "STATUS"
            | "LOCATION" | "ORGANIZER" | "ATTENDEE" | "DESCRIPTION" | "RRULE" | "EXDATE"
            | "RECURRENCE-ID" | "RDATE" | "TRIGGER" | "ACTION" | "REPEAT" | "LAST-MODIFIED"
            | "CREATED" | "COMPLETED" | "SEQUENCE" | "DTSTAMP"
                if matches!(
                    stack.last().map(String::as_str),
                    Some("VEVENT" | "VTODO" | "VJOURNAL" | "VALARM")
                ) =>
            {
                out.add(format!("{key}  {value}"))
            }
            _ => (),
        }
    }
    if !stack.is_empty() {
        return Err("Unclosed calendar component".into());
    }
    out.finish()
}
fn notes(data: &[u8]) -> Result<Vec<String>> {
    let source = text(data)?;
    if source.contains('\0') {
        return Err("Not a text note".into());
    }
    let mut out = Output::default();
    let mut front = false;
    for (i, line) in source.lines().enumerate() {
        if out.full() {
            break;
        }
        if line.len() > 16384 {
            return Err("Note line exceeds 16 KiB".into());
        }
        if line.trim() == "---" && (i == 0 || front) {
            front = !front;
            continue;
        }
        let v = line.trim();
        if v.is_empty() {
            continue;
        }
        let kind = if front {
            "Property"
        } else if v.starts_with("- [ ]") {
            "Open task"
        } else if v.starts_with("- [x]") || v.starts_with("- [X]") {
            "Done"
        } else if v.starts_with('#') && v.trim_start_matches('#').starts_with(' ') {
            "Heading"
        } else {
            "Text"
        };
        out.add(format!("L{} · {kind} · {v}", i + 1));
        for link in v
            .split("[[")
            .skip(1)
            .filter_map(|s| s.split_once("]]"))
            .take(64)
        {
            out.add(format!("  Note link → {}", link.0));
        }
    }
    out.finish()
}
// CUPS control files store IPP attributes. Stop at end-of-attributes so
// a document payload cannot be mistaken for job metadata.
fn ipp_control(mut data: &[u8]) -> Result<Vec<String>> {
    fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
        let (value, tail) = input.split_at_checked(n).ok_or("Truncated IPP attribute")?;
        *input = tail;
        Ok(value)
    }
    fn field<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
        let size = take(input, 2)?;
        take(input, u16::from_be_bytes([size[0], size[1]]) as usize)
    }
    take(&mut data, 8)?;
    let mut out = Output::default();
    let mut name = "";
    for _ in 0..16384 {
        let tag = take(&mut data, 1)?[0];
        if tag == 3 {
            return out.finish();
        }
        if tag < 16 {
            name = "";
            continue;
        }
        let key = field(&mut data)?;
        if !key.is_empty() {
            name = std::str::from_utf8(key).map_err(|_| "Invalid IPP key")?;
        }
        let value = field(&mut data)?;
        if !matches!(
            name,
            "job-id"
                | "job-name"
                | "job-state"
                | "job-state-reasons"
                | "job-originating-user-name"
                | "job-printer-uri"
                | "printer-name"
                | "document-format"
                | "copies"
                | "job-k-octets"
                | "job-impressions-completed"
                | "time-at-creation"
                | "time-at-processing"
                | "time-at-completed"
        ) {
            continue;
        }
        let text = match tag {
            0x21 | 0x23 if value.len() == 4 => {
                i32::from_be_bytes(value.try_into().unwrap()).to_string()
            }
            0x41 | 0x42 | 0x44 | 0x45 | 0x49 => {
                String::from_utf8_lossy(value).chars().take(1024).collect()
            }
            _ => continue,
        };
        out.add(format!("IPP · {name}: {text}"));
        if out.full() {
            return out.finish();
        }
    }
    Err("IPP attribute limit exceeded".into())
}
fn print_history(data: &[u8]) -> Result<Vec<String>> {
    if matches!(data, [1 | 2, 0..=2, _, _, _, _, _, _, 1 | 2 | 4, ..]) {
        return ipp_control(data);
    }
    let mut out = Output::default();
    for (i, raw) in data.split(|b| *b == b'\n').enumerate() {
        if out.full() {
            break;
        }
        if raw.len() > 8192 {
            continue;
        }
        let Ok(s) = std::str::from_utf8(raw) else {
            continue;
        };
        let s = s.trim().trim_start_matches("\u{1b}%-12345X");
        if [
            "%%Title:",
            "%%Creator:",
            "%%For:",
            "%%CreationDate:",
            "%%Pages:",
            "%%Page:",
            "@PJL JOB",
            "@PJL SET COPIES=",
            "@PJL SET USERNAME=",
            "@PJL SET JOBNAME=",
        ]
        .iter()
        .any(|p| s.starts_with(p))
        {
            out.add(format!("L{} · {s}", i + 1));
        } else if let Some((head, rest)) = s.split_once(" [")
            && let Some((time, detail)) = rest.split_once("] ")
        {
            let mut fields = head.split_whitespace();
            if let (Some(queue), Some(user), Some(job), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
                && job.parse::<u64>().is_ok()
                && time.contains(':')
                && time.contains('/')
            {
                out.add(format!(
                    "L{} · {time} · queue {queue} · user {user} · job {job} · {detail}",
                    i + 1
                ));
            }
        }
    }
    out.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn folded_invitation_and_reminder() {
        let lines=calendar(b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:Meet\r\n ing\r\nDTSTART;TZID=Europe/London:20260409T110000\r\nRRULE:FREQ=WEEKLY\r\nBEGIN:VALARM\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR").unwrap().join("\n");
        for expected in ["Meeting", "Europe/London", "WEEKLY", "-PT15M"] {
            assert!(lines.contains(expected));
        }
        assert!(calendar(b"BEGIN:VEVENT\nEND:VTODO").is_err());
    }
    #[test]
    fn note_properties_and_links() {
        let lines = notes(b"---\ntitle: Review\n---\n# Meeting\n- [ ] Read [[Minutes]]").unwrap();
        assert!(lines[0].contains("Property"));
        assert!(lines[2].contains("Open task"));
        assert!(lines[3].contains("Minutes"));
    }
    #[test]
    fn database_notes_are_projected_not_dumped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notes.db");
        rusqlite::Connection::open(&path).unwrap().execute_batch(
            "CREATE TABLE Note(Text, Other); INSERT INTO Note VALUES ('Checklist', 'unrelated');
             CREATE TABLE ZICCLOUDSYNCINGOBJECT(ZTITLE1, ZSNIPPET); INSERT INTO ZICCLOUDSYNCINGOBJECT VALUES ('Review','Tomorrow');"
        ).unwrap();
        let report = Reader::Notes
            .read(&std::fs::read(path).unwrap())
            .unwrap()
            .lines
            .join("\n");
        assert!(report.contains("Checklist") && report.contains("Tomorrow"));
        assert!(!report.contains("unrelated"));
    }
    #[test]
    fn cups_control_stops_before_spool_payload() {
        let data=b"\x01\x01\0\0\0\0\0\x01\x02\x21\0\x06job-id\0\x04\0\0\0\x2a\x42\0\x08job-name\0\x05Atlas\x03%%Title: Not metadata";
        assert_eq!(
            print_history(data).unwrap(),
            ["IPP · job-id: 42", "IPP · job-name: Atlas"]
        );
        assert!(print_history(&data[..21]).is_err());
    }
    #[test]
    fn print_metadata_only() {
        let lines=print_history(b"Office alice 57 [09/Apr/2026:09:10:00 +0000] 1 2\n%%Title: Budget\n\x1b%-12345X@PJL JOB NAME=Report\nraw print body").unwrap();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("job 57"));
    }
}
