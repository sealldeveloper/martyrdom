use martyrdom_app_records::*;
use std::io::Read;
fn main() -> Result {
    run(|i| {
        if i.path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("snt"))
        {
            if i.path.metadata()?.len() > 64 << 20 {
                return Err("Legacy notes input exceeds limit".into());
            }
            let mut doc = cfb::CompoundFile::open(std::fs::File::open(&i.path)?)?;
            let paths = doc
                .walk()
                .filter(|e| e.is_stream() && matches!(e.name(), "0" | "3"))
                .take(4097)
                .map(|e| e.path().to_owned())
                .collect::<Vec<_>>();
            if paths.len() > 4096 {
                return Err("Too many legacy streams".into());
            }
            let mut budget = 32 << 20;
            for path in paths {
                i.check()?;
                let mut bytes = Vec::new();
                let n = doc
                    .open_stream(&path)?
                    .take(65536)
                    .read_to_end(&mut bytes)?;
                if n > budget {
                    return Err("Note stream limit".into());
                }
                budget -= n;
                let rtf = bytes.starts_with(b"{\\rtf");
                let text = if rtf {
                    String::from_utf8_lossy(&bytes).into_owned()
                } else if path.ends_with("3") {
                    String::from_utf16_lossy(
                        &bytes
                            .chunks_exact(2)
                            .map(|p| u16::from_le_bytes([p[0], p[1]]))
                            .collect::<Vec<_>>(),
                    )
                } else {
                    continue;
                };
                i.record("notes.sticky","Recent Activity",None,json!({"text":text.trim_matches(['\0','\u{feff}']),"format":if rtf{"RTF"}else{"UTF-16LE"},"possibly_truncated":n==65536}),json!({"stream":path}))?;
            }
            return Ok(());
        }
        let db = Db::open(i)?;
        let mut found = false;
        for table in ["Note", "NoteHistory", "NoteVersion"] {
            found|=db.scan(table,"id note_id=NoteId text=Text|Content created=CreatedAt modified=UpdatedAt deleted=DeletedAt color=Theme|Color is_deleted=IsDeleted",|r,p|{
 let t=r.get("modified").or(r.get("created")).unwrap_or(&Value::Null);
 let date=if let Some(n)=t.as_i64().filter(|&n|n>621355968000000000){timestamp(&json!((n-621355968000000000)/10000),"ms")}else{timestamp(t,"ms")};
 i.record(if table=="Note"{"notes.sticky"}else{"notes.history"},"Recent Activity",date,r,p)})?;
        }
        if !found {
            i.warn("Unrecognized Sticky Notes schema")
        }
        Ok(())
    })
}
