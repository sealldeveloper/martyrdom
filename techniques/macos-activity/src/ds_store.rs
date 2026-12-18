//! Read only allocated records reachable through the Finder DSDB tree.
use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError, check_cancelled,
    emit, model::provenance, warning,
};
use std::{collections::BTreeMap, fs::File, io::Read, sync::atomic::AtomicBool};

const MAX_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_BLOCKS: usize = 65_536;
const MAX_DEPTH: usize = 32;
type Result<T> = std::result::Result<T, PluginError>;
fn invalid(reason: &str) -> PluginError {
    PluginError::Malformed(format!(".DS_Store: {reason}"))
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (data, rest) = self
            .0
            .split_at_checked(n)
            .ok_or_else(|| invalid("truncated field"))?;
        self.0 = rest;
        Ok(data)
    }
    fn word(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn text(&mut self, limit: usize) -> Result<String> {
        let units = self.word()? as usize;
        if units > limit / 2 {
            return Err(PluginError::TextLimit(limit));
        }
        let bytes = self.take(units * 2)?;
        let text = char::decode_utf16(
            bytes
                .chunks_exact(2)
                .map(|b| u16::from_be_bytes([b[0], b[1]])),
        )
        .collect::<std::result::Result<String, _>>()
        .map_err(|_| invalid("invalid UTF-16BE"))?;
        if text.len() > limit {
            return Err(PluginError::TextLimit(limit));
        }
        Ok(text)
    }
    fn fourcc(&mut self) -> Result<String> {
        let bytes = self.take(4)?;
        if bytes.iter().all(|b| (32..=126).contains(b)) {
            Ok(bytes.iter().copied().map(char::from).collect())
        } else {
            Ok(format!(
                "0x{:08x}",
                u32::from_be_bytes(bytes.try_into().unwrap())
            ))
        }
    }
    fn value(&mut self, kind: &str, limit: usize) -> Result<String> {
        Ok(match kind {
            "bool" => (self.take(1)?[0] != 0).to_string(),
            "long" | "shor" => self.word()?.to_string(),
            "comp" | "dutc" => u64::from_be_bytes(self.take(8)?.try_into().unwrap()).to_string(),
            "type" => self.fourcc()?,
            "ustr" => self.text(limit)?,
            "blob" => {
                let len = self.word()? as usize;
                self.take(len)?;
                format!("{len} bytes")
            }
            _ => return Err(invalid("unknown record type")),
        })
    }
}

struct Store<'a> {
    data: &'a [u8],
    addresses: Vec<u32>,
    // Physical ranges also catch cycles disguised by different block IDs.
    used: BTreeMap<usize, usize>,
}
impl<'a> Store<'a> {
    fn open(data: &'a [u8]) -> Result<(Self, u32)> {
        let mut header = Reader(data);
        if header.word()? != 1 || header.take(4)? != b"Bud1" {
            return Err(invalid("invalid Bud1 header"));
        }
        let offset = header.word()? as usize;
        let size = header.word()? as usize;
        if offset < 32 || offset != header.word()? as usize || offset > data.len() {
            return Err(invalid("invalid allocator offset"));
        }
        // Buddy offsets are relative to the byte just after the version word.
        let start = offset + 4;
        let mut root = Reader(
            data.get(start..)
                .and_then(|s| s.get(..size))
                .ok_or_else(|| invalid("invalid allocator size"))?,
        );
        let count = root.word()? as usize;
        root.word()?;
        if !(1..=MAX_BLOCKS).contains(&count) {
            return Err(invalid("invalid block count"));
        }
        let addresses = (0..count)
            .map(|_| root.word())
            .collect::<Result<Vec<_>>>()?;
        root.take((count.next_multiple_of(256) - count) * 4)?;
        let entries = root.word()? as usize;
        if entries > MAX_BLOCKS {
            return Err(invalid("oversized directory"));
        }
        let mut dsdb = None;
        for _ in 0..entries {
            let len = root.take(1)?[0] as usize;
            let name = root.take(len)?;
            let id = root.word()?;
            if name == b"DSDB" && dsdb.replace(id).is_some() {
                return Err(invalid("duplicate DSDB"));
            }
        }
        Ok((
            Self {
                data,
                addresses,
                used: BTreeMap::from([(start, start + size)]),
            },
            dsdb.ok_or_else(|| invalid("missing DSDB"))?,
        ))
    }
    fn block(&mut self, id: u32) -> Result<(usize, Reader<'a>)> {
        let &address = self
            .addresses
            .get(id as usize)
            .ok_or_else(|| invalid("unknown block"))?;
        let offset = (address & !31) as usize;
        let width = address & 31;
        if offset < 32 || offset >= self.data.len() || !(5..=26).contains(&width) {
            return Err(invalid("invalid block address"));
        }
        let start = offset + 4;
        // The last allocation may have unwritten padding; never synthesize bytes.
        let end = (start + (1 << width)).min(self.data.len());
        if self
            .used
            .range(..end)
            .next_back()
            .is_some_and(|(_, &prev_end)| prev_end > start)
        {
            return Err(invalid("repeated or overlapping block"));
        }
        self.used.insert(start, end);
        Ok((
            start,
            Reader(
                self.data
                    .get(start..end)
                    .ok_or_else(|| invalid("block outside input"))?,
            ),
        ))
    }
}

struct Tree<'a> {
    store: Store<'a>,
    input: &'a InputMessage,
    config: ParseConfig,
    cancelled: &'a AtomicBool,
    sink: &'a mut dyn ArtifactSink,
    stats: ParseStats,
}
impl Tree<'_> {
    fn visit(&mut self, id: u32, depth: usize) -> Result<()> {
        check_cancelled(self.cancelled)?;
        if depth > MAX_DEPTH {
            return Err(invalid("tree depth exceeded"));
        }
        let (start, mut page) = self.store.block(id)?;
        let end = start + page.0.len();
        let right = page.word()?;
        let count = page.word()? as usize;
        if count > page.0.len() / 13 {
            return Err(invalid("impossible page record count"));
        }
        // Internal nodes store a child pointer before each actual record,
        // with the final (rightmost) child in the page header.
        for index in 0..count {
            if right != 0 {
                self.visit(page.word()?, depth + 1)?;
            }
            check_cancelled(self.cancelled)?;
            if self.stats.records_seen >= self.config.max_records {
                return Err(PluginError::RecordLimit(self.config.max_records));
            }
            let before = page.0.len();
            let offset = end - before;
            let filename = page.text(self.config.max_text_bytes)?;
            let code = page.fourcc()?;
            let kind = page.fourcc()?;
            let value = page.value(&kind, self.config.max_text_bytes)?;
            let mut source = provenance(
                self.input,
                "apple-ds-store",
                format!("DSDB/block[{id}]/record[{index}]@{offset}"),
            );
            source.byte_offset = Some(offset as u64);
            source.byte_length = Some((before - page.0.len()) as u64);
            self.stats.records_seen += 1;
            emit(
                Artifact {
                    artifact_type: "os.ds_store_entry".into(),
                    category: "operating-system".into(),
                    timestamp: None,
                    attributes: [
                        ("filename".into(), filename.into()),
                        ("record_code".into(), code.into()),
                        ("record_type".into(), kind.into()),
                        ("display_value".into(), value.into()),
                        ("offset".into(), offset.into()),
                    ]
                    .into_iter()
                    .collect(),
                    provenance: source,
                    sensitivity: "internal".into(),
                },
                self.config,
                &mut self.stats,
                self.sink,
            )?;
            if self
                .stats
                .records_seen
                .is_multiple_of(self.config.progress_interval.max(1))
            {
                self.sink
                    .progress(self.stats.records_seen, None, "Finder metadata references")?;
            }
        }
        if right != 0 {
            self.visit(right, depth + 1)?;
        }
        Ok(())
    }
}

pub(super) fn parse(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats> {
    let limit = config.max_input_bytes.min(MAX_BYTES);
    let file = File::open(&input.staged_path)?;
    let actual = file.metadata()?.len();
    if actual > limit {
        return Err(PluginError::InputTooLarge { actual, limit });
    }
    let mut data = Vec::with_capacity(actual as usize + 1);
    file.take(limit + 1).read_to_end(&mut data)?;
    parse_bytes(input, &data, config, cancelled, sink)
}

pub(super) fn parse_bytes(
    input: &InputMessage,
    data: &[u8],
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats> {
    let limit = config.max_input_bytes.min(MAX_BYTES);
    if data.len() as u64 > limit {
        return Err(PluginError::InputTooLarge {
            actual: data.len() as u64,
            limit,
        });
    }
    check_cancelled(cancelled)?;
    let (mut store, dsdb) = Store::open(data)?;
    let (_, mut info) = store.block(dsdb)?;
    let root = info.word()?;
    let _levels = info.word()?;
    let records = info.word()?;
    let nodes = info.word()?;
    let _page_size = info.word()?;
    let mut tree = Tree {
        store,
        input,
        config,
        cancelled,
        sink,
        stats: ParseStats {
            bytes_read: data.len() as u64,
            ..Default::default()
        },
    };
    tree.visit(root, 0)?;
    // Header totals can be stale. Never use them to allocate or drive traversal.
    if tree.stats.records_seen != u64::from(records) || tree.store.used.len() - 2 != nodes as usize
    {
        warning(
            "DS_STORE_COUNT_MISMATCH",
            "DSDB totals differ from reachable Finder metadata records or nodes",
            &mut tree.stats,
            tree.sink,
        )?;
    }
    Ok(tree.stats)
}
