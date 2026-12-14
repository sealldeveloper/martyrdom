//! Pure bounded assembly of a complete native preview from individually capped
//! evidence reads. The worker performs the I/O; this module never opens a file.
//!
//! NOT YET WIRED: calling `NativeCore::read_file_range` separately for each
//! window reopens the evidence file. A same-size replacement between windows
//! would pass this assembler's size checks but splice bytes from two originals.
//! Before integration, add a coordinator-owned pinned-handle read (or an
//! equivalent opened-file identity and digest boundary) covering the *entire*
//! operation, including image-backed files. This state machine cannot prove
//! stable provenance on its own and MUST NOT authorize multi-read preview.
//!
//! Once that boundary exists, the worker must bind each reply to its
//! case/file/request generation, read only the returned `next_window`, verify
//! the opened file's MIME on EVERY reply, and cancel at a generation change.
//! `ContentSlice.partial` denotes an explicit range and does not establish
//! whether the whole file was assembled. The indexed size, opened-file total,
//! requested offset and exact byte count must all agree; no short prefix may
//! become a preview.

pub const MAX_ASSEMBLED_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_WINDOW_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadWindow {
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssemblyError {
    InvalidLimit,
    EncodedLimit,
    InvalidChunkSize,
    AllocationFailed,
    OpenedSizeChanged,
    WrongWindow,
    ShortRead,
    Incomplete,
}

/// Single-use, sequential bounded state; once `finish` succeeds its bytes are
/// moved, not copied, into a worker-side decoder. Zero-byte HTML is allowed;
/// an image decoder independently refuses an empty image.
pub struct FullFileAssembler {
    expected_total: u64,
    chunk_size: usize,
    next_offset: u64,
    bytes: Vec<u8>,
}

impl FullFileAssembler {
    /// `limit` is the selected MIME's encoded-byte limit, never a permission
    /// to exceed `MAX_ASSEMBLED_BYTES` or the native evidence reader's cap.
    pub fn new(expected_total: u64, limit: u64, chunk_size: usize) -> Result<Self, AssemblyError> {
        if limit == 0 || limit > MAX_ASSEMBLED_BYTES {
            return Err(AssemblyError::InvalidLimit);
        }
        if expected_total > limit {
            return Err(AssemblyError::EncodedLimit);
        }
        if chunk_size == 0 || chunk_size > MAX_WINDOW_BYTES {
            return Err(AssemblyError::InvalidChunkSize);
        }
        let capacity = usize::try_from(expected_total).map_err(|_| AssemblyError::EncodedLimit)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(capacity)
            .map_err(|_| AssemblyError::AllocationFailed)?;
        Ok(Self {
            expected_total,
            chunk_size,
            next_offset: 0,
            bytes,
        })
    }

    pub fn next_window(&self) -> Option<ReadWindow> {
        let remaining = self.expected_total.checked_sub(self.next_offset)?;
        (remaining > 0).then_some(ReadWindow {
            offset: self.next_offset,
            length: remaining.min(self.chunk_size as u64),
        })
    }

    /// Accept exactly the pending range. `reported_total` is the size returned
    /// by the opened evidence handle, not the stale indexed-record size.
    pub fn accept_window(
        &mut self,
        offset: u64,
        reported_total: u64,
        returned: &[u8],
    ) -> Result<(), AssemblyError> {
        if reported_total != self.expected_total {
            return Err(AssemblyError::OpenedSizeChanged);
        }
        let Some(window) = self.next_window() else {
            return Err(AssemblyError::WrongWindow);
        };
        if offset != window.offset || returned.len() as u64 > window.length {
            return Err(AssemblyError::WrongWindow);
        }
        if returned.len() as u64 != window.length {
            return Err(AssemblyError::ShortRead);
        }
        self.bytes.extend_from_slice(returned);
        self.next_offset = window
            .offset
            .checked_add(window.length)
            .ok_or(AssemblyError::WrongWindow)?;
        Ok(())
    }

    pub fn assembled_bytes(&self) -> u64 {
        self.next_offset
    }

    pub fn finish(self) -> Result<Vec<u8>, AssemblyError> {
        if self.next_offset != self.expected_total || self.bytes.len() as u64 != self.expected_total
        {
            return Err(AssemblyError::Incomplete);
        }
        Ok(self.bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembles_exact_multi_window_bytes_without_duplication() {
        let mut assembly = FullFileAssembler::new(11, 20, 4).unwrap();
        assert_eq!(
            assembly.next_window(),
            Some(ReadWindow {
                offset: 0,
                length: 4
            })
        );
        assembly.accept_window(0, 11, b"abcd").unwrap();
        assert_eq!(
            assembly.next_window(),
            Some(ReadWindow {
                offset: 4,
                length: 4
            })
        );
        assembly.accept_window(4, 11, b"efgh").unwrap();
        assert_eq!(
            assembly.next_window(),
            Some(ReadWindow {
                offset: 8,
                length: 3
            })
        );
        assembly.accept_window(8, 11, b"ijk").unwrap();
        assert_eq!(assembly.next_window(), None);
        assert_eq!(assembly.assembled_bytes(), 11);
        assert_eq!(assembly.finish().unwrap(), b"abcdefghijk");
    }

    #[test]
    fn refuses_changed_size_replayed_or_out_of_order_windows() {
        let mut assembly = FullFileAssembler::new(6, 8, 3).unwrap();
        assert_eq!(
            assembly.accept_window(0, 7, b"abc"),
            Err(AssemblyError::OpenedSizeChanged)
        );
        assert_eq!(
            assembly.accept_window(3, 6, b"def"),
            Err(AssemblyError::WrongWindow)
        );
        assert_eq!(assembly.assembled_bytes(), 0);
        assembly.accept_window(0, 6, b"abc").unwrap();
        assert_eq!(
            assembly.accept_window(0, 6, b"abc"),
            Err(AssemblyError::WrongWindow)
        );
        assembly.accept_window(3, 6, b"def").unwrap();
        assert_eq!(
            assembly.accept_window(6, 6, b""),
            Err(AssemblyError::WrongWindow)
        );
        assert_eq!(assembly.finish().unwrap(), b"abcdef");
    }

    #[test]
    fn refuses_short_or_oversized_response_without_advancing() {
        let mut assembly = FullFileAssembler::new(5, 5, 4).unwrap();
        assert_eq!(
            assembly.accept_window(0, 5, b"abc"),
            Err(AssemblyError::ShortRead)
        );
        assert_eq!(
            assembly.accept_window(0, 5, b"abcde"),
            Err(AssemblyError::WrongWindow)
        );
        assert_eq!(assembly.assembled_bytes(), 0);
        assert_eq!(assembly.finish(), Err(AssemblyError::Incomplete));
    }

    #[test]
    fn completes_web_html_maximum_with_capped_ranges() {
        const HTML_MAX: u64 = 8 * 1024 * 1024;
        let mut assembly = FullFileAssembler::new(HTML_MAX, HTML_MAX, MAX_WINDOW_BYTES).unwrap();
        let chunk = vec![b'a'; MAX_WINDOW_BYTES];
        let mut reads = 0;
        while let Some(window) = assembly.next_window() {
            assert_eq!(window.length, MAX_WINDOW_BYTES as u64);
            assembly
                .accept_window(window.offset, HTML_MAX, &chunk)
                .unwrap();
            reads += 1;
        }
        assert_eq!(reads, 32);
        assert_eq!(assembly.assembled_bytes(), HTML_MAX);
        let bytes = assembly.finish().unwrap();
        assert_eq!(bytes.len() as u64, HTML_MAX);
        assert!(bytes.iter().all(|byte| *byte == b'a'));
    }

    #[test]
    fn zero_length_is_complete_but_rejects_a_reply() {
        let mut assembly = FullFileAssembler::new(0, 8, 4).unwrap();
        assert_eq!(assembly.next_window(), None);
        assert_eq!(
            assembly.accept_window(0, 0, b""),
            Err(AssemblyError::WrongWindow)
        );
        assert_eq!(assembly.finish().unwrap(), b"");
    }

    #[test]
    fn rejects_invalid_limits_and_chunks_before_allocation() {
        assert!(matches!(
            FullFileAssembler::new(8, 0, 4),
            Err(AssemblyError::InvalidLimit)
        ));
        assert!(matches!(
            FullFileAssembler::new(8, MAX_ASSEMBLED_BYTES + 1, 4),
            Err(AssemblyError::InvalidLimit)
        ));
        assert!(matches!(
            FullFileAssembler::new(9, 8, 4),
            Err(AssemblyError::EncodedLimit)
        ));
        assert!(matches!(
            FullFileAssembler::new(8, 8, 0),
            Err(AssemblyError::InvalidChunkSize)
        ));
        assert!(matches!(
            FullFileAssembler::new(8, 8, MAX_WINDOW_BYTES + 1),
            Err(AssemblyError::InvalidChunkSize)
        ));
    }
}
