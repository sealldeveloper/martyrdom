use eframe::egui;
use std::fmt::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pane {
    Offset,
    Hex,
    Ascii,
}

// 16 offset digits, two spaces, 16 triplets plus a group gap, then " | ".
const HEX: usize = 18;
const ASCII: usize = HEX + 49 + 3;

#[derive(Clone, Copy, Debug)]
pub struct Selection {
    pane: Pane,
    anchor: usize,
    end: usize,
}

impl Selection {
    fn start(row: usize, column: usize, len: usize) -> Option<Self> {
        let pane = if column < 16 {
            Pane::Offset
        } else if (HEX..HEX + 48).contains(&column) && column != HEX + 24 {
            Pane::Hex
        } else if (ASCII..ASCII + 16).contains(&column) {
            Pane::Ascii
        } else {
            return None;
        };
        let anchor = row * 16 + byte_column(pane, column);
        (anchor < len).then_some(Self {
            pane,
            anchor,
            end: anchor,
        })
    }

    fn extend(&mut self, row: usize, column: usize, len: usize) {
        if self.pane == Pane::Offset {
            return;
        }
        self.end = (row * 16 + byte_column(self.pane, column)).min(len.saturating_sub(1));
    }

    fn range(self) -> std::ops::RangeInclusive<usize> {
        self.anchor.min(self.end)..=self.anchor.max(self.end)
    }

    pub fn contains(self, pane: Pane, index: usize) -> bool {
        self.pane == pane && self.range().contains(&index)
    }

    fn text(self, bytes: &[u8], base: u64) -> Option<String> {
        if self.pane == Pane::Offset {
            return Some(format!("{:016X}", base.checked_add(self.anchor as u64)?));
        }
        let mut result = String::new();
        for &byte in bytes.get(self.range())? {
            match self.pane {
                Pane::Offset => unreachable!(),
                Pane::Hex => {
                    if !result.is_empty() {
                        result.push(' ');
                    }
                    write!(result, "{byte:02X}").unwrap();
                }
                Pane::Ascii => result.push(printable(byte)),
            }
        }
        Some(result)
    }
}

pub fn printable(byte: u8) -> char {
    if (0x20..=0x7e).contains(&byte) {
        char::from(byte)
    } else {
        '.'
    }
}

fn byte_column(pane: Pane, column: usize) -> usize {
    match pane {
        Pane::Offset => 0,
        Pane::Ascii => column.saturating_sub(ASCII).min(15),
        Pane::Hex => {
            let x = column.saturating_sub(HEX);
            ((x - usize::from(x >= 24)) / 3).min(15)
        }
    }
}

// One stable interaction covers all virtualized rows, even as the viewport moves.
pub fn interact(
    ui: &mut egui::Ui,
    selection: &mut Option<Selection>,
    bytes: &[u8],
    base: u64,
    visible: std::ops::Range<usize>,
    stride: f32,
) {
    let font = egui::TextStyle::Monospace.resolve(ui.style());
    let width = ui.fonts_mut(|f| f.glyph_width(&font, '0'));
    let origin = ui.cursor().min;
    let rect = egui::Rect::from_min_size(
        origin,
        egui::vec2(width * (ASCII + 16) as f32, visible.len() as f32 * stride),
    );
    let response = ui.interact(
        rect,
        ui.make_persistent_id("byte-selection"),
        egui::Sense::click_and_drag(),
    );
    let cell = |pos: egui::Pos2| {
        let y = pos.y - origin.y + visible.start as f32 * stride;
        ((y / stride) as usize, ((pos.x - origin.x) / width) as usize)
    };
    let button = egui::PointerButton::Primary;
    if (response.clicked_by(button) || response.drag_started_by(button))
        && let Some(pos) = ui
            .input(|i| i.pointer.press_origin())
            .or_else(|| response.interact_pointer_pos())
    {
        let (row, col) = cell(pos);
        if col >= HEX
            && ui.input(|i| i.modifiers.shift)
            && let Some(active) = selection
            && active.pane != Pane::Offset
        {
            active.extend(row, col, bytes.len());
        } else {
            *selection = Selection::start(row, col, bytes.len());
        }
        response.request_focus();
    }
    if (response.dragged_by(button) || response.drag_stopped_by(button))
        && let Some(active) = selection
        && let Some(pos) = response.interact_pointer_pos()
    {
        let (row, col) = cell(pos);
        active.extend(row, col, bytes.len());
    }
    if response.has_focus()
        && ui.input(|i| i.events.contains(&egui::Event::Copy))
        && let Some(text) = selection.and_then(|active| active.text(bytes, base))
    {
        ui.ctx().copy_text(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_group_gap_and_reverse_cross_row_copy() {
        assert!(Selection::start(0, 16, 32).is_none());
        assert!(Selection::start(0, HEX + 24, 32).is_none());
        assert!(Selection::start(0, ASCII - 2, 32).is_none());
        assert_eq!(Selection::start(0, HEX + 26, 32).unwrap().anchor, 8);
        let mut s = Selection::start(1, HEX + 1, 17).unwrap();
        s.extend(0, HEX + 43, 17);
        assert_eq!(s.text(b"0123456789abcd\xff\nZ", 0).unwrap(), "FF 0A 5A");
        assert!(!s.contains(Pane::Ascii, 15));
        s.extend(0, ASCII + 2, 17);
        assert_eq!(s.range(), 15..=16);
    }

    #[test]
    fn offset_drag_copies_only_one_absolute_address() {
        let mut selected = Selection::start(1, 15, 64).unwrap();
        selected.extend(3, 3, 64);
        assert!(selected.contains(Pane::Offset, 16));
        assert!(!selected.contains(Pane::Offset, 48));
        assert_eq!(
            selected.text(&[0; 64], 0x10000).unwrap(),
            "0000000000010010"
        );
    }

    #[test]
    fn ascii_clamps_short_row_and_stays_in_pane() {
        let bytes = b"0123456789abcdA \x00\xff!";
        let mut s = Selection::start(0, ASCII + 14, bytes.len()).unwrap();
        s.extend(1, ASCII + 15, bytes.len());
        assert_eq!(s.text(bytes, 0).unwrap(), "A ..!");
        assert!(Selection::start(1, ASCII + 3, bytes.len()).is_none());
        s.extend(1, HEX, bytes.len());
        assert_eq!(s.text(bytes, 0).unwrap(), "A .");
        assert!(!s.contains(Pane::Hex, 16));
    }
}
