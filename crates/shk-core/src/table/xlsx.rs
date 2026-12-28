//! The parts of the workbook format that every reader of `.xlsx` files needs:
//! which part holds which sheet, and where a cell is.

use anyhow::{Context, Result};
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};
use std::collections::HashMap;
use std::path::Path;

use super::workbook::WorkbookSheet;
use crate::document_masker::local_name;

const MAX_XLSX_ROWS: usize = 1_048_576;
pub(crate) const MAX_XLSX_COLS: usize = 16_384;

/// Whether `path` names a workbook that shk can read.
pub(crate) fn is_workbook_path(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("xlsx"))
}

pub(crate) struct SheetInfo {
    pub(crate) name: String,
    pub(crate) rel_id: String,
    pub(crate) hidden: bool,
}

/// The sheets, with the parts the workbook's relationships point at. A part does not
/// have to be called `xl/worksheets/sheetN.xml`, so readers that look for
/// cell text must ask the workbook rather than guess from the name.
pub(crate) fn workbook_sheets(workbook_xml: &str, rels_xml: &str) -> Result<Vec<WorkbookSheet>> {
    let targets = relationship_targets(rels_xml);
    Ok(parse_workbook_sheets(workbook_xml)?
        .iter()
        .map(|sheet| WorkbookSheet {
            part: targets.get(&sheet.rel_id).cloned().flatten(),
            hidden: sheet.hidden,
        })
        .collect())
}

pub(crate) fn parse_workbook_sheets(xml: &str) -> Result<Vec<SheetInfo>> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut sheets = Vec::new();
    loop {
        match reader.read_event_into(&mut buf)? {
            Event::Empty(tag) | Event::Start(tag) if local_name(tag.name().as_ref()) == "sheet" => {
                let name = attr(&tag, "name").unwrap_or_default();
                let rel_id = attr(&tag, "id").unwrap_or_default();
                let hidden = attr(&tag, "state")
                    .is_some_and(|state| state == "hidden" || state == "veryHidden");
                sheets.push(SheetInfo {
                    name,
                    rel_id,
                    hidden,
                });
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    Ok(sheets)
}

/// The part that the relationship `rel_id` points at.
pub(crate) fn resolve_sheet_path(rels: &str, rel_id: &str) -> Option<String> {
    relationship_targets(rels).remove(rel_id).flatten()
}

/// The parts that relationships point at, by the ID of the relationship.
/// `None` for one that points outside the workbook or at no valid path.
fn relationship_targets(rels: &str) -> HashMap<String, Option<String>> {
    let mut targets = HashMap::new();
    let mut reader = Reader::from_str(rels);
    let mut buf = Vec::new();
    // What comes before a syntax error still counts.
    while let Ok(event) = reader.read_event_into(&mut buf) {
        match event {
            Event::Empty(tag) | Event::Start(tag)
                if local_name(tag.name().as_ref()) == "Relationship" =>
            {
                let is_external = attr(&tag, "TargetMode")
                    .is_some_and(|mode| mode.eq_ignore_ascii_case("external"));
                if let Some(id) = attr(&tag, "Id").filter(|id| !id.is_empty()) {
                    targets.entry(id).or_insert_with(|| {
                        attr(&tag, "Target")
                            .filter(|_| !is_external)
                            .and_then(|target| normalize_sheet_target(&target))
                    });
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    targets
}

fn normalize_sheet_target(target: &str) -> Option<String> {
    if target.contains("://") || target.starts_with("//") || target.contains('\\') {
        return None;
    }
    let raw = if target.starts_with('/') {
        target.trim_start_matches('/').to_string()
    } else if target.starts_with("xl/") {
        target.to_string()
    } else {
        format!("xl/{target}")
    };
    let mut parts = Vec::new();
    for part in raw.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            value => parts.push(value),
        }
    }
    let path = parts.join("/");
    (!path.is_empty()).then_some(path)
}

/// Tracks the coordinate of the cell being read. `<row r>` and `<c r>` are
/// optional in OOXML: without them a row follows the previous row and a cell
/// follows the previous cell.
#[derive(Default)]
pub(crate) struct CellCursor {
    row: Option<usize>,
    next_col: usize,
}

impl CellCursor {
    /// The 0-based row that `tag` starts.
    pub(crate) fn enter_row(&mut self, tag: &BytesStart<'_>) -> Result<usize> {
        let explicit = attr(tag, "r")
            .map(|raw| {
                raw.parse::<usize>()
                    .ok()
                    .and_then(|n| n.checked_sub(1))
                    .filter(|row| *row < MAX_XLSX_ROWS)
                    .context("invalid xlsx row number")
            })
            .transpose()?;
        let row = explicit.unwrap_or_else(|| self.row.map_or(0, |row| row + 1));
        self.row = Some(row);
        self.next_col = 0;
        Ok(row)
    }

    /// The 0-based row and column of the cell that `tag` starts.
    pub(crate) fn enter_cell(&mut self, tag: &BytesStart<'_>) -> Result<(usize, usize)> {
        let coord = match attr(tag, "r") {
            Some(raw) => parse_cell_ref(&raw).context("invalid xlsx cell reference")?,
            None => (self.row.context("xlsx cell outside a row")?, self.next_col),
        };
        self.row = Some(coord.0);
        self.next_col = coord.1 + 1;
        Ok(coord)
    }
}

pub(crate) fn parse_cell_ref(raw: &str) -> Option<(usize, usize)> {
    let split = raw.find(|ch: char| ch.is_ascii_digit())?;
    let (col_raw, row_raw) = raw.split_at(split);
    let mut col = 0usize;
    for byte in col_raw.bytes() {
        if !byte.is_ascii_alphabetic() {
            return None;
        }
        col = col
            .checked_mul(26)?
            .checked_add(usize::from(byte.to_ascii_uppercase() - b'A' + 1))?;
    }
    let row = row_raw.parse::<usize>().ok()?;
    if row > MAX_XLSX_ROWS || col > MAX_XLSX_COLS {
        return None;
    }
    Some((row.checked_sub(1)?, col.checked_sub(1)?))
}

pub(crate) fn attr(tag: &BytesStart<'_>, name: &str) -> Option<String> {
    tag.attributes()
        .flatten()
        .find(|attr| local_name(attr.key.as_ref()) == name)
        .and_then(|attr| {
            quick_xml::escape::unescape(attr.value.as_ref())
                .ok()
                .map(|value| value.into_owned())
        })
}
