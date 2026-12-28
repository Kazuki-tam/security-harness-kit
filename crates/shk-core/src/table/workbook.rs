//! Finds the cells that the extracted text of a workbook belongs to.
//!
//! Scans read a workbook as one text per part: the shared strings, and each
//! worksheet. While a part is extracted, a [`CellTracker`] notes which shared
//! string or cell every piece of the text comes from. A [`Workbook`] then
//! brings the parts together, because a shared string is shown by any number
//! of cells, or by none. A sheet whose cells cannot be told for certain gets
//! no positions at all.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::Range;

use quick_xml::events::BytesStart;

use super::location::{CellLocation, CellPart, Location, MAX_ADDITIONAL_LOCATIONS, TableDetails};
use super::xlsx::{CellCursor, MAX_XLSX_COLS, attr};
use crate::document_masker::{DocumentTextEntry, local_name};
use crate::table::index::column_name;

const SHARED_STRINGS_PART: &str = "xl/sharedStrings.xml";
/// Additional locations listed per part. One long shared string can hold
/// thousands of values and be shown by thousands of cells, so the limit per
/// finding alone would let a small file produce a huge report.
const MAX_ADDITIONAL_LOCATIONS_PER_PART: usize = 100_000;
/// Sheets without a part that are listed. More are not the work of a
/// spreadsheet program, and there is nothing in the file to say about them.
const MAX_MISSING_SHEETS: usize = 100;
/// The owner of text that is in no cell, such as a page header, and of the
/// index a cell uses to point at a shared string.
const NO_OWNER: u32 = u32::MAX;

/// A piece of extracted text.
#[derive(Clone, Copy)]
struct Span {
    start: u32,
    end: u32,
    /// Index of the shared string or cell, or [`NO_OWNER`].
    owner: u32,
    part: CellPart,
}

/// A cell that holds a value or a formula.
#[derive(Clone, Copy)]
struct SheetCell {
    /// 1-based.
    row: u32,
    column: u32,
    /// The shared string that is its value.
    shared: Option<u32>,
    formula: bool,
    /// Its row is hidden.
    hidden: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PartKind {
    SharedStrings,
    Worksheet,
    /// A chart sheet, or no part of a workbook at all.
    Other,
}

/// Where the extracted text of one part comes from.
pub(crate) struct PartMap {
    kind: PartKind,
    /// The cells of the part cannot be told for certain.
    uncertain: bool,
    /// In the order of the text.
    spans: Vec<Span>,
    /// The first span of each shared string or cell.
    first_spans: Vec<u32>,
    /// Cells of a worksheet, from left to right and top to bottom.
    cells: Vec<SheetCell>,
    /// By 0-based column; shorter when no later column is hidden.
    hidden_columns: Vec<bool>,
}

impl PartMap {
    /// The shared string or cell that holds all of `range`.
    fn owner_of(&self, range: Range<usize>) -> Option<(u32, CellPart)> {
        let first = self
            .spans
            .partition_point(|span| span.end as usize <= range.start);
        let mut touched = self.spans[first..]
            .iter()
            .take_while(|span| (span.start as usize) < range.end);
        let Span { owner, part, .. } = *touched.next()?;
        (owner != NO_OWNER && touched.all(|span| span.owner == owner)).then_some((owner, part))
    }

    /// The value of a shared string or cell, without phonetic guides.
    fn value<'t>(&self, text: &'t str, owner: u32) -> Cow<'t, str> {
        let first = self.first_spans[owner as usize] as usize;
        let last = self
            .first_spans
            .get(owner as usize + 1)
            .map_or(self.spans.len(), |&next| next as usize);
        let mut value = Cow::Borrowed("");
        for span in &self.spans[first..last] {
            if span.owner == owner && span.part == CellPart::Value {
                value += &text[span.start as usize..span.end as usize];
            }
        }
        value
    }
}

/// Follows the XML of a part while its text is extracted.
pub(crate) struct CellTracker {
    map: Option<PartMap>,
    cursor: CellCursor,
    /// What the text of the current element is.
    field: Option<CellPart>,
    in_phonetic: bool,
    in_sheet_data: bool,
    /// Whether a shared string or a cell is open. It is the last one.
    is_open: bool,
    row: usize,
    row_hidden: bool,
    last_cell: Option<(usize, usize)>,
    is_shared_cell: bool,
    shared_index: String,
}

impl CellTracker {
    pub(crate) fn new() -> Self {
        Self {
            map: None,
            cursor: CellCursor::default(),
            field: None,
            in_phonetic: false,
            in_sheet_data: false,
            is_open: false,
            row: 0,
            row_hidden: false,
            last_cell: None,
            is_shared_cell: false,
            shared_index: String::new(),
        }
    }

    /// Takes a start tag, or an empty element.
    pub(crate) fn open(&mut self, tag: &BytesStart<'_>, is_empty: bool) {
        let name = tag.name();
        let name = local_name(name.as_ref());
        let map = self.map.get_or_insert_with(|| PartMap {
            kind: match name {
                "sst" => PartKind::SharedStrings,
                "worksheet" => PartKind::Worksheet,
                _ => PartKind::Other,
            },
            uncertain: false,
            spans: Vec::new(),
            first_spans: Vec::new(),
            cells: Vec::new(),
            hidden_columns: Vec::new(),
        });
        if map.uncertain {
            return;
        }
        match (map.kind, name) {
            (PartKind::SharedStrings, "si") => {
                map.first_spans.push(map.spans.len() as u32);
                self.is_open = !is_empty;
            }
            (PartKind::Worksheet, "col") if is_true(tag, "hidden") => {
                hide_columns(&mut map.hidden_columns, tag);
            }
            (PartKind::Worksheet, "sheetData") => self.in_sheet_data = !is_empty,
            (PartKind::Worksheet, "row") if self.in_sheet_data => {
                match self.cursor.enter_row(tag) {
                    Ok(row) => self.row = row,
                    Err(_) => map.uncertain = true,
                }
                self.row_hidden = is_true(tag, "hidden");
            }
            (PartKind::Worksheet, "c") if self.in_sheet_data => {
                // Cells are in order, and in the row they say. Programs do not
                // agree on what a file that breaks this shows.
                let cell = self.cursor.enter_cell(tag).ok();
                let Some((row, column)) =
                    cell.filter(|cell| cell.0 == self.row && self.last_cell < Some(*cell))
                else {
                    map.uncertain = true;
                    return;
                };
                self.last_cell = cell;
                if is_empty {
                    return;
                }
                self.is_open = true;
                self.is_shared_cell = attr(tag, "t").as_deref() == Some("s");
                self.shared_index.clear();
                map.first_spans.push(map.spans.len() as u32);
                map.cells.push(SheetCell {
                    row: row as u32 + 1,
                    column: column as u32 + 1,
                    shared: None,
                    formula: false,
                    hidden: self.row_hidden,
                });
            }
            (_, "rPh") if self.is_open => self.in_phonetic = !is_empty,
            (_, "t" | "v" | "f") if self.is_open => {
                if name == "f"
                    && let Some(cell) = map.cells.last_mut()
                {
                    cell.formula = true;
                }
                self.field = (!is_empty).then_some(match name {
                    _ if self.in_phonetic => CellPart::Phonetic,
                    "f" => CellPart::Formula,
                    _ => CellPart::Value,
                });
            }
            _ => {}
        }
    }

    /// Takes the name of an end tag.
    pub(crate) fn close(&mut self, name: &str) {
        let Some(map) = self.map.as_mut().filter(|map| !map.uncertain) else {
            return;
        };
        match (map.kind, local_name(name)) {
            (_, "t" | "v" | "f") => self.field = None,
            (_, "rPh") => self.in_phonetic = false,
            (PartKind::SharedStrings, "si") => self.is_open = false,
            (PartKind::Worksheet, "sheetData") => self.in_sheet_data = false,
            (PartKind::Worksheet, "c") if self.is_open => {
                self.is_open = false;
                let owner = map.cells.len() as u32 - 1;
                let Some(cell) = map.cells.last_mut() else {
                    return;
                };
                // `<c t="s"><v/></c>` is an empty cell.
                let index = self.shared_index.trim();
                if !index.is_empty() {
                    match index.parse() {
                        Ok(index) => cell.shared = Some(index),
                        Err(_) => map.uncertain = true,
                    }
                }
                let has_text = map.spans.last().is_some_and(|span| span.owner == owner);
                if !cell.formula && cell.shared.is_none() && !has_text {
                    map.cells.pop();
                    map.first_spans.pop();
                }
            }
            _ => {}
        }
    }

    /// Takes text that was extracted to `start`.
    pub(crate) fn text(&mut self, text: &str, start: usize) {
        let Some(map) = self.map.as_mut().filter(|map| !map.uncertain) else {
            return;
        };
        let (Ok(start), Ok(end)) = (u32::try_from(start), u32::try_from(start + text.len())) else {
            map.uncertain = true;
            return;
        };
        let (owner, part) = match self.field {
            Some(CellPart::Value) if self.is_shared_cell => {
                self.shared_index.push_str(text);
                (NO_OWNER, CellPart::Value)
            }
            Some(part) if self.is_open => (map.first_spans.len() as u32 - 1, part),
            _ if text.trim().is_empty() => return,
            _ => (NO_OWNER, CellPart::Value),
        };
        match map.spans.last_mut() {
            Some(last) if (last.end, last.owner, last.part) == (start, owner, part) => {
                last.end = end;
            }
            _ => map.spans.push(Span {
                start,
                end,
                owner,
                part,
            }),
        }
    }

    pub(crate) fn finish(self) -> Option<PartMap> {
        self.map
    }
}

fn is_true(tag: &BytesStart<'_>, name: &str) -> bool {
    attr(tag, name).is_some_and(|value| value == "1" || value == "true")
}

fn hide_columns(hidden: &mut Vec<bool>, tag: &BytesStart<'_>) {
    let number = |name| attr(tag, name).and_then(|value| value.parse::<usize>().ok());
    let (Some(min @ 1..), Some(max)) = (number("min"), number("max")) else {
        return;
    };
    let max = max.min(MAX_XLSX_COLS);
    if min > max {
        return;
    }
    if hidden.len() < max {
        hidden.resize(max, false);
    }
    hidden[min - 1..max].fill(true);
}

/// A sheet as the workbook lists it.
pub(crate) struct WorkbookSheet {
    /// Missing when the workbook does not say which part holds the sheet, or
    /// has no such part.
    pub(crate) part: Option<String>,
    pub(crate) hidden: bool,
}

/// A worksheet whose cells are certain.
struct Sheet<'e> {
    /// Its 1-based place in the workbook. Hidden sheets count.
    number: usize,
    hidden: bool,
    text: &'e str,
    map: &'e PartMap,
    /// The rows that are records, once that is known.
    records: Option<Vec<u32>>,
}

/// Where a match lies in the extracted text of a part.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum TextOrigin {
    Shared {
        string: u32,
        part: CellPart,
    },
    /// The numbers are indexes into [`Workbook::sheets`] and
    /// [`PartMap::cells`], so cells sort as they are shown.
    Cell(CellId, CellPart),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct CellId {
    sheet: u32,
    cell: u32,
}

/// A worksheet without cell positions.
pub(crate) struct UncertainSheet {
    /// The index of its extracted text, if it has any.
    pub(crate) entry: Option<usize>,
    /// Its place in the workbook, if that is known.
    pub(crate) number: Option<usize>,
}

pub(crate) struct Workbook<'e> {
    entries: &'e [DocumentTextEntry],
    shared: Option<(&'e str, &'e PartMap)>,
    sheets: Vec<Sheet<'e>>,
    /// The cells that show each shared string, in order.
    references: Vec<(u32, CellId)>,
    uncertain: Vec<UncertainSheet>,
    /// All cells that show a shared string are known.
    complete: bool,
}

impl<'e> Workbook<'e> {
    /// `sheets` is `None` when the workbook's list of sheets is unreadable.
    pub(crate) fn new(entries: &'e [DocumentTextEntry], sheets: Option<&[WorkbookSheet]>) -> Self {
        let shared = entries
            .iter()
            .find(|entry| entry.entry_path == SHARED_STRINGS_PART)
            .and_then(|entry| Some((entry.text.as_str(), entry.map.as_ref()?)))
            .filter(|(_, map)| map.kind == PartKind::SharedStrings && !map.uncertain);
        let shared_count = shared.map_or(0, |(_, map)| map.first_spans.len());

        let listed = sheets.unwrap_or_default();
        let mut numbers: HashMap<&str, Option<usize>> = HashMap::new();
        for (i, sheet) in listed.iter().enumerate() {
            if let Some(part) = &sheet.part {
                // A part that is two sheets has no certain number.
                numbers
                    .entry(part.as_str())
                    .and_modify(|number| *number = None)
                    .or_insert(Some(i + 1));
            }
        }
        let mut uncertain: Vec<UncertainSheet> = listed
            .iter()
            .enumerate()
            .filter(|(_, sheet)| sheet.part.is_none())
            .take(MAX_MISSING_SHEETS)
            .map(|(i, _)| UncertainSheet {
                entry: None,
                number: Some(i + 1),
            })
            .collect();
        let mut certain = Vec::new();
        for (i, entry) in entries.iter().enumerate() {
            let Some(map) = &entry.map else { continue };
            if map.kind != PartKind::Worksheet {
                continue;
            }
            let number = numbers.get(entry.entry_path.as_str()).copied().flatten();
            let resolved = !map.uncertain
                && map
                    .cells
                    .iter()
                    .filter_map(|cell| cell.shared)
                    .all(|string| (string as usize) < shared_count);
            match number {
                Some(number) if resolved => certain.push(Sheet {
                    number,
                    hidden: listed[number - 1].hidden,
                    text: &entry.text,
                    map,
                    records: None,
                }),
                _ => uncertain.push(UncertainSheet {
                    entry: Some(i),
                    number,
                }),
            }
        }
        certain.sort_by_key(|sheet| sheet.number);
        uncertain.sort_by_key(|sheet| sheet.number);

        let mut references: Vec<(u32, CellId)> = (0..)
            .zip(&certain)
            .flat_map(|(sheet, Sheet { map, .. })| {
                (0..).zip(&map.cells).filter_map(move |(cell, c)| {
                    c.shared.map(|string| (string, CellId { sheet, cell }))
                })
            })
            .collect();
        references.sort_unstable();
        Self {
            entries,
            shared,
            sheets: certain,
            references,
            complete: sheets.is_some() && uncertain.is_empty(),
            uncertain,
        }
    }

    pub(crate) fn uncertain_sheets(&self) -> &[UncertainSheet] {
        &self.uncertain
    }

    pub(crate) fn part(&self, entry: usize) -> WorkbookPart<'_> {
        let entry = &self.entries[entry];
        let map = entry.map.as_ref();
        WorkbookPart {
            workbook: self,
            text: &entry.text,
            map,
            sheet: self
                .sheets
                .iter()
                .position(|sheet| map.is_some_and(|map| std::ptr::eq(sheet.map, map))),
        }
    }

    /// Indexes for the functions below.
    pub(crate) fn sheets(&self) -> Range<usize> {
        0..self.sheets.len()
    }

    pub(crate) fn sheet_number(&self, sheet: usize) -> usize {
        self.sheets[sheet].number
    }

    pub(crate) fn is_sheet_hidden(&self, sheet: usize) -> bool {
        self.sheets[sheet].hidden
    }

    pub(crate) fn is_column_hidden(&self, sheet: usize, column: usize) -> bool {
        let hidden = &self.sheets[sheet].map.hidden_columns;
        self.sheets[sheet].hidden || hidden.get(column - 1).copied().unwrap_or(false)
    }

    /// Row, column and value of the cells that are not empty, in order. The
    /// value is empty for a formula without a saved result.
    pub(crate) fn cells(
        &self,
        sheet: usize,
    ) -> impl Iterator<Item = (usize, usize, Cow<'e, str>)> + '_ {
        let Sheet { text, map, .. } = self.sheets[sheet];
        (0..).zip(&map.cells).filter_map(move |(i, cell)| {
            let value = match (cell.shared, self.shared) {
                (Some(string), Some((text, shared))) => shared.value(text, string),
                _ => map.value(text, i),
            };
            (cell.formula || !value.is_empty()).then_some((
                cell.row as usize,
                cell.column as usize,
                value,
            ))
        })
    }

    /// Lets positions tell the number of their record: records start at
    /// `first_row`.
    pub(crate) fn number_records(&mut self, sheet: usize, first_row: usize) {
        let mut rows: Vec<u32> = self
            .cells(sheet)
            .map(|(row, ..)| row as u32)
            .skip_while(|&row| (row as usize) < first_row)
            .collect();
        rows.dedup();
        self.sheets[sheet].records = Some(rows);
    }

    /// The cells that show a shared string.
    fn cells_of(&self, string: u32) -> &[(u32, CellId)] {
        let start = self.references.partition_point(|(s, _)| *s < string);
        let rest = &self.references[start..];
        &rest[..rest.partition_point(|(s, _)| *s == string)]
    }

    fn location(&self, id: CellId, part: CellPart) -> Location {
        let sheet = &self.sheets[id.sheet as usize];
        let cell = sheet.map.cells[id.cell as usize];
        let column = cell.column as usize;
        Location::Cell(CellLocation {
            cell: format!("{}{}", column_name(column), cell.row),
            row: cell.row as usize,
            column,
            record: sheet
                .records
                .as_ref()
                .and_then(|rows| rows.binary_search(&cell.row).ok())
                .map(|i| i + 1),
            physical_line_start: None,
            physical_line_end: None,
            sheet_index: Some(sheet.number),
            part: Some(part),
            hidden: cell.hidden || self.is_column_hidden(id.sheet as usize, column),
        })
    }
}

/// The extracted text of one part of a workbook.
#[derive(Clone, Copy)]
pub(crate) struct WorkbookPart<'w> {
    workbook: &'w Workbook<'w>,
    text: &'w str,
    map: Option<&'w PartMap>,
    /// Missing for shared strings and uncertain sheets.
    sheet: Option<usize>,
}

impl<'w> WorkbookPart<'w> {
    pub(crate) fn text(&self) -> &'w str {
        self.text
    }

    /// Where `range` of the text comes from, if that is a single place.
    pub(crate) fn origin(&self, range: Range<usize>) -> Option<TextOrigin> {
        let map = self.map.filter(|map| !map.uncertain)?;
        let (owner, part) = map.owner_of(range)?;
        match map.kind {
            PartKind::SharedStrings => Some(TextOrigin::Shared {
                string: owner,
                part,
            }),
            PartKind::Worksheet => Some(TextOrigin::Cell(
                CellId {
                    sheet: self.sheet? as u32,
                    cell: owner,
                },
                part,
            )),
            PartKind::Other => None,
        }
    }

    /// Describes the findings of the part, given the origins of every
    /// occurrence of each.
    pub(crate) fn describe<'f>(
        &self,
        findings: impl Iterator<Item = (&'f mut TableDetails, Vec<Option<TextOrigin>>)>,
    ) {
        let mut budget = MAX_ADDITIONAL_LOCATIONS_PER_PART;
        for (details, origins) in findings {
            self.describe_one(details, origins, &mut budget);
        }
    }

    fn describe_one(
        &self,
        details: &mut TableDetails,
        mut origins: Vec<Option<TextOrigin>>,
        budget: &mut usize,
    ) {
        let workbook = self.workbook;
        let shown = |origin: &Option<TextOrigin>| match origin {
            Some(TextOrigin::Shared { string, .. }) => Some(workbook.cells_of(*string).len()),
            _ => None,
        };
        // A string that no cell shows is still one occurrence in the file.
        details.location_count = Some(origins.iter().map(|o| shown(o).unwrap_or(1).max(1)).sum());
        details.unreferenced = workbook.complete && origins.iter().all(|o| shown(o) == Some(0));

        let limit = MAX_ADDITIONAL_LOCATIONS.min(*budget);
        // A value can occur more than once in the same text.
        origins.sort_unstable();
        origins.dedup();
        let mut cells: Vec<(CellId, CellPart)> = Vec::new();
        for origin in origins.into_iter().flatten() {
            match origin {
                TextOrigin::Cell(id, part) => cells.push((id, part)),
                TextOrigin::Shared { string, part } => {
                    let all = workbook.cells_of(string);
                    // One more than is listed, to see that some are missing.
                    let kept = all.len().min(limit + 2);
                    cells.extend(all[..kept].iter().map(|&(_, id)| (id, part)));
                }
            }
        }
        cells.sort_unstable();
        let mut locations = cells
            .into_iter()
            .map(|(id, part)| workbook.location(id, part));
        details.location = locations.next();
        details.additional_locations = locations.by_ref().take(limit).collect();
        details.locations_truncated = locations.next().is_some();
        *budget -= details.additional_locations.len();
    }
}
