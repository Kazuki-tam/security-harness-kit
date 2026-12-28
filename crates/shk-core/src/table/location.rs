//! Turns the places of findings into cells.

use serde::{Deserialize, Serialize};

use super::index::{CellPosition, TableIndex};

/// Cells listed per finding besides the first one.
const MAX_ADDITIONAL_LOCATIONS: usize = 1_000;
/// Ambiguous line ranges listed per file; the last one covers the rest.
const MAX_AMBIGUOUS_RANGES: usize = 100;

/// Where in a table a finding is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Location {
    Cell(CellLocation),
    /// A whole column.
    Column {
        /// 1-based.
        column: usize,
        /// The letters a spreadsheet gives the column.
        letters: String,
    },
}

/// What produced a finding. Given with `--table` only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Engine {
    /// The detection rules.
    Static,
    /// The classification of columns and checks of the table's structure.
    Table,
}

/// Why a column is taken to hold what it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassifiedBy {
    /// `[table.columns]` in `shk.toml`.
    Config,
    /// Its name.
    Dictionary,
    /// Its values.
    Shape,
}

/// A cell as reports show it. All numbers are 1-based.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CellLocation {
    /// The name a spreadsheet gives the cell, such as `E32`.
    pub cell: String,
    pub row: usize,
    /// The column of the table, not the character position in the line.
    pub column: usize,
    /// Counts neither the header nor blank lines. Given with `--table` only,
    /// and not in the header.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub record: Option<usize>,
    pub physical_line_start: usize,
    pub physical_line_end: usize,
}

impl From<CellPosition> for Location {
    fn from(position: CellPosition) -> Self {
        Self::Cell(CellLocation {
            cell: position.cell_name(),
            row: position.row,
            column: position.column,
            record: position.record,
            physical_line_start: position.line_start,
            physical_line_end: position.line_end,
        })
    }
}

/// What a finding in a table says beyond an ordinary one. Empty for findings
/// in anything else.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableDetails {
    /// The first cell that holds the value. Missing when no occurrence lies in
    /// one certain cell.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub location: Option<Location>,
    /// How often the value occurs, whether or not its cells are known.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub location_count: Option<usize>,
    /// The other cells, up to a limit.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub additional_locations: Vec<Location>,
    /// Whether cells are missing from `additional_locations` because of the
    /// limit.
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub locations_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub engine: Option<Engine>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub classified_by: Option<ClassifiedBy>,
}

impl TableDetails {
    /// Counts one occurrence of the value.
    pub(crate) fn add(&mut self, cell: Option<CellPosition>) {
        *self.location_count.get_or_insert(0) += 1;
        let Some(cell) = cell else { return };
        if self.location.is_none() {
            self.location = Some(cell.into());
        } else if self.additional_locations.len() < MAX_ADDITIONAL_LOCATIONS {
            self.additional_locations.push(cell.into());
        } else {
            self.locations_truncated = true;
        }
    }
}

/// Something about the structure of a table that limits what can be said
/// about its cells. Not a finding: it does not affect the exit code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableDiagnostic {
    pub rule_id: String,
    pub severity: String,
    pub file: String,
    pub line_start: usize,
    pub line_end: usize,
    pub message: String,
}

pub(crate) fn table_diagnostics(file: &str, index: &TableIndex<'_>) -> Vec<TableDiagnostic> {
    let diagnostic =
        |rule_id: &str, severity: &str, line_start, line_end, message| TableDiagnostic {
            rule_id: rule_id.into(),
            severity: severity.into(),
            file: file.into(),
            line_start,
            line_end,
            message,
        };
    let ranges = index.ambiguous_lines();
    let mut diagnostics: Vec<TableDiagnostic> = ranges
        .iter()
        .take(MAX_AMBIGUOUS_RANGES)
        .map(|range| {
            diagnostic(
                "table.ambiguous_structure",
                "low",
                range.first,
                range.last,
                "Cell positions are not given here: the quoting does not show for certain where cells and rows end".into(),
            )
        })
        .collect();
    if ranges.len() > MAX_AMBIGUOUS_RANGES
        && let (Some(shown), Some(last)) = (diagnostics.last_mut(), ranges.last())
    {
        shown.line_end = last.last;
        shown.message = format!(
            "Cell positions are not given in {} places here: the quoting does not show for certain where cells and rows end",
            ranges.len() - MAX_AMBIGUOUS_RANGES + 1
        );
    }

    let columns = index.column_count();
    let mut irregular = index
        .rows()
        .filter(|row| row.values().len() != columns)
        .filter_map(|row| row.position(0));
    if let Some(first) = irregular.next() {
        diagnostics.push(diagnostic(
            "table.irregular_row",
            "info",
            first.line_start,
            first.line_end,
            format!(
                "{} row(s) do not have {columns} fields like the first row; this is the first of them",
                irregular.count() + 1
            ),
        ));
    }
    diagnostics
}

/// Turns lines and columns (both 1-based, columns in characters) into offsets
/// with one walk over a text, so they must be asked for in ascending order.
/// `source_len` is what a character counts for: its length in the bytes the
/// offsets refer to.
pub(crate) struct OffsetWalker<'t, F> {
    chars: std::str::Chars<'t>,
    line: usize,
    column: usize,
    offset: usize,
    source_len: F,
}

impl<'t, F: Fn(char) -> usize> OffsetWalker<'t, F> {
    pub(crate) fn new(text: &'t str, source_len: F) -> Self {
        Self {
            chars: text.chars(),
            line: 1,
            column: 1,
            offset: 0,
            source_len,
        }
    }

    pub(crate) fn offset_of(&mut self, line: usize, column: usize) -> usize {
        while (self.line, self.column) < (line, column) {
            let Some(ch) = self.chars.next() else { break };
            self.offset += (self.source_len)(ch);
            if ch == '\n' {
                self.line += 1;
                self.column = 1;
            } else {
                self.column += 1;
            }
        }
        self.offset
    }
}

/// The cell of each match, given as line, column and matched text.
pub(crate) fn cells_of_matches<'m>(
    index: &TableIndex<'_>,
    matches: impl Iterator<Item = (usize, usize, &'m str)>,
) -> Vec<Option<CellPosition>> {
    let matches: Vec<_> = matches.collect();
    let mut order: Vec<usize> = (0..matches.len()).collect();
    order.sort_by_key(|&i| (matches[i].0, matches[i].1));
    let text = index.text();
    let mut walker = OffsetWalker::new(text, char::len_utf8);
    let mut cells = vec![None; matches.len()];
    for i in order {
        let (line, column, matched) = matches[i];
        let start = walker.offset_of(line, column);
        // Some rules report a value without the text around it.
        if text[start..].starts_with(matched) {
            cells[i] = index.cell_at(start..start + matched.len());
        }
    }
    cells
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locations_are_counted_beyond_the_limit() {
        let cell = |row| CellPosition {
            row,
            column: 5,
            record: None,
            line_start: row,
            line_end: row,
        };
        let mut details = TableDetails::default();
        details.add(None);
        assert_eq!(
            (details.location.is_none(), details.location_count),
            (true, Some(1))
        );
        for row in 2..=1_002 {
            details.add(Some(cell(row)));
        }
        assert_eq!(details.location, Some(cell(2).into()));
        assert_eq!(details.additional_locations.len(), 1_000);
        assert_eq!(details.location_count, Some(1_002));
        assert!(!details.locations_truncated);
        details.add(Some(cell(1_003)));
        assert_eq!(details.additional_locations.len(), 1_000);
        assert_eq!(details.location_count, Some(1_003));
        assert!(details.locations_truncated);
    }

    #[test]
    fn matches_are_located_in_any_order() {
        let text = "氏名,x,y\n\"改\n行\",京都,京都\n";
        let index = TableIndex::build(text, b',');
        let cells = cells_of_matches(
            &index,
            [
                (3, 7, "京都"),
                (3, 4, "京都"),
                (2, 2, "改\n行"),
                (1, 1, "別"),
            ]
            .into_iter(),
        );
        let names: Vec<_> = cells.iter().map(|c| c.map(|c| c.cell_name())).collect();
        assert_eq!(
            names,
            [
                Some("C2".into()),
                Some("B2".into()),
                Some("A2".into()),
                None
            ]
        );
    }

    #[test]
    fn many_ambiguous_places_are_summed_up() {
        let text = format!("a,b\n{}", "\"x\"y,1\nz,2\n".repeat(150));
        let diagnostics = table_diagnostics("t.csv", &TableIndex::build(&text, b','));
        assert_eq!(diagnostics.len(), 100);
        assert_eq!((diagnostics[0].line_start, diagnostics[0].line_end), (2, 2));
        assert_eq!(
            (diagnostics[99].line_start, diagnostics[99].line_end),
            (200, 300)
        );
        assert!(diagnostics[99].message.contains("in 51 places"));
    }

    #[test]
    fn irregular_rows_are_reported_once() {
        let diagnostics =
            table_diagnostics("t.csv", &TableIndex::build("a,b\n1\n1,2\n1,2,3\n", b','));
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].rule_id, "table.irregular_row");
        assert_eq!(diagnostics[0].line_start, 2);
        assert!(diagnostics[0].message.starts_with("2 row(s)"));
    }
}
