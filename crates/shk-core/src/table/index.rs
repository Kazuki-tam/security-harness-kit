//! Finds the cell a byte of delimited text belongs to.
//!
//! The `csv` crate cannot answer that: it hides unclosed quotes and blank
//! lines, and reports no field positions. The index therefore parses the text
//! itself, keeps the places the parse is unsure about apart, and is compared
//! with the `csv` crate before it is used. A cell position is only given where
//! a spreadsheet opening the same text would show the same cell.

use std::borrow::Cow;
use std::ops::Range;

use super::reader::{looks_like_merged_rows, table_reader};

const QUOTE: u8 = b'"';

/// Cells of a table, located in the text it was built from.
///
/// Lines are counted at `\n`, as in findings. Rows are counted the way a
/// spreadsheet does: blank lines count, and a quoted line break does not start
/// a new row.
pub struct TableIndex<'t> {
    text: &'t str,
    delimiter: u8,
    /// Rows that are not blank, in order.
    records: Vec<Record>,
    /// Where each field starts; a field ends in front of the next delimiter
    /// or at the end of its record.
    field_starts: Vec<u32>,
    newlines: Vec<u32>,
    ambiguous_lines: Vec<LineRange>,
    /// Whether the first record is a header, once that is known.
    has_header: Option<bool>,
}

/// Offsets are `u32` because a table can have as many fields as bytes.
struct Record {
    start: u32,
    /// Without the line terminator.
    end: u32,
    first_field: u32,
    row: u32,
    ambiguous: bool,
}

/// Lines of the text, 1-based and inclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineRange {
    pub first: usize,
    pub last: usize,
}

impl LineRange {
    fn whole(text: &str) -> Self {
        Self {
            first: 1,
            last: text.lines().count().max(1),
        }
    }
}

/// Where a cell is. All numbers are 1-based.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CellPosition {
    pub row: usize,
    pub column: usize,
    /// Counts neither the header nor blank lines. `None` in the header, and
    /// before [`TableIndex::number_records`].
    pub record: Option<usize>,
    pub line_start: usize,
    pub line_end: usize,
}

impl CellPosition {
    /// The name a spreadsheet gives the cell, such as `E32`.
    pub fn cell_name(&self) -> String {
        format!("{}{}", column_name(self.column), self.row)
    }
}

/// The spreadsheet letters of a 1-based column number.
pub fn column_name(mut column: usize) -> String {
    let mut letters = Vec::new();
    while column > 0 {
        column -= 1;
        letters.push(char::from(b'A' + (column % 26) as u8));
        column /= 26;
    }
    letters.iter().rev().collect()
}

/// A row that is not blank and whose cells are certain.
pub struct TableRow<'i, 't> {
    index: &'i TableIndex<'t>,
    record: usize,
}

impl<'i, 't> TableRow<'i, 't> {
    pub fn row(&self) -> usize {
        self.index.records[self.record].row as usize
    }

    /// The values of the row, without quoting.
    pub fn values(&self) -> impl ExactSizeIterator<Item = Cow<'t, str>> + use<'i, 't> {
        let (index, record) = (self.index, self.record);
        (0..index.fields(record).len())
            .map(move |field| unquoted(&index.text[index.field_range(record, field)]))
    }

    /// Whether no other row, certain or not, comes before this one.
    pub(crate) fn is_first(&self) -> bool {
        self.record == 0
    }

    /// The line of the 0-based `field` and the character in it, as findings
    /// count them.
    pub(crate) fn text_position(&self, field: usize) -> (usize, usize) {
        let start = self.index.field_range(self.record, field).start;
        let before = &self.index.text[..start];
        let line_start = before.rfind('\n').map_or(0, |newline| newline + 1);
        (
            self.index.line_at(start),
            before[line_start..].chars().count() + 1,
        )
    }

    /// The position of the 0-based `field`, if the row has that many.
    pub fn position(&self, field: usize) -> Option<CellPosition> {
        (field < self.index.fields(self.record).len())
            .then(|| self.index.position(self.record, field))
    }
}

enum CsvParseState {
    FieldStart,
    Unquoted,
    Quoted,
    AfterQuote,
}

/// What a record says about itself and the rows behind it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Structure {
    Sound,
    /// Its own cells are uncertain.
    Ambiguous,
    /// Where it ends is uncertain, and so is every row number behind it.
    LostRows,
}

impl<'t> TableIndex<'t> {
    /// Indexes `text`, which must not start with a byte order mark: a table
    /// that does has no certain cells.
    pub fn build(text: &'t str, delimiter: u8) -> Self {
        let mut index = Self {
            text,
            delimiter,
            records: Vec::new(),
            field_starts: Vec::new(),
            newlines: Vec::new(),
            ambiguous_lines: Vec::new(),
            has_header: None,
        };
        if u32::try_from(text.len()).is_err() {
            index.ambiguous_lines = vec![LineRange::whole(text)];
            return index;
        }
        index.parse();
        if !index.agrees_with_csv_crate() {
            for record in &mut index.records {
                record.ambiguous = true;
            }
            index.ambiguous_lines = vec![LineRange::whole(text)];
        }
        index
    }

    /// Lets positions tell the number of their record.
    pub(crate) fn number_records(&mut self, has_header: bool) {
        self.has_header = Some(has_header);
    }

    pub(crate) fn text(&self) -> &'t str {
        self.text
    }

    /// The number of fields in the first row that is not blank.
    pub fn column_count(&self) -> usize {
        if self.records.is_empty() {
            0
        } else {
            self.fields(0).len()
        }
    }

    /// The lines whose cells are uncertain, in order.
    pub fn ambiguous_lines(&self) -> &[LineRange] {
        &self.ambiguous_lines
    }

    /// The rows that are not blank and whose cells are certain.
    pub fn rows(&self) -> impl Iterator<Item = TableRow<'_, 't>> {
        (0..self.records.len())
            .filter(|&record| !self.records[record].ambiguous)
            .map(|record| TableRow {
                index: self,
                record,
            })
    }

    /// The cell that holds `bytes` of the text. `None` when more than one cell
    /// does, or the cell is uncertain. Delimiters and line breaks at the ends
    /// of the range do not count.
    pub fn cell_at(&self, bytes: Range<usize>) -> Option<CellPosition> {
        let overlaps = |r: &Range<usize>| r.start.max(bytes.start) < r.end.min(bytes.end);
        let record = self
            .records
            .partition_point(|record| record.end as usize <= bytes.start);
        if self
            .records
            .get(record + 1)
            .is_some_and(|next| (next.start as usize) < bytes.end)
        {
            return None;
        }
        if self.records.get(record)?.ambiguous {
            return None;
        }
        let first = self
            .fields(record)
            .partition_point(|&start| start as usize <= bytes.start)
            .saturating_sub(1);
        let mut touched = (first..self.fields(record).len())
            .map(|field| (field, self.field_range(record, field)))
            .take_while(|(_, range)| range.start < bytes.end)
            .filter(|(_, range)| overlaps(range))
            .map(|(field, _)| field);
        let field = touched.next()?;
        touched
            .next()
            .is_none()
            .then(|| self.position(record, field))
    }

    fn fields(&self, record: usize) -> &[u32] {
        let end = self
            .records
            .get(record + 1)
            .map_or(self.field_starts.len(), |next| next.first_field as usize);
        &self.field_starts[self.records[record].first_field as usize..end]
    }

    /// The bytes of a field, including its quotes.
    fn field_range(&self, record: usize, field: usize) -> Range<usize> {
        let fields = self.fields(record);
        let end = fields
            .get(field + 1)
            .map_or(self.records[record].end, |next| next - 1);
        fields[field] as usize..end as usize
    }

    fn position(&self, record: usize, field: usize) -> CellPosition {
        let range = self.field_range(record, field);
        CellPosition {
            row: self.records[record].row as usize,
            column: field + 1,
            record: self
                .has_header
                .map(|has_header| record + 1 - usize::from(has_header))
                .filter(|&number| number > 0),
            line_start: self.line_at(range.start),
            line_end: self.line_at(range.end),
        }
    }

    /// The line of the byte at `offset`; a line break belongs to the line it
    /// ends.
    fn line_at(&self, offset: usize) -> usize {
        self.newlines.partition_point(|&n| (n as usize) < offset) + 1
    }

    fn parse(&mut self) {
        let bytes = self.text.as_bytes();
        self.newlines = (0u32..)
            .zip(bytes)
            .filter(|&(_, &byte)| byte == b'\n')
            .map(|(offset, _)| offset)
            .collect();
        let (mut pos, mut row) = (0, 1);
        let mut rows_lost = false;
        while pos < bytes.len() {
            // The `csv` crate ends rows at a lone `\r` too.
            if !matches!(bytes[pos], b'\r' | b'\n') {
                let start = pos;
                let first_field = self.field_starts.len() as u32;
                let structure = self.parse_record(&mut pos);
                self.records.push(Record {
                    start: start as u32,
                    end: pos as u32,
                    first_field,
                    row,
                    ambiguous: false,
                });
                rows_lost |= structure == Structure::LostRows;
                if rows_lost || structure == Structure::Ambiguous || self.last_record_looks_merged()
                {
                    self.mark_last_record_ambiguous();
                }
            }
            if bytes.get(pos) == Some(&b'\r') {
                pos += 1;
            }
            if bytes.get(pos) == Some(&b'\n') {
                pos += 1;
            }
            row += 1;
        }
    }

    /// Reads the record at `pos`, and leaves `pos` at its line terminator.
    fn parse_record(&mut self, pos: &mut usize) -> Structure {
        let bytes = self.text.as_bytes();
        let start = *pos;
        let mut state = CsvParseState::FieldStart;
        let mut text_after_quote = false;
        self.field_starts.push(start as u32);
        while let Some(&byte) = bytes.get(*pos) {
            state = match state {
                CsvParseState::Quoted if byte == QUOTE => CsvParseState::AfterQuote,
                CsvParseState::Quoted => CsvParseState::Quoted,
                CsvParseState::AfterQuote if byte == QUOTE => CsvParseState::Quoted,
                _ if byte == self.delimiter => {
                    self.field_starts.push(*pos as u32 + 1);
                    CsvParseState::FieldStart
                }
                _ if matches!(byte, b'\r' | b'\n') => break,
                CsvParseState::FieldStart if byte == QUOTE => CsvParseState::Quoted,
                CsvParseState::AfterQuote => {
                    text_after_quote = true;
                    CsvParseState::Unquoted
                }
                CsvParseState::FieldStart | CsvParseState::Unquoted => CsvParseState::Unquoted,
            };
            *pos += 1;
        }
        if matches!(state, CsvParseState::Quoted) {
            return Structure::LostRows;
        }
        if !text_after_quote {
            return Structure::Sound;
        }
        // A stray quote. If it may have paired up with one of another row,
        // programs can disagree about where the rows are from here on.
        let record = &bytes[start..*pos];
        let quotes = record.iter().filter(|&&byte| byte == QUOTE).count();
        if quotes % 2 == 1 || record.iter().any(|byte| matches!(byte, b'\r' | b'\n')) {
            Structure::LostRows
        } else {
            Structure::Ambiguous
        }
    }

    fn last_record_looks_merged(&self) -> bool {
        let record = self.records.len() - 1;
        let Record { start, end, .. } = self.records[record];
        if !self.text[start as usize..end as usize].contains(['\n', '\r']) {
            return false;
        }
        let field_count = self.fields(record).len();
        (0..field_count).any(|field| {
            looks_like_merged_rows(
                &unquoted(&self.text[self.field_range(record, field)]),
                self.delimiter,
                field,
                self.column_count(),
                field_count,
            )
        })
    }

    fn mark_last_record_ambiguous(&mut self) {
        let previous_is_ambiguous = self
            .records
            .iter()
            .rev()
            .nth(1)
            .is_some_and(|r| r.ambiguous);
        let Some(record) = self.records.last_mut() else {
            return;
        };
        record.ambiguous = true;
        let (start, end) = (record.start as usize, record.end as usize);
        let first = self.line_at(start);
        // An unclosed quote takes the last line break of the text along.
        let last = self.line_at(end - usize::from(self.text[..end].ends_with('\n')));
        // Neighboring records make one range, blank lines between them too.
        match self.ambiguous_lines.last_mut() {
            Some(range) if previous_is_ambiguous => range.last = last,
            _ => self.ambiguous_lines.push(LineRange { first, last }),
        }
    }

    /// Whether the `csv` crate reads the same records with the same values.
    fn agrees_with_csv_crate(&self) -> bool {
        let mut reader = table_reader(self.text.as_bytes(), self.delimiter);
        let mut read = csv::ByteRecord::new();
        for record in 0..self.records.len() {
            if !matches!(reader.read_byte_record(&mut read), Ok(true))
                || read.len() != self.fields(record).len()
                || read.iter().enumerate().any(|(field, value)| {
                    unquoted(&self.text[self.field_range(record, field)]).as_bytes() != value
                })
            {
                return false;
            }
        }
        matches!(reader.read_byte_record(&mut read), Ok(false))
    }
}

/// The value of a field. Text behind the closing quote is kept, as the `csv`
/// crate and spreadsheets do.
fn unquoted(field: &str) -> Cow<'_, str> {
    let Some(quoted) = field.strip_prefix('"') else {
        return Cow::Borrowed(field);
    };
    if let Some(value) = quoted.strip_suffix('"')
        && !value.contains('"')
    {
        return Cow::Borrowed(value);
    }
    let mut value = String::with_capacity(quoted.len());
    let mut rest = quoted;
    while let Some((before, after)) = rest.split_once('"') {
        value.push_str(before);
        rest = after;
        match after.strip_prefix('"') {
            Some(after_pair) => {
                value.push('"');
                rest = after_pair;
            }
            None => break,
        }
    }
    value.push_str(rest);
    Cow::Owned(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index(text: &str) -> TableIndex<'_> {
        TableIndex::build(text, b',')
    }

    fn lines(first: usize, last: usize) -> [LineRange; 1] {
        [LineRange { first, last }]
    }

    /// The cell name and lines of the first occurrence of `needle`.
    fn find(text: &str, needle: &str) -> Option<(String, usize, usize)> {
        let start = text.find(needle).expect("needle");
        index(text)
            .cell_at(start..start + needle.len())
            .map(|cell| (cell.cell_name(), cell.line_start, cell.line_end))
    }

    fn at(name: &str, line_start: usize, line_end: usize) -> Option<(String, usize, usize)> {
        Some((name.into(), line_start, line_end))
    }

    #[test]
    fn column_names_match_spreadsheets() {
        for (column, name) in [
            (1, "A"),
            (26, "Z"),
            (27, "AA"),
            (52, "AZ"),
            (53, "BA"),
            (702, "ZZ"),
            (703, "AAA"),
            (16384, "XFD"),
        ] {
            assert_eq!(column_name(column), name);
        }
    }

    #[test]
    fn finds_cells_in_wide_and_long_tables() {
        let row: Vec<String> = (1..=27).map(|c| format!("c{c}.")).collect();
        let text = format!("{}\n", row.join(",")).repeat(100);
        let table = index(&text);
        let line = row.join(",").len() + 1;
        for (row, needle, name) in [
            (1, "c1.", "A1"),
            (99, "c26.", "Z99"),
            (100, "c27.", "AA100"),
        ] {
            let start = (row - 1) * line + text.find(needle).unwrap();
            let cell = table.cell_at(start..start + needle.len()).unwrap();
            assert_eq!(cell.cell_name(), name);
            assert_eq!((cell.line_start, cell.line_end), (row, row));
        }
    }

    #[test]
    fn blank_lines_count_as_rows_and_quoted_line_breaks_do_not() {
        for newline in ["\n", "\r\n"] {
            let text = "h1,h2\n\na,\"x\ny\"\nb,target\n".replace('\n', newline);
            assert_eq!(find(&text, "y"), at("B3", 3, 4));
            assert_eq!(find(&text, "a"), at("A3", 3, 3));
            assert_eq!(find(&text, "target"), at("B4", 5, 5));
            let rows: Vec<usize> = index(&text).rows().map(|r| r.row()).collect();
            assert_eq!(rows, [1, 3, 4]);
        }
        // Rows that end in a lone `\r` are all on line 1.
        assert_eq!(find("h1,h2\ra,target", "target"), at("B2", 1, 1));
    }

    #[test]
    fn rows_of_delimiters_and_empty_quotes_are_data() {
        let text = "a,b\n,\n\"\"\n \nlast,x";
        let table = index(text);
        let rows: Vec<Vec<String>> = table
            .rows()
            .map(|r| r.values().map(Cow::into_owned).collect())
            .collect();
        assert_eq!(
            rows,
            [
                vec!["a", "b"],
                vec!["", ""],
                vec![""],
                vec![" "],
                vec!["last", "x"]
            ]
        );
        assert_eq!(find(text, "last"), at("A5", 5, 5));
        assert!(table.ambiguous_lines().is_empty());
    }

    #[test]
    fn values_are_unquoted() {
        let text = "\"a \"\"b\"\", c\",d \"e\" f,\"\"\"\",\"\",\"氏\n名\"\n";
        let values: Vec<_> = index(text).rows().next().unwrap().values().collect();
        assert_eq!(values, ["a \"b\", c", "d \"e\" f", "\"", "", "氏\n名"]);
    }

    #[test]
    fn a_range_belongs_to_a_cell_only_if_no_other_cell_shares_it() {
        let text = "ab,cd,,\nef,\"g\"\"h\"\n";
        let table = index(text);
        let name = |needle: &str| {
            let start = text.find(needle).unwrap();
            table
                .cell_at(start..start + needle.len())
                .map(|cell| cell.cell_name())
        };
        assert_eq!(name("ab,").as_deref(), Some("A1"));
        assert_eq!(name(",cd,,\n").as_deref(), Some("B1"));
        assert_eq!(name("g\"\"h").as_deref(), Some("B2"));
        assert_eq!(name("b,c"), None);
        assert_eq!(name("cd,,\ne"), None);
        assert_eq!(name(",,\n"), None);
        assert_eq!(table.cell_at(0..text.len()), None);
        assert_eq!(table.cell_at(text.len()..text.len()), None);
        assert_eq!(index("").cell_at(0..0), None);
    }

    #[test]
    fn an_unclosed_quote_makes_the_rest_ambiguous() {
        let text = "h1,h2\na,b\nc,\"d\ne,f\n";
        assert_eq!(find(text, "b"), at("B2", 2, 2));
        for needle in ["c", "d", "e", "f"] {
            assert_eq!(find(text, needle), None, "{needle}");
        }
        assert_eq!(index(text).ambiguous_lines(), lines(3, 4));
    }

    #[test]
    fn text_after_a_closing_quote_makes_the_record_ambiguous() {
        let text = "h1,h2\n\"5\" pipe,b\nc,d\n";
        assert_eq!(find(text, "pipe"), None);
        assert_eq!(find(text, "b\nc"), None);
        assert_eq!(find(text, "d"), at("B3", 3, 3));
        assert_eq!(index(text).ambiguous_lines(), lines(2, 2));
    }

    #[test]
    fn a_stray_quote_that_took_rows_with_it_makes_the_rest_ambiguous() {
        // The quote in front of `b` pairs up with the one in front of `f`.
        let text = "h1,h2\na,\"b\nc,d\ne,\"f\"\n\ng,h\n";
        for needle in ["a", "c", "f", "g"] {
            assert_eq!(find(text, needle), None, "{needle}");
        }
        assert_eq!(index(text).ambiguous_lines(), lines(2, 6));
    }

    #[test]
    fn a_field_that_looks_like_rows_is_ambiguous_and_a_note_is_not() {
        let text = "h1,h2\na,\"b\nc,d\"\ne,f\n";
        assert_eq!(find(text, "c"), None);
        assert_eq!(find(text, "f"), at("B3", 4, 4));
        assert_eq!(index(text).ambiguous_lines(), lines(2, 3));

        let text = "h1,h2\na,\"one, two\nthree\"\n";
        assert_eq!(find(text, "three"), at("B2", 2, 3));
        assert!(index(text).ambiguous_lines().is_empty());
    }

    #[test]
    fn a_text_the_csv_crate_reads_differently_has_no_cells() {
        // The crate drops a byte order mark.
        let text = "\u{feff}a,b\nc,d\n";
        assert_eq!(find(text, "d"), None);
        assert_eq!(index(text).ambiguous_lines(), lines(1, 2));
        assert_eq!(index(text).rows().count(), 0);
    }

    #[test]
    fn agrees_with_the_csv_crate_on_every_short_text() {
        // Every text of up to 6 characters from this alphabet.
        const ALPHABET: [char; 5] = ['a', ',', '"', '\n', '\r'];
        for len in 0..=6u32 {
            for mut n in 0..ALPHABET.len().pow(len) {
                let text: String = (0..len)
                    .map(|_| {
                        let ch = ALPHABET[n % ALPHABET.len()];
                        n /= ALPHABET.len();
                        ch
                    })
                    .collect();
                let mut table = TableIndex {
                    text: &text,
                    delimiter: b',',
                    records: Vec::new(),
                    field_starts: Vec::new(),
                    newlines: Vec::new(),
                    ambiguous_lines: Vec::new(),
                    has_header: None,
                };
                table.parse();
                assert!(table.agrees_with_csv_crate(), "{text:?}");
                // Every byte of a certain cell leads back to it.
                for row in table.rows() {
                    for field in 0..row.values().len() {
                        let position = row.position(field);
                        for byte in table.field_range(row.record, field) {
                            assert_eq!(table.cell_at(byte..byte + 1), position, "{text:?}");
                        }
                    }
                }
            }
        }
    }
}
