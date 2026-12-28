//! Reading delimited text with the `csv` crate, shared by every command that
//! handles tables so that they agree on what a cell is.

use std::io::Read;

/// A reader that yields every row as it is: no header, rows of any width.
pub(crate) fn table_reader<R: Read>(input: R, delimiter: u8) -> csv::Reader<R> {
    csv::ReaderBuilder::new()
        .delimiter(delimiter)
        .has_headers(false)
        .flexible(true)
        .from_reader(input)
}

pub fn delimiter_for_path(path: Option<&std::path::Path>) -> u8 {
    match path
        .and_then(|p| p.extension())
        .and_then(|ext| ext.to_str())
    {
        Some(ext) if ext.eq_ignore_ascii_case("tsv") => b'\t',
        _ => b',',
    }
}

/// Whether a field with a line break looks like rows that a stray quote
/// merged into it rather than a multi-line value:
///
/// - its record does not have the table's number of fields (`field_count`
///   against `column_count`): the quote took part of a row with it, leaving
///   the record short or too wide;
/// - its lines hold the delimiters a swallowed run of rows would: a stray
///   quote in column `column_index` takes the rest of its own row (the
///   delimiters of the columns behind it, on the field's first line) and the
///   start of the row its closing quote sits in (the delimiters of the
///   columns before it, on the field's last line); or
/// - its double quotes do not pair up.
///
/// A notes cell whose delimiters fall on those lines is refused as well; the
/// price of not writing a swallowed value out raw. In a two-column table that
/// is a delimiter on the last line of a cell in the second column, or on the
/// first line of a cell in the first.
pub(crate) fn looks_like_merged_rows(
    field: &str,
    delimiter: u8,
    column_index: usize,
    column_count: usize,
    field_count: usize,
) -> bool {
    if !field.contains(['\n', '\r']) {
        return false;
    }
    if field_count != column_count || field.bytes().filter(|&byte| byte == b'"').count() % 2 == 1 {
        return true;
    }
    let delimiters = |line: &str| line.bytes().filter(|&byte| byte == delimiter).count();
    let row_delimiters = column_count.saturating_sub(1);
    let first = field.split(['\n', '\r']).next().unwrap_or_default();
    // A quote that is never closed runs to the end of the input, which ends
    // in a line break or blank lines: the last row it took is the last line
    // with text.
    let last = field
        .trim_end()
        .rsplit(['\n', '\r'])
        .next()
        .unwrap_or_default();
    delimiters(first) >= row_delimiters.saturating_sub(column_index)
        && delimiters(last) >= column_index.min(row_delimiters)
        && delimiters(field) >= row_delimiters.max(1)
}
