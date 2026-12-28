//! Classifies the columns of a table and reports the sensitive ones
//! (`shk scan --table`).

use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;

use super::classify::{ColumnCategory, by_name, by_shape, normalize_name};
use super::config::TableConfig;
use super::index::{TableIndex, column_name};
use super::location::{ClassifiedBy, Engine, Location, TableDetails, TableDiagnostic};
use super::workbook::Workbook;
use crate::finding::Finding;
use crate::pseudonymize::{first_cell_matches_data, infer_header, is_missing_raw};

/// Values looked at per column to classify it by shape.
const SAMPLE_VALUES: usize = 100;
/// The number of columns a spreadsheet can have. More are not classified.
const MAX_COLUMNS: usize = 16_384;
/// Rows of a worksheet that are not blank and may be the header.
const HEADER_ROWS: usize = 10;

/// Options of `shk scan --table`.
#[derive(Clone, Copy, Debug, Default)]
pub struct TableOptions {
    /// The first row is data.
    pub no_header: bool,
    /// Instead of the one the file extension implies.
    pub delimiter: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeaderKind {
    /// A name in the first row is in the dictionary or in `[table.columns]`.
    Confirmed,
    /// Nothing speaks against the first row being one.
    Assumed,
    /// The first row is data.
    None,
}

/// What `--table` did with a CSV or TSV file, or a sheet of a workbook.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableReport {
    pub file: String,
    /// Which sheet of the workbook, counting hidden ones from 1.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sheet_index: Option<usize>,
    /// The sheet is hidden.
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub hidden: bool,
    /// The rule ID of the finding that says why the columns were not
    /// classified. The other fields are then empty.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub not_classified: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub header: Option<HeaderKind>,
    /// Rows whose cells are certain, without the header and blank lines.
    pub records: usize,
    pub columns_total: usize,
    pub columns: Vec<ColumnReport>,
}

/// Never holds the column's own name, which can be personal data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnReport {
    /// 1-based.
    pub column: usize,
    /// The letters a spreadsheet gives the column.
    pub letters: String,
    /// Missing for a column that could not be classified.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub category: Option<ColumnCategory>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub classified_by: Option<ClassifiedBy>,
    /// Holds no values, and is therefore not reported as a finding.
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub empty: bool,
    /// The column or its sheet is hidden.
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub hidden: bool,
}

impl TableReport {
    pub(crate) fn not_classified(file: &str, rule_id: &str) -> Self {
        Self {
            file: file.into(),
            not_classified: Some(rule_id.into()),
            ..Self::default()
        }
    }
}

/// Classifies the columns of `index`, and numbers its records from the first
/// one that is not the header.
pub(crate) fn analyze(
    file: &str,
    index: &mut TableIndex<'_>,
    config: &TableConfig,
    options: TableOptions,
) -> (TableReport, Vec<Finding>) {
    let (header, columns, records) = read_columns(index, config, options);
    if columns.is_empty() && !index.ambiguous_lines().is_empty() {
        let report = TableReport::not_classified(file, "table.ambiguous_structure");
        return (report, Vec::new());
    }
    index.number_records(header != HeaderKind::None);
    let mut report = TableReport {
        file: file.into(),
        header: Some(header),
        records,
        ..TableReport::default()
    };
    let findings = classify(&mut report, &columns, config);
    (report, findings)
}

/// [`analyze`] for a sheet of a workbook. Lines and columns of the findings
/// are rows and columns of the sheet.
pub(crate) fn analyze_sheet(
    file: &str,
    workbook: &mut Workbook<'_>,
    sheet: usize,
    config: &TableConfig,
    options: TableOptions,
) -> (TableReport, Vec<Finding>) {
    let (header, first_record, columns, records) =
        read_sheet_columns(workbook, sheet, config, options);
    workbook.number_records(sheet, first_record);
    let mut report = TableReport {
        file: file.into(),
        sheet_index: Some(workbook.sheet_number(sheet)),
        hidden: workbook.is_sheet_hidden(sheet),
        header: Some(header),
        records,
        ..TableReport::default()
    };
    let findings = classify(&mut report, &columns, config);
    (report, findings)
}

/// Adds the columns to the report, and returns the findings about them.
fn classify(
    report: &mut TableReport,
    columns: &[Column<'_>],
    config: &TableConfig,
) -> Vec<Finding> {
    report.columns_total = columns.len();
    let mut findings = Vec::new();
    for column in columns.iter().take(MAX_COLUMNS) {
        let name = if report.header == Some(HeaderKind::None) {
            String::new()
        } else {
            normalize_name(&column.name)
        };
        let configured = config.columns.get(&name).copied();
        let known = by_name(&name);
        let shape = if configured.is_none() && known.is_none() {
            by_shape(&column.sample)
        } else {
            None
        };
        let by = |category: Option<ColumnCategory>, by| category.map(|category| (category, by));
        let chosen = by(configured, ClassifiedBy::Config)
            .or(by(known, ClassifiedBy::Dictionary))
            .or(by(shape.map(|(category, _)| category), ClassifiedBy::Shape));
        report.columns.push(ColumnReport {
            column: column.number,
            letters: column_name(column.number),
            category: chosen.map(|(category, _)| category),
            classified_by: chosen.map(|(_, by)| by),
            empty: !column.filled,
            hidden: column.hidden,
        });
        if !column.filled {
            continue;
        }
        let new_finding = || {
            let mut finding = table_finding(&report.file, column.line, column.line_column);
            finding.table.location = Some(Location::Column {
                column: column.number,
                letters: column_name(column.number),
                sheet_index: report.sheet_index,
                hidden: column.hidden,
            });
            finding
        };
        let mut add = |category: ColumnCategory, by| {
            let Some(severity) = category.severity() else {
                return;
            };
            let mut finding = new_finding();
            finding.rule_id = category.id().into();
            finding.severity = severity.as_str().into();
            finding.kind = category.kind().into();
            finding.message = category.message();
            finding.confidence = shape.map_or(1.0, |(_, share)| share as f32);
            finding.table.classified_by = Some(by);
            findings.push(finding);
        };
        if let Some((category, by)) = chosen {
            add(category, by);
        }
        // A setting in the scanned project cannot silence the dictionary.
        if let (Some(configured), Some(known)) = (configured, known)
            && configured != known
            && known.severity().is_some()
        {
            add(known, ClassifiedBy::Dictionary);
            let mut finding = new_finding();
            finding.rule_id = "table.classification_conflict".into();
            finding.severity = "low".into();
            finding.message = format!(
                "[table.columns] calls this column {}, but its name means {}; both apply",
                configured.id(),
                known.id()
            );
            findings.push(finding);
        }
    }
    findings
}

struct Column<'t> {
    /// 1-based.
    number: usize,
    /// Line and column (in characters) of its first cell.
    line: usize,
    line_column: usize,
    /// Its value in the first row, which can be the header.
    name: Cow<'t, str>,
    /// The first values that are not blank, without the header.
    sample: Vec<Cow<'t, str>>,
    /// Holds something besides the header.
    filled: bool,
    hidden: bool,
}

impl<'t> Column<'t> {
    fn add(&mut self, value: Cow<'t, str>) {
        if !value.trim().is_empty() {
            self.filled = true;
            if self.sample.len() < SAMPLE_VALUES {
                self.sample.push(value);
            }
        }
    }
}

/// The kind of header, the columns and the number of records.
fn read_columns<'t>(
    index: &TableIndex<'t>,
    config: &TableConfig,
    options: TableOptions,
) -> (HeaderKind, Vec<Column<'t>>, usize) {
    let mut columns: Vec<Column<'t>> = Vec::new();
    let mut has_first_row = false;
    let mut records = 0;
    for row in index.rows() {
        // Without a certain first row there is no telling what the names are.
        let is_first = row.is_first();
        has_first_row |= is_first;
        records += usize::from(!is_first);
        for (i, value) in row.values().enumerate() {
            if i == columns.len() {
                let (line, line_column) = row.text_position(i);
                columns.push(Column {
                    number: i + 1,
                    line,
                    line_column,
                    name: Cow::Borrowed(""),
                    sample: Vec::new(),
                    filled: false,
                    hidden: false,
                });
            }
            if is_first {
                columns[i].name = value;
            } else {
                columns[i].add(value);
            }
        }
    }
    let header = if has_first_row {
        settle_header(&mut columns, config, options)
    } else {
        HeaderKind::None
    };
    records += usize::from(has_first_row && header == HeaderKind::None);
    drop_placeholders(&mut columns);
    (header, columns, records)
}

/// The kind of header, the first row that is a record, the columns that hold
/// anything and the number of records.
fn read_sheet_columns<'t>(
    workbook: &Workbook<'t>,
    sheet: usize,
    config: &TableConfig,
    options: TableOptions,
) -> (HeaderKind, usize, Vec<Column<'t>>, usize) {
    let first_row = if options.no_header {
        None
    } else {
        header_row(workbook, sheet, config)
    }
    .or_else(|| workbook.cells(sheet).next().map(|(row, ..)| row))
    .unwrap_or(1);
    let mut columns: BTreeMap<usize, Column<'t>> = BTreeMap::new();
    let mut last_row = first_row;
    let mut records = 0;
    for (row, number, value) in workbook
        .cells(sheet)
        .skip_while(|(row, ..)| *row < first_row)
    {
        if row != last_row {
            last_row = row;
            records += 1;
        }
        let column = columns.entry(number).or_insert_with(|| Column {
            number,
            line: first_row,
            line_column: number,
            name: Cow::Borrowed(""),
            sample: Vec::new(),
            filled: false,
            hidden: workbook.is_column_hidden(sheet, number),
        });
        if row == first_row {
            column.name = value;
        } else {
            // A formula without a saved result still holds something.
            column.filled |= value.is_empty();
            column.add(value);
        }
    }
    let mut columns: Vec<_> = columns.into_values().collect();
    let header = settle_header(&mut columns, config, options);
    let has_header = header != HeaderKind::None;
    records += usize::from(!has_header && !columns.is_empty());
    drop_placeholders(&mut columns);
    (
        header,
        first_row + usize::from(has_header),
        columns,
        records,
    )
}

/// The row with the most known names among the first ones. Sheets often have a
/// title or notes above the table. Below the first row one known name is not
/// enough, because it can be a value.
fn header_row(workbook: &Workbook<'_>, sheet: usize, config: &TableConfig) -> Option<usize> {
    let mut rows: Vec<(usize, usize)> = Vec::new();
    for (row, _, value) in workbook.cells(sheet) {
        if rows.last().is_none_or(|(last, _)| *last != row) {
            if rows.len() == HEADER_ROWS {
                break;
            }
            rows.push((row, 0));
        }
        if let Some((_, known)) = rows.last_mut() {
            *known += usize::from(is_known_name(&value, config));
        }
    }
    let first = rows.first().map(|(row, _)| *row);
    rows.into_iter()
        .filter(|&(row, known)| known >= 2 || (known == 1 && Some(row) == first))
        // The first of several equal rows.
        .min_by_key(|&(_, known)| std::cmp::Reverse(known))
        .map(|(row, _)| row)
}

fn is_known_name(name: &str, config: &TableConfig) -> bool {
    let name = normalize_name(name);
    config.columns.contains_key(&name) || by_name(&name).is_some()
}

/// Decides whether the first row is a header. If not, its values join the
/// others.
fn settle_header(
    columns: &mut [Column<'_>],
    config: &TableConfig,
    options: TableOptions,
) -> HeaderKind {
    let names: Vec<&str> = columns.iter().map(|column| column.name.as_ref()).collect();
    let header = if options.no_header || columns.is_empty() {
        HeaderKind::None
    } else if names.iter().any(|name| is_known_name(name, config)) {
        HeaderKind::Confirmed
    } else if !infer_header(&names)
        || columns
            .iter()
            .any(|column| first_cell_matches_data(&column.name, &column.sample))
    {
        HeaderKind::None
    } else {
        HeaderKind::Assumed
    };
    if header == HeaderKind::None {
        for column in columns {
            if !column.name.trim().is_empty() {
                column.filled = true;
                column.sample.insert(0, column.name.clone());
                column.sample.truncate(SAMPLE_VALUES);
            }
        }
    }
    header
}

/// Placeholders such as `-` and `N/A` say nothing about the shape, but a
/// column of nothing else still counts as filled.
fn drop_placeholders(columns: &mut [Column<'_>]) {
    for column in columns {
        if column.sample.iter().any(|value| !is_missing_raw(value)) {
            column.sample.retain(|value| !is_missing_raw(value));
        }
    }
}

fn table_finding(file: &str, line: usize, column: usize) -> Finding {
    Finding {
        rule_id: String::new(),
        severity: String::new(),
        kind: "table".into(),
        file: file.into(),
        line,
        column,
        message: String::new(),
        redacted_value: "[REDACTED]".into(),
        value_hash: None,
        confidence: 1.0,
        context_before: vec![],
        context_after: vec![],
        table: TableDetails {
            engine: Some(Engine::Table),
            ..TableDetails::default()
        },
    }
}

/// With `--table`, notes on the structure are findings like the others.
pub(crate) fn diagnostic_finding(diagnostic: TableDiagnostic) -> Finding {
    let mut finding = table_finding(&diagnostic.file, diagnostic.line_start, 1);
    finding.rule_id = diagnostic.rule_id;
    finding.severity = diagnostic.severity;
    finding.message = diagnostic.message;
    if diagnostic.line_end > diagnostic.line_start {
        finding.message.push_str(&format!(
            " (lines {}-{})",
            diagnostic.line_start, diagnostic.line_end
        ));
    }
    finding
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(text: &str, config: &str, options: TableOptions) -> (TableReport, Vec<Finding>) {
        let config: toml::Value = toml::from_str(config).unwrap();
        let config = TableConfig::from_raw(config.get("table")).unwrap();
        analyze(
            "t.csv",
            &mut TableIndex::build(text, b','),
            &config,
            options,
        )
    }

    fn plain(text: &str) -> (TableReport, Vec<Finding>) {
        run(text, "", TableOptions::default())
    }

    /// Rule ID, column letters and what classified it.
    fn summary(findings: &[Finding]) -> Vec<(&str, &str, Option<ClassifiedBy>)> {
        findings
            .iter()
            .map(|f| {
                let Some(Location::Column { letters, .. }) = &f.table.location else {
                    panic!("no column");
                };
                (f.rule_id.as_str(), letters.as_str(), f.table.classified_by)
            })
            .collect()
    }

    const DICTIONARY: Option<ClassifiedBy> = Some(ClassifiedBy::Dictionary);
    const CONFIG: Option<ClassifiedBy> = Some(ClassifiedBy::Config);

    #[test]
    fn known_names_are_reported_once_per_column() {
        let (report, findings) = plain(
            "顧客ID,取引先,担当者,契約金額,備考,区分\n1,見本商事,見本太郎,100,x,a\n\n2,見本工業,見本花子,200,y,b\n",
        );
        assert_eq!(
            summary(&findings),
            [
                ("pii.customer_id", "A", DICTIONARY),
                ("confidential.customer_name", "B", DICTIONARY),
                ("pii.person_name", "C", DICTIONARY),
                ("confidential.contract_amount", "D", DICTIONARY),
            ]
        );
        assert_eq!(report.header, Some(HeaderKind::Confirmed));
        assert_eq!((report.records, report.columns_total), (2, 6));
        assert_eq!(report.columns[4].category, Some(ColumnCategory::FreeText));
        assert_eq!(report.columns[5].category, None);
        assert_eq!((findings[1].line, findings[1].column), (1, 6));
        assert_eq!(findings[1].severity, "medium");
        assert_eq!(findings[1].kind, "confidential");
    }

    #[test]
    fn empty_columns_are_not_findings() {
        let (report, findings) = plain("氏名,住所,x\n, ,1\n,,2\n");
        assert!(findings.is_empty());
        assert!(report.columns[0].empty && report.columns[1].empty && !report.columns[2].empty);
        assert!(plain("氏名,住所\n").1.is_empty());
    }

    #[test]
    fn settings_come_first_but_cannot_silence_the_dictionary() {
        let config = "[table.columns]\n\"得意先\" = \"confidential.customer_name\"\n\"病歴\" = \"not_sensitive\"\n\"備考\" = \"pii.health_information\"\n\"氏 名\" = \"pii.person_name\"\n";
        let (report, findings) = run(
            "得意先,病歴,備考,氏名\n見本,なにか,x,y\n",
            config,
            TableOptions::default(),
        );
        assert_eq!(
            summary(&findings),
            [
                ("confidential.customer_name", "A", CONFIG),
                ("pii.health_information", "B", DICTIONARY),
                ("table.classification_conflict", "B", None),
                ("pii.health_information", "C", CONFIG),
                ("pii.person_name", "D", CONFIG),
            ]
        );
        assert_eq!(
            report.columns[1].category,
            Some(ColumnCategory::NotSensitive)
        );
    }

    #[test]
    fn columns_without_a_known_name_are_classified_by_their_values() {
        // not real personal data: synthetic detector fixture values only
        let rows = "a1@example.com,x\na2@example.com,y\na3@example.com,z\n";
        let (report, findings) = plain(&format!("連絡先,区分\n{rows}"));
        assert_eq!(
            summary(&findings),
            [("pii.email", "A", Some(ClassifiedBy::Shape))]
        );
        assert_eq!(report.header, Some(HeaderKind::Assumed));
        assert_eq!(report.records, 3);

        let (report, findings) = plain(rows);
        assert_eq!(summary(&findings).len(), 1);
        assert_eq!(report.header, Some(HeaderKind::None));
        assert_eq!(report.records, 3);
        assert_eq!((findings[0].line, findings[0].column), (1, 1));
    }

    #[test]
    fn no_header_treats_known_names_as_values() {
        let options = TableOptions {
            no_header: true,
            ..TableOptions::default()
        };
        let (report, findings) = run("氏名,住所\n見本,横浜市\n", "", options);
        assert!(findings.is_empty());
        assert_eq!(report.header, Some(HeaderKind::None));
        assert_eq!(report.records, 2);
    }

    #[test]
    fn records_are_numbered_without_header_and_blank_lines() {
        let text = "氏名,x\n\n見本,\"改\n行\"\nb,target\n";
        let mut index = TableIndex::build(text, b',');
        let config = TableConfig::from_raw(None).unwrap();
        analyze("t.csv", &mut index, &config, TableOptions::default());
        let at = |needle: &str| {
            let start = text.find(needle).unwrap();
            index.cell_at(start..start + needle.len()).unwrap()
        };
        let cell = at("target");
        assert_eq!((cell.cell_name().as_str(), cell.record), ("B4", Some(2)));
        assert_eq!((cell.line_start, cell.line_end), (5, 5));
        assert_eq!(at("氏名").record, None);
    }

    #[test]
    fn uncertain_rows_are_left_out() {
        // The names cannot be trusted when the first row is uncertain.
        let (report, findings) = plain("\"氏\"名,住所\n見本,横浜市\n");
        assert!(findings.is_empty());
        assert_eq!(report.header, Some(HeaderKind::None));
        assert_eq!(report.records, 1);

        let (report, findings) = plain("氏名,\"住所\n見本,横浜市\n");
        assert!(findings.is_empty());
        assert_eq!(
            report.not_classified.as_deref(),
            Some("table.ambiguous_structure")
        );
    }

    #[test]
    fn an_empty_file_has_no_columns() {
        let (report, findings) = plain("\n\n");
        assert!(findings.is_empty() && report.columns.is_empty());
        assert_eq!(report.not_classified, None);
    }

    #[test]
    fn names_of_columns_never_appear() {
        let (report, findings) = run(
            "見本太郎の評価結果,見本商事単価,氏名\n1,2,3\n",
            "[table.columns]\n\"見本商事単価\" = \"confidential.contract_amount\"\n",
            TableOptions::default(),
        );
        assert_eq!(findings.len(), 2);
        let json = serde_json::to_string(&report).unwrap() + &format!("{findings:?}");
        assert!(!json.contains("見本"), "{json}");
    }
}
