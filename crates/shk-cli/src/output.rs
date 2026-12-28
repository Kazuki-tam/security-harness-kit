use shk_core::finding::Finding;
use shk_core::policy::Severity;
use shk_core::table::analyze::{ColumnReport, HeaderKind, TableReport};
use shk_core::table::classify::ColumnCategory;
use shk_core::table::location::{CellPart, Location, TableDiagnostic};

pub fn format_human_findings(
    findings: &[Finding],
    color: bool,
    verbose: bool,
    deduplicated: u64,
) -> String {
    let mut s = String::new();
    let hidden_skips = if verbose {
        0
    } else {
        findings.iter().filter(|f| is_skip_finding(f)).count()
    };
    let visible_count = findings.len() - hidden_skips;

    s.push_str(&format!("{visible_count} findings\n\n"));
    for f in findings {
        if !verbose && is_skip_finding(f) {
            continue;
        }
        let sev = format_severity_label(&f.severity, color);
        let line = format!(
            "{sev}  {}  {}:{}{}    {}",
            f.rule_id,
            f.file,
            f.line,
            format_cell(f),
            f.message
        );
        s.push_str(&line);
        s.push('\n');
    }
    if hidden_skips > 0 {
        s.push_str(&format!(
            "\nSkipped {hidden_skips} files; use --verbose to show details.\n"
        ));
    }
    if deduplicated > 0 {
        s.push_str(&format!(
            "\nDeduplicated {deduplicated} repeated finding(s).\n"
        ));
    }
    s
}

/// ` (E12)`, or ` (E12, +3 more)` for a value that occurs four times. In a
/// workbook, ` (sheet 2, E12)`.
fn format_cell(f: &Finding) -> String {
    let mut words = Vec::new();
    let (sheet_index, hidden) = match &f.table.location {
        Some(Location::Cell(cell)) => (cell.sheet_index, cell.hidden),
        Some(Location::Column {
            sheet_index,
            hidden,
            ..
        }) => (*sheet_index, *hidden),
        None if f.table.unreferenced => return " (in no cell)".into(),
        None => return String::new(),
    };
    words.extend(sheet_index.map(|number| format!("sheet {number}")));
    match &f.table.location {
        Some(Location::Cell(cell)) => {
            words.push(cell.cell.clone());
            match cell.part {
                Some(CellPart::Formula) => words.push("formula".into()),
                Some(CellPart::Phonetic) => words.push("phonetic guide".into()),
                Some(CellPart::Value) | None => {}
            }
        }
        Some(Location::Column { letters, .. }) => words.push(format!("column {letters}")),
        None => {}
    }
    if hidden {
        words.push("hidden".into());
    }
    let more = f.table.location_count.unwrap_or(1).saturating_sub(1);
    if more > 0 {
        words.push(format!("+{more} more"));
    }
    format!(" ({})", words.join(", "))
}

/// The file of a table and, in a workbook, the sheet.
fn format_table_name(table: &TableReport) -> String {
    let mut name = table.file.clone();
    if let Some(number) = table.sheet_index {
        name.push_str(&format!(", sheet {number}"));
    }
    if table.hidden {
        name.push_str(" (hidden)");
    }
    name
}

/// Column letters listed per line of [`format_tables`].
const MAX_LISTED_COLUMNS: usize = 20;

/// What `--table` looked at, and what it could not judge. The sensitive
/// columns themselves are findings.
pub fn format_tables(tables: &[TableReport], scanned_paths: &[String]) -> String {
    let mut s = String::new();
    let is_empty_sheet = |t: &TableReport| t.sheet_index.is_some() && t.columns_total == 0;
    for table in tables
        .iter()
        .filter(|t| t.not_classified.is_none() && !is_empty_sheet(t))
    {
        let header = match table.header {
            Some(HeaderKind::Confirmed) => "with a header",
            Some(HeaderKind::Assumed) => "first row taken as a header",
            _ => "no header",
        };
        s.push_str(&format!(
            "Table {}: {} records, {} columns, {header}\n",
            format_table_name(table),
            table.records,
            table.columns_total
        ));
        let mut list = |label: &str, wanted: &dyn Fn(&ColumnReport) -> bool| {
            let letters: Vec<&str> = table
                .columns
                .iter()
                .filter(|c| !c.empty && wanted(c))
                .map(|c| c.letters.as_str())
                .collect();
            if letters.is_empty() {
                return;
            }
            let shown = letters.len().min(MAX_LISTED_COLUMNS);
            s.push_str(&format!("  {label}: {}", letters[..shown].join(", ")));
            if letters.len() > shown {
                s.push_str(&format!(" and {} more", letters.len() - shown));
            }
            s.push('\n');
        };
        list("Free text, check by eye", &|c| {
            c.category == Some(ColumnCategory::FreeText)
        });
        list("Not sensitive according to shk.toml", &|c| {
            c.category == Some(ColumnCategory::NotSensitive)
        });
        list(
            "Unknown, check by eye or name them in [table.columns]",
            &|c| c.category.is_none(),
        );
    }
    for table in tables {
        if let Some(reason) = &table.not_classified {
            s.push_str(&format!(
                "Columns not checked: {} ({reason})\n",
                format_table_name(table)
            ));
        }
    }
    if tables.iter().any(|t| t.sheet_index.is_some()) {
        s.push_str("Not read in Excel files: comments, shapes and text boxes, sheet names\n");
    }
    let workbooks = scanned_paths
        .iter()
        .filter(|path| {
            let path = path.to_ascii_lowercase();
            [".xls", ".xlsm", ".xlsb"]
                .iter()
                .any(|ext| path.ends_with(ext))
        })
        .count();
    if workbooks > 0 {
        s.push_str(&format!(
            "Columns not checked: {workbooks} Excel file(s) in another format; --table reads .xlsx only\n"
        ));
    }
    if tables.is_empty() {
        s.push_str("--table found no CSV, TSV or .xlsx files.\n");
    }
    s.push('\n');
    s
}

/// Notes on tables whose cells could not all be located.
pub fn format_table_diagnostics(diagnostics: &[TableDiagnostic]) -> String {
    let mut s = String::new();
    for d in diagnostics {
        let last = if d.line_end > d.line_start {
            format!("-{}", d.line_end)
        } else {
            String::new()
        };
        s.push_str(&format!(
            "NOTE  {}  {}:{}{last}    {}\n",
            d.rule_id, d.file, d.line_start, d.message
        ));
    }
    if !s.is_empty() {
        s.push('\n');
    }
    s
}

pub fn max_human_severity(findings: &[Finding], verbose: bool) -> Option<Severity> {
    findings
        .iter()
        .filter(|f| verbose || !is_skip_finding(f))
        .filter_map(|f| Severity::parse(&f.severity))
        .max()
}

fn is_skip_finding(f: &Finding) -> bool {
    matches!(
        f.rule_id.as_str(),
        "scan.binary_skipped" | "scan.file_read_error" | "scan.file_too_large"
    )
}

fn abbrev_sev(sev: &str) -> String {
    let u = sev.to_ascii_uppercase();
    match u.as_str() {
        "CRITICAL" => "CRIT".into(),
        "HIGH" => "HIGH".into(),
        "MEDIUM" => "MED ".into(),
        "LOW" => "LOW ".into(),
        "INFO" => "INFO".into(),
        _ => format!("{u:4}"),
    }
}

pub fn format_scan_summary(max: Option<Severity>, threshold: Severity, color: bool) -> String {
    let msg = match max {
        None => "No findings.".to_string(),
        Some(m) if !m.meets_threshold(threshold) => format!(
            "Highest severity: {} (below threshold {}).",
            m.as_str(),
            threshold.as_str()
        ),
        Some(m) => format!(
            "Failed: findings at or above {} (max {}).",
            threshold.as_str(),
            m.as_str()
        ),
    };
    if color {
        colorize_summary(&msg, max)
    } else {
        msg
    }
}

fn format_severity_label(severity: &str, color: bool) -> String {
    let label = abbrev_sev(severity);
    if color {
        colorize_severity_label(&label, severity)
    } else {
        label
    }
}

fn colorize_summary(msg: &str, severity: Option<Severity>) -> String {
    let code = match severity {
        Some(sev) => severity_color_code(sev),
        None => "32",
    };
    ansi(code, msg)
}

fn colorize_severity_label(label: &str, severity: &str) -> String {
    match Severity::parse(severity) {
        Some(sev) => ansi(severity_color_code(sev), label),
        None => ansi("1", label),
    }
}

fn ansi(code: &str, text: &str) -> String {
    format!("\x1b[{code}m{text}\x1b[0m")
}

fn severity_color_code(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "1;31",
        Severity::High => "31",
        Severity::Medium => "33",
        Severity::Low => "34",
        Severity::Info => "36",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(severity: &str) -> Finding {
        Finding {
            rule_id: "demo.rule".into(),
            severity: severity.into(),
            kind: "secret".into(),
            file: "demo.txt".into(),
            line: 7,
            column: 1,
            message: "demo finding".into(),
            redacted_value: "[REDACTED]".into(),
            value_hash: None,
            confidence: 0.9,
            context_before: vec![],
            context_after: vec![],
            table: Default::default(),
        }
    }

    fn skip_finding(rule_id: &str) -> Finding {
        Finding {
            rule_id: rule_id.into(),
            severity: "info".into(),
            kind: "ignore".into(),
            file: "demo.txt".into(),
            line: 1,
            column: 1,
            message: "Skipped: demo".into(),
            redacted_value: "[REDACTED]".into(),
            value_hash: None,
            confidence: 1.0,
            context_before: vec![],
            context_after: vec![],
            table: Default::default(),
        }
    }

    #[test]
    fn colorizes_human_finding_severity_labels_by_level() {
        let findings = vec![
            finding("critical"),
            finding("high"),
            finding("medium"),
            finding("low"),
            finding("info"),
        ];

        let out = format_human_findings(&findings, true, false, 0);

        assert!(out.contains("\x1b[1;31mCRIT\x1b[0m"));
        assert!(out.contains("\x1b[31mHIGH\x1b[0m"));
        assert!(out.contains("\x1b[33mMED \x1b[0m"));
        assert!(out.contains("\x1b[34mLOW \x1b[0m"));
        assert!(out.contains("\x1b[36mINFO\x1b[0m"));
    }

    #[test]
    fn leaves_human_finding_severity_labels_plain_without_color() {
        let out = format_human_findings(&[finding("high")], false, false, 0);

        assert!(out.contains("HIGH  demo.rule  demo.txt:7"));
        assert!(!out.contains("\x1b["));
    }

    #[test]
    fn findings_in_tables_name_their_cells() {
        let mut f = finding("high");
        f.table = serde_json::from_str(
            r#"{"location": {"type": "cell", "cell": "E12", "row": 12, "column": 5,
                "physical_line_start": 7, "physical_line_end": 7}, "location_count": 1}"#,
        )
        .unwrap();
        let line = |f: &Finding| format_human_findings(std::slice::from_ref(f), false, false, 0);
        assert!(line(&f).contains("demo.txt:7 (E12)    demo"));
        f.table.location_count = Some(4);
        assert!(line(&f).contains("demo.txt:7 (E12, +3 more)    demo"));

        f.table = serde_json::from_str(
            r#"{"location": {"type": "cell", "cell": "E12", "row": 12, "column": 5,
                "sheet_index": 2, "part": "formula", "hidden": true}, "location_count": 2}"#,
        )
        .unwrap();
        assert!(line(&f).contains("(sheet 2, E12, formula, hidden, +1 more)"));
        f.table = serde_json::from_str(r#"{"location_count": 1, "unreferenced": true}"#).unwrap();
        assert!(line(&f).contains("demo.txt:7 (in no cell)    demo"));
    }

    #[test]
    fn sheets_are_listed_by_number() {
        let tables: Vec<TableReport> = serde_json::from_str(
            r#"[
                {"file": "b.xlsx", "sheet_index": 1, "header": "none", "records": 0,
                 "columns_total": 0, "columns": []},
                {"file": "b.xlsx", "sheet_index": 2, "hidden": true, "header": "confirmed",
                 "records": 3, "columns_total": 1, "columns": [{"column": 4, "letters": "D"}]},
                {"file": "b.xlsx", "sheet_index": 3, "not_classified": "table.ambiguous_structure",
                 "records": 0, "columns_total": 0, "columns": []}
            ]"#,
        )
        .unwrap();
        let out = format_tables(&tables, &["b.xlsx".into(), "old.XLS".into()]);
        assert_eq!(
            out,
            "Table b.xlsx, sheet 2 (hidden): 3 records, 1 columns, with a header\n  \
             Unknown, check by eye or name them in [table.columns]: D\n\
             Columns not checked: b.xlsx, sheet 3 (table.ambiguous_structure)\n\
             Not read in Excel files: comments, shapes and text boxes, sheet names\n\
             Columns not checked: 1 Excel file(s) in another format; --table reads .xlsx only\n\n"
        );
    }

    #[test]
    fn colorizes_scan_summary_by_max_severity() {
        let out = format_scan_summary(Some(Severity::High), Severity::High, true);

        assert_eq!(
            out,
            "\x1b[31mFailed: findings at or above high (max high).\x1b[0m"
        );
    }

    #[test]
    fn colorizes_empty_scan_summary_as_success() {
        let out = format_scan_summary(None, Severity::High, true);

        assert_eq!(out, "\x1b[32mNo findings.\x1b[0m");
    }

    #[test]
    fn human_findings_report_deduplicated_count() {
        let out = format_human_findings(&[finding("high")], false, false, 2);

        assert!(out.contains("Deduplicated 2 repeated finding(s)."));
    }

    #[test]
    fn human_findings_hide_file_read_error_skips_unless_verbose() {
        let skipped = skip_finding("scan.file_read_error");
        let quiet = format_human_findings(std::slice::from_ref(&skipped), false, false, 0);

        assert!(quiet.contains("0 findings"));
        assert!(quiet.contains("Skipped 1 files; use --verbose to show details."));
        assert!(!quiet.contains("scan.file_read_error"));
        assert_eq!(
            max_human_severity(std::slice::from_ref(&skipped), false),
            None
        );

        let verbose = format_human_findings(&[skipped], false, true, 0);
        assert!(verbose.contains("scan.file_read_error"));
        assert_eq!(
            max_human_severity(&[skip_finding("scan.file_read_error")], true),
            Some(Severity::Info)
        );
    }
}
