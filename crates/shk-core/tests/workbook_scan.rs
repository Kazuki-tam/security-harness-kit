//! Cells and columns of Excel workbooks in scans.
//! not real personal data: synthetic detector fixture values only

use std::fs;
use std::io::{Cursor, Write};
use std::path::Path;

use shk_core::finding::Finding;
use shk_core::policy::ColorMode;
use shk_core::scanner::{ScanOptions, ScanResult, scan_path};
use shk_core::table::analyze::{HeaderKind, TableOptions, TableReport};
use shk_core::table::location::{CellLocation, CellPart, Location};

/// A workbook with the given shared strings (the inside of `<si>`) and sheets
/// (`state`, and the inside of `<worksheet>`).
fn workbook(shared: &[&str], sheets: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut parts = vec![
        (
            "xl/workbook.xml".to_string(),
            format!(
                r#"<workbook xmlns:r="r"><sheets>{}</sheets></workbook>"#,
                (1..)
                    .zip(sheets)
                    .map(|(i, (state, _))| format!(
                        r#"<sheet name="見本商事{i}" sheetId="{i}" state="{state}" r:id="rId{i}"/>"#
                    ))
                    .collect::<String>()
            ),
        ),
        (
            "xl/_rels/workbook.xml.rels".to_string(),
            format!(
                "<Relationships>{}</Relationships>",
                (1..=sheets.len())
                    .map(|i| format!(
                        r#"<Relationship Id="rId{i}" Target="worksheets/sheet{i}.xml"/>"#
                    ))
                    .collect::<String>()
            ),
        ),
        (
            "xl/sharedStrings.xml".to_string(),
            format!(
                "<sst>{}</sst>",
                shared
                    .iter()
                    .map(|si| format!("<si>{si}</si>"))
                    .collect::<String>()
            ),
        ),
    ];
    for (i, (_, body)) in (1..).zip(sheets) {
        parts.push((
            format!("xl/worksheets/sheet{i}.xml"),
            format!("<worksheet>{body}</worksheet>"),
        ));
    }
    parts
}

fn write_zip(path: &Path, parts: &[(String, String)]) {
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, body) in parts {
        zip.start_file(name.as_str(), zip::write::SimpleFileOptions::default())
            .unwrap();
        zip.write_all(body.as_bytes()).unwrap();
    }
    fs::write(path, zip.finish().unwrap().into_inner()).unwrap();
}

fn scan_parts(parts: &[(String, String)], table: bool) -> ScanResult {
    let dir = tempfile::tempdir().unwrap();
    write_zip(&dir.path().join("b.xlsx"), parts);
    let table = table.then(TableOptions::default);
    scan_path(
        dir.path(),
        ScanOptions {
            table,
            ..ScanOptions::default()
        },
    )
    .unwrap()
}

fn scan(shared: &[&str], sheets: &[(&str, &str)]) -> ScanResult {
    scan_parts(&workbook(shared, sheets), false)
}

fn cell_name(location: &Location) -> String {
    match location {
        Location::Cell(CellLocation {
            cell,
            sheet_index,
            part,
            hidden,
            physical_line_start: None,
            ..
        }) => {
            let part = match part.unwrap() {
                CellPart::Value => "",
                CellPart::Formula => " formula",
                CellPart::Phonetic => " phonetic",
            };
            let hidden = if *hidden { " hidden" } else { "" };
            format!("{}!{cell}{part}{hidden}", sheet_index.unwrap())
        }
        other => panic!("{other:?}"),
    }
}

/// The cells of the only finding in `part` with the rule.
fn cells(result: &ScanResult, part: &str, rule_id: &str) -> Vec<String> {
    let findings: Vec<&Finding> = result
        .findings
        .iter()
        .filter(|f| f.rule_id == rule_id && f.file == format!("b.xlsx:xl/{part}.xml"))
        .collect();
    assert_eq!(findings.len(), 1, "{:?}", result.findings);
    let table = &findings[0].table;
    table
        .location
        .iter()
        .chain(&table.additional_locations)
        .map(cell_name)
        .collect()
}

const MAIL: &str = "<t>first@example.com</t>";

#[test]
fn shared_strings_are_found_in_every_cell_that_shows_them() {
    let result = scan(
        &[
            "<t>x</t>",
            MAIL,
            "<t>see first@example.com first@example.com</t>",
        ],
        &[
            (
                "visible",
                r#"<sheetData><row r="2"><c r="AA2" t="s"><v>1</v></c></row><row r="100"><c r="Z100" t="s"><v>2</v></c><c r="AA100" t="s"><v> 1 </v></c></row></sheetData>"#,
            ),
            (
                "hidden",
                r#"<sheetData><row r="1"><c r="A1" t="s"><v>1</v></c></row></sheetData>"#,
            ),
        ],
    );
    assert_eq!(
        cells(&result, "sharedStrings", "pii.email"),
        ["1!AA2", "1!Z100", "1!AA100", "2!A1 hidden"]
    );
    // Three cells show the second string, and one shows the third, twice.
    assert_eq!(result.findings[0].table.location_count, Some(5));
    assert!(result.table_diagnostics.is_empty());
}

#[test]
fn strings_that_no_cell_shows_are_marked() {
    let sheet = r#"<sheetData><row><c t="s"><v>0</v></c></row></sheetData>"#;
    let result = scan(&["<t>x</t>", MAIL], &[("visible", sheet)]);
    assert!(cells(&result, "sharedStrings", "pii.email").is_empty());
    let table = &result.findings[0].table;
    assert!(table.unreferenced);
    assert_eq!(table.location_count, Some(1));
    let json = serde_json::to_value(result.to_json_report(ColorMode::Never)).unwrap();
    assert_eq!(json["findings"][0]["unreferenced"], true);

    // A sheet that cannot be read may show it.
    let mut parts = workbook(&["<t>x</t>", MAIL], &[("visible", sheet), ("visible", "")]);
    parts.pop();
    let result = scan_parts(&parts, false);
    assert!(!result.findings[0].table.unreferenced);
    assert_eq!(result.table_diagnostics.len(), 1);
    assert_eq!(result.table_diagnostics[0].file, "b.xlsx");
    assert!(result.table_diagnostics[0].message.contains("sheet 2"));
}

#[test]
fn parts_of_a_cell_are_told_apart() {
    let result = scan(
        &[r#"<r><t>見本</t></r><rPh sb="0" eb="2"><t>first@example.com</t></rPh>"#],
        &[(
            "visible",
            r#"<sheetData><row><c t="s"><v>0</v></c><c t="str"><f>"a"&amp;"second@example.com"</f><v>third@example.com</v></c></row>
            <row><c/><c t="inlineStr"><is><r><t>fourth@</t></r><r><t>example.com</t></r></is></c><c><v>1</v></c></row></sheetData>"#,
        )],
    );
    assert_eq!(
        cells(&result, "sharedStrings", "pii.email"),
        ["1!A1 phonetic"]
    );
    let in_sheet: Vec<String> = result
        .findings
        .iter()
        .filter(|f| f.file.ends_with("sheet1.xml"))
        .map(|f| cell_name(f.table.location.as_ref().unwrap()))
        .collect();
    assert_eq!(in_sheet, ["1!B1 formula", "1!B1", "1!B2"]);
}

#[test]
fn text_outside_cells_and_string_indexes_have_no_cell() {
    let index = "09012345678";
    let result = scan(
        &["<t>x</t>"],
        &[(
            "visible",
            r#"<sheetData><row><c t="str"><v>090-1234-5678</v></c></row></sheetData><headerFooter><oddHeader>first@example.com</oddHeader></headerFooter>"#,
        )],
    );
    assert!(cells(&result, "worksheets/sheet1", "pii.email").is_empty());
    assert_eq!(
        cells(&result, "worksheets/sheet1", "pii.ja.phone"),
        ["1!A1"]
    );

    // The index points nowhere, so the whole sheet is uncertain.
    let sheet = format!(
        r#"<sheetData><row><c t="s"><v>{index}</v></c><c t="str"><v>first@example.com</v></c></row></sheetData>"#
    );
    let result = scan(&["<t>x</t>"], &[("visible", &sheet)]);
    assert!(cells(&result, "worksheets/sheet1", "pii.email").is_empty());
    assert_eq!(
        result.table_diagnostics[0].file,
        "b.xlsx:xl/worksheets/sheet1.xml"
    );
}

#[test]
fn a_match_across_cells_has_no_cell() {
    let body = "MIIEpAIBAAKCAQEA".repeat(8);
    let sheet = inline_rows(&[&[
        Some("-----BEGIN RSA PRIVATE KEY-----"),
        Some(&format!("{body} -----END RSA PRIVATE KEY-----")),
    ]]);
    let result = scan(&[], &[("visible", &sheet)]);
    let finding = result
        .findings
        .iter()
        .find(|f| f.rule_id == "secret.gitleaks.private-key")
        .unwrap();
    assert_eq!(finding.table.location, None);
    assert_eq!(finding.table.location_count, Some(1));
    assert!(!finding.table.unreferenced);
}

#[test]
fn sheets_that_contradict_themselves_get_no_cells() {
    let mail = r#"t="str"><v>first@example.com</v></c>"#;
    for rows in [
        // Twice the same cell, cells out of order, a cell of another row.
        format!(r#"<row r="1"><c r="A1" {mail}<c r="A1" {mail}</row>"#),
        format!(r#"<row r="1"><c r="B1" {mail}<c r="A1" {mail}</row>"#),
        format!(r#"<row r="1"><c r="A2" {mail}</row>"#),
        format!(r#"<row r="2"><c {mail}</row><row r="1"><c {mail}</row>"#),
        format!(r#"<row r="0"><c {mail}</row>"#),
        format!(r#"<row r="1"><c r="?" {mail}</row>"#),
    ] {
        let sheet = format!("<sheetData>{rows}</sheetData>");
        let result = scan(&["<t>x</t>"], &[("visible", &sheet)]);
        assert!(
            cells(&result, "worksheets/sheet1", "pii.email").is_empty(),
            "{rows}"
        );
        assert_eq!(result.table_diagnostics.len(), 1, "{rows}");

        let result = scan_parts(&workbook(&["<t>x</t>"], &[("visible", &sheet)]), true);
        let tables = result.tables.unwrap();
        assert_eq!(tables[0].sheet_index, Some(1));
        assert_eq!(
            tables[0].not_classified.as_deref(),
            Some("table.ambiguous_structure")
        );
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.rule_id == "table.ambiguous_structure")
        );
    }
}

#[test]
fn parts_the_workbook_does_not_list_once_have_no_sheet_number() {
    let sheet =
        format!(r#"<sheetData><row><c t="inlineStr"><is>{MAIL}</is></c></row></sheetData>"#);
    let base = workbook(&["<t>x</t>"], &[("visible", &sheet), ("visible", &sheet)]);
    // Two sheets in one part; no list of sheets at all.
    let mut twice = base.clone();
    twice[1].1 = twice[1].1.replace("sheet2.xml", "sheet1.xml");
    let mut unlisted = base.clone();
    unlisted.remove(1);
    for parts in [twice, unlisted] {
        let result = scan_parts(&parts, false);
        assert_eq!(result.findings.len(), 2);
        assert!(result.findings.iter().all(|f| f.table.location.is_none()));
        assert_eq!(result.table_diagnostics.len(), 2);
    }
    assert!(scan_parts(&base, false).table_diagnostics.is_empty());
}

#[test]
fn a_byte_order_mark_does_not_shift_the_cells() {
    let result = scan(
        &["<t>\u{feff}見</t>", "<t>first@example.com</t>", "<t>x</t>"],
        &[(
            "visible",
            r#"<sheetData><row><c t="s"><v>0</v></c><c t="s"><v>1</v></c><c t="s"><v>2</v></c></row></sheetData>"#,
        )],
    );
    assert_eq!(cells(&result, "sharedStrings", "pii.email"), ["1!B1"]);
}

#[test]
fn locations_are_limited_per_finding_and_per_part() {
    let mails: String = (0..300).map(|i| format!("a{i}@example.com ")).collect();
    let rows = r#"<row><c t="s"><v>0</v></c></row>"#.repeat(1_200);
    let sheet = format!("<sheetData>{rows}</sheetData>");
    let result = scan(&[&format!("<t>{mails}</t>")], &[("visible", &sheet)]);
    assert_eq!(result.findings.len(), 300);
    let listed = |f: &Finding| f.table.additional_locations.len();
    assert_eq!(listed(&result.findings[0]), 1_000);
    assert_eq!(result.findings.iter().map(listed).sum::<usize>(), 100_000);
    for finding in &result.findings {
        assert!(finding.table.location.is_some() && finding.table.locations_truncated);
        assert_eq!(finding.table.location_count, Some(1_200));
    }
}

/// Rows of inline strings, `None` for a missing cell.
fn inline_rows(rows: &[&[Option<&str>]]) -> String {
    let rows: String = (1..)
        .zip(rows)
        .map(|(r, row)| {
            let cells: String = ('A'..)
                .zip(*row)
                .filter_map(|(c, value)| {
                    let value = (*value)?;
                    Some(format!(
                        r#"<c r="{c}{r}" t="inlineStr"><is><t>{value}</t></is></c>"#
                    ))
                })
                .collect();
            format!(r#"<row r="{r}">{cells}</row>"#)
        })
        .collect();
    format!("<sheetData>{rows}</sheetData>")
}

/// Rule, row, sheet and letters of the findings about columns.
fn columns(result: &ScanResult) -> Vec<(String, usize, usize, String)> {
    result
        .findings
        .iter()
        .filter_map(|f| match &f.table.location {
            Some(Location::Column {
                letters,
                sheet_index,
                ..
            }) => {
                assert_eq!(f.file, "b.xlsx");
                Some((
                    f.rule_id.clone(),
                    f.line,
                    sheet_index.unwrap(),
                    letters.clone(),
                ))
            }
            _ => None,
        })
        .collect()
}

fn table_of(result: &ScanResult, i: usize) -> &TableReport {
    &result.tables.as_ref().unwrap()[i]
}

#[test]
fn columns_of_every_sheet_are_classified() {
    let first = inline_rows(&[
        &[None, Some("見本商事 御中")],
        &[],
        &[
            None,
            Some("担当者"),
            Some("顧客ID"),
            Some("区分"),
            Some("住所"),
        ],
        &[None, Some("見本"), Some("1"), Some("x")],
        &[],
        &[None, Some("見本"), Some("2"), Some("first@example.com")],
    ]);
    // Shared strings, a formula without a saved result, a hidden column.
    let second = r#"<cols><col min="2" max="2" hidden="1"/></cols><sheetData><row><c t="s"><v>0</v></c><c t="s"><v>1</v></c></row><row><c t="s"><v>2</v></c><c><f>1+1</f></c></row></sheetData>"#;
    let result = scan_parts(
        &workbook(
            &[
                "<t>取引</t><t>先</t><rPh><t>トリヒキサキ</t></rPh>",
                "<t>契約金額</t>",
                "<t>見本</t>",
            ],
            &[("visible", &first), ("visible", ""), ("veryHidden", second)],
        ),
        true,
    );
    let expected = [
        ("pii.person_name", 3, 1, "B"),
        ("pii.customer_id", 3, 1, "C"),
        ("confidential.customer_name", 1, 3, "A"),
        ("confidential.contract_amount", 1, 3, "B"),
    ]
    .map(|(rule, row, sheet, letters)| (rule.to_string(), row, sheet, letters.to_string()));
    assert_eq!(columns(&result), expected);

    let table = table_of(&result, 0);
    assert_eq!(
        (table.file.as_str(), table.sheet_index),
        ("b.xlsx", Some(1))
    );
    assert_eq!(table.header, Some(HeaderKind::Confirmed));
    assert_eq!((table.records, table.columns_total), (2, 4));
    assert!(table.columns[3].empty);
    let hidden = result.tables.as_ref().unwrap().last().unwrap();
    assert_eq!((hidden.sheet_index, hidden.hidden), (Some(3), true));
    assert!(hidden.columns[1].hidden && !hidden.columns[1].empty);

    let email = result.findings.iter().find(|f| f.rule_id == "pii.email");
    let Some(Location::Cell(cell)) = &email.unwrap().table.location else {
        panic!("no cell");
    };
    assert_eq!((cell.cell.as_str(), cell.record), ("D6", Some(2)));
    let json = serde_json::to_string(&result.to_json_report(ColorMode::Never)).unwrap();
    assert!(!json.contains("見本"), "{json}");
}

#[test]
fn one_known_name_below_the_first_row_is_not_a_header() {
    let sheet = inline_rows(&[
        &[Some("項目"), Some("値")],
        &[Some("氏名"), Some("見本")],
        &[Some("備考2"), Some("x")],
    ]);
    let result = scan_parts(&workbook(&["<t>x</t>"], &[("visible", &sheet)]), true);
    assert!(columns(&result).is_empty());
    assert_eq!(table_of(&result, 0).header, Some(HeaderKind::Assumed));
    assert_eq!(table_of(&result, 0).records, 2);
}

#[test]
fn columns_are_classified_by_values_and_without_a_header() {
    let sheet = inline_rows(&[
        &[Some("a1@example.com")],
        &[Some("a2@example.com")],
        &[Some("a3@example.com")],
    ]);
    let result = scan_parts(&workbook(&["<t>x</t>"], &[("visible", &sheet)]), true);
    assert_eq!(columns(&result), [("pii.email".into(), 1, 1, "A".into())]);
    assert_eq!(table_of(&result, 0).header, Some(HeaderKind::None));
    assert_eq!(table_of(&result, 0).records, 3);
}

#[test]
fn table_scan_raises_the_size_limit_of_workbooks() {
    let dir = tempfile::tempdir().unwrap();
    let mut parts = workbook(
        &["<t>x</t>"],
        &[("visible", &inline_rows(&[&[Some("氏名")], &[Some("見本")]]))],
    );
    // Hardly compressible, and not read.
    let mut state = 1u32;
    let noise = (0..2_000_000)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            char::from(b' ' + (state >> 24) as u8 % 90)
        })
        .collect();
    parts.push(("xl/media/noise.txt".into(), noise));
    write_zip(&dir.path().join("b.xlsx"), &parts);
    fs::write(dir.path().join("fake.xlsx"), "a,b\n").unwrap();
    let scan = |table: bool| {
        scan_path(
            dir.path(),
            ScanOptions {
                table: table.then(TableOptions::default),
                ..ScanOptions::default()
            },
        )
        .unwrap()
    };
    let too_large = |result: &ScanResult| {
        let mut findings = result.findings.iter();
        findings.any(|f| f.rule_id == "scan.file_too_large")
    };
    assert!(too_large(&scan(false)));
    let result = scan(true);
    assert!(!too_large(&result));
    assert_eq!(columns(&result).len(), 1);
    let reasons: Vec<_> = result
        .tables
        .unwrap()
        .into_iter()
        .filter_map(|t| Some((t.file, t.not_classified?)))
        .collect();
    assert_eq!(
        reasons,
        [("fake.xlsx".into(), "scan.file_read_error".into())]
    );

    fs::write(
        dir.path().join("shk.toml"),
        "[table]\nmax_file_size_bytes = 1048577\n",
    )
    .unwrap();
    let result = scan(true);
    assert!(too_large(&result));
    assert!(
        result
            .tables
            .unwrap()
            .iter()
            .any(|t| t.file == "b.xlsx"
                && t.not_classified.as_deref() == Some("scan.file_too_large"))
    );
}

#[test]
fn column_findings_are_allowlisted_by_the_path_of_the_workbook() {
    let dir = tempfile::tempdir().unwrap();
    let sheet = inline_rows(&[
        &[Some("氏名"), Some("連絡先")],
        &[Some("見本"), Some("first@example.com")],
    ]);
    write_zip(
        &dir.path().join("b.xlsx"),
        &workbook(&["<t>x</t>"], &[("visible", &sheet)]),
    );
    let scan = |path: &str| {
        let entry = |rule| {
            format!("[[allowlist]]\nrule_id = \"{rule}\"\npath = \"{path}\"\nreason = \"x\"\n")
        };
        let policy = entry("pii.person_name") + &entry("pii.email");
        fs::write(dir.path().join("shk.toml"), policy).unwrap();
        let options = ScanOptions {
            table: Some(TableOptions::default()),
            ..ScanOptions::default()
        };
        let result = scan_path(&dir.path().join("b.xlsx"), options).unwrap();
        let rules = result.findings.into_iter().map(|f| f.rule_id);
        // Reads the header and the value below it as one text.
        rules
            .filter(|rule| rule != "pii.ja.name")
            .collect::<Vec<String>>()
    };
    assert_eq!(scan("b.xlsx"), ["pii.email"]);
    assert_eq!(scan("b.xlsx:xl/worksheets/*"), ["pii.person_name"]);
}

#[test]
fn a_workbook_that_lists_countless_missing_sheets_is_read_quickly() {
    let mut parts = workbook(&["<t>first@example.com</t>"], &[]);
    let numbers = 0..40_000;
    parts[0].1 = format!(
        "<workbook><sheets>{}</sheets></workbook>",
        numbers
            .clone()
            .map(|i| format!(r#"<sheet name="s" id="r{i}"/>"#))
            .collect::<String>()
    );
    parts[1].1 = format!(
        "<Relationships>{}</Relationships>",
        numbers
            .map(|i| format!(r#"<Relationship Id="r{i}" Target="x{i}.xml"/>"#))
            .collect::<String>()
    );
    let result = scan_parts(&parts, false);
    assert_eq!(result.findings.len(), 1);
    assert_eq!(result.table_diagnostics.len(), 100);
    assert!(!result.findings[0].table.unreferenced);
}
