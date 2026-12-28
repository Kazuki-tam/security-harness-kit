use crate::finding::Finding;
use crate::fs_atomic::persist_named_temp_file;
use crate::masker;
use crate::policy::Policy;
use crate::table::workbook::{CellTracker, PartMap, WorkbookSheet};
use crate::table::xlsx::workbook_sheets;
use anyhow::{Context, Result, bail};
use quick_xml::escape::unescape;
use quick_xml::events::{BytesCData, BytesRef, BytesText, Event};
use quick_xml::{Reader, Writer};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Cursor, Read, Seek, Write};
use std::path::Path;
use tempfile::NamedTempFile;
use zeroize::Zeroize;
use zip::write::SimpleFileOptions;
use zip::{ZipArchive, ZipWriter};

const MAX_OOXML_ENTRIES: usize = 10_000;
const MIN_OOXML_ENTRY_BYTES: u64 = 4 * 1024 * 1024;
const MAX_OOXML_ENTRY_BYTES: u64 = 32 * 1024 * 1024;
const MIN_OOXML_TOTAL_BYTES: u64 = 16 * 1024 * 1024;
const MAX_OOXML_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy)]
struct OoxmlReadLimits {
    entry_bytes: u64,
    total_bytes: u64,
}

fn ooxml_read_limits(max_file_size_bytes: u64) -> OoxmlReadLimits {
    OoxmlReadLimits {
        entry_bytes: max_file_size_bytes
            .saturating_mul(16)
            .clamp(MIN_OOXML_ENTRY_BYTES, MAX_OOXML_ENTRY_BYTES),
        total_bytes: max_file_size_bytes
            .saturating_mul(64)
            .clamp(MIN_OOXML_TOTAL_BYTES, MAX_OOXML_TOTAL_BYTES),
    }
}

#[derive(Debug)]
pub struct DocumentMaskResult {
    pub findings: Vec<Finding>,
}

pub struct DocumentTextEntry {
    pub entry_path: String,
    pub text: String,
    /// The cells the text comes from, for the parts of a workbook.
    pub(crate) map: Option<PartMap>,
}

/// The text of a document, by part.
pub(crate) struct DocumentText {
    pub(crate) entries: Vec<DocumentTextEntry>,
    pub(crate) workbook: Option<WorkbookText>,
}

/// What [`DocumentText`] knows about an Excel workbook.
pub(crate) struct WorkbookText {
    /// `None` when the workbook's list of sheets could not be read.
    pub(crate) sheets: Option<Vec<WorkbookSheet>>,
}

impl DocumentTextEntry {
    fn new(entry_path: impl Into<String>, text: String, map: Option<PartMap>) -> Self {
        Self {
            entry_path: entry_path.into(),
            text,
            map,
        }
    }
}

impl Drop for DocumentTextEntry {
    fn drop(&mut self) {
        self.text.zeroize();
    }
}

pub fn mask_docx(input: &Path, output: &Path, policy: &Policy) -> Result<DocumentMaskResult> {
    mask_ooxml(input, output, policy, OoxmlFormat::docx())
}

pub fn mask_xlsx(input: &Path, output: &Path, policy: &Policy) -> Result<DocumentMaskResult> {
    mask_ooxml(input, output, policy, OoxmlFormat::xlsx())
}

pub fn mask_pptx(input: &Path, output: &Path, policy: &Policy) -> Result<DocumentMaskResult> {
    mask_ooxml(input, output, policy, OoxmlFormat::pptx())
}

struct OoxmlFormat {
    label: &'static str,
    required_entry: &'static str,
    should_mask_entry: fn(&str) -> bool,
    text_group: TextGroupKind,
    /// Text parts found by reading the document rather than by name; see
    /// `discover_text_parts`.
    discovered_parts: BTreeSet<String>,
    /// The sheets of a workbook, if it lists them.
    sheets: Option<Vec<WorkbookSheet>>,
}

impl OoxmlFormat {
    fn docx() -> Self {
        Self {
            label: ".docx",
            required_entry: "word/document.xml",
            should_mask_entry: is_docx_mask_target,
            text_group: TextGroupKind::Docx,
            discovered_parts: BTreeSet::new(),
            sheets: None,
        }
    }

    fn xlsx() -> Self {
        Self {
            label: ".xlsx",
            required_entry: "xl/workbook.xml",
            should_mask_entry: is_xlsx_mask_target,
            text_group: TextGroupKind::Xlsx,
            discovered_parts: BTreeSet::new(),
            sheets: None,
        }
    }

    fn pptx() -> Self {
        Self {
            label: ".pptx",
            required_entry: "ppt/presentation.xml",
            should_mask_entry: is_pptx_mask_target,
            text_group: TextGroupKind::Pptx,
            discovered_parts: BTreeSet::new(),
            sheets: None,
        }
    }

    fn from_path(path: &str) -> Option<Self> {
        let ext = Path::new(path).extension()?.to_str()?;
        if ext.eq_ignore_ascii_case("docx") {
            Some(Self::docx())
        } else if ext.eq_ignore_ascii_case("xlsx") {
            Some(Self::xlsx())
        } else if ext.eq_ignore_ascii_case("pptx") {
            Some(Self::pptx())
        } else {
            None
        }
    }

    fn is_text_part(&self, name: &str) -> bool {
        (self.should_mask_entry)(name) || self.discovered_parts.contains(name)
    }

    /// A worksheet does not have to be called `xl/worksheets/sheetN.xml`: the
    /// workbook names its sheets through relationships. Add the parts they
    /// point at so a sheet stored under another name is read like any other.
    /// A workbook whose relationships cannot be read keeps the name pattern.
    fn discover_text_parts<R: Read + Seek>(
        &mut self,
        archive: &mut ZipArchive<R>,
        entry_limit: u64,
    ) -> Result<()> {
        if !matches!(self.text_group, TextGroupKind::Xlsx) {
            return Ok(());
        }
        let mut read = |name: &str| -> Result<Option<String>> {
            let Ok(mut entry) = archive.by_name(name) else {
                return Ok(None);
            };
            let bytes = read_entry_bounded(&mut entry, entry_limit, name)?;
            Ok(String::from_utf8(bytes).ok())
        };
        let (Some(workbook), Some(rels)) = (
            read("xl/workbook.xml")?,
            read("xl/_rels/workbook.xml.rels")?,
        ) else {
            return Ok(());
        };
        if let Ok(mut sheets) = workbook_sheets(&workbook, &rels) {
            self.discovered_parts = sheets.iter().filter_map(|s| s.part.clone()).collect();
            for sheet in &mut sheets {
                sheet.part = sheet
                    .part
                    .take()
                    .filter(|part| archive.index_for_name(part).is_some());
            }
            self.sheets = Some(sheets);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum TextGroupKind {
    Docx,
    Xlsx,
    Pptx,
}

fn mask_ooxml(
    input: &Path,
    output: &Path,
    policy: &Policy,
    mut format: OoxmlFormat,
) -> Result<DocumentMaskResult> {
    if paths_refer_to_same_target(input, output)? {
        bail!("--output must not be the same as input for Office document masking");
    }

    let input_file =
        File::open(input).with_context(|| format!("open input document {}", input.display()))?;
    let mut archive = ZipArchive::new(input_file)
        .with_context(|| format!("read {} zip container", format.label))?;
    if archive.by_name(format.required_entry).is_err() {
        bail!(
            "unsupported {}: missing {}",
            format.label,
            format.required_entry
        );
    }

    ensure_archive_entry_limit(archive.len())?;
    let limits = ooxml_read_limits(policy.scan.max_file_size_bytes);
    format.discover_text_parts(&mut archive, limits.entry_bytes)?;

    let output_parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let output_file = NamedTempFile::new_in(output_parent)
        .with_context(|| format!("create temporary output in {}", output_parent.display()))?;
    if let Ok(metadata) = std::fs::metadata(output) {
        std::fs::set_permissions(output_file.path(), metadata.permissions())
            .with_context(|| format!("preserve output permissions for {}", output.display()))?;
    }
    let mut writer = ZipWriter::new(output_file);
    let mut findings = Vec::new();
    let mut declared_total = 0u64;
    let mut actual_total = 0u64;

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .with_context(|| format!("read zip entry {idx}"))?;
        let name = zip_entry_name(&entry)?;
        let options = entry_options(&entry);

        declared_total = declared_total
            .checked_add(entry.size())
            .context("Office document expanded size overflow")?;
        if declared_total > limits.total_bytes {
            bail!(
                "Office document expanded size exceeds limit ({} bytes)",
                limits.total_bytes
            );
        }

        if entry.is_dir() {
            writer
                .add_directory(&name, options)
                .with_context(|| format!("write directory entry {name}"))?;
            continue;
        }

        writer
            .start_file(&name, options)
            .with_context(|| format!("write zip entry {name}"))?;

        if format.is_text_part(&name) {
            let remaining = limits.total_bytes.saturating_sub(actual_total);
            let mut bytes =
                read_entry_bounded(&mut entry, limits.entry_bytes.min(remaining), &name)?;
            actual_total = actual_total
                .checked_add(bytes.len() as u64)
                .context("Office document expanded size overflow")?;
            let rel_label = format!("{}:{name}", input.display());
            let mask_result = mask_xml_text(&bytes, policy, &rel_label, format.text_group)
                .with_context(|| format!("mask XML entry {name}"));
            bytes.zeroize();
            let (mut masked_xml, mut entry_findings) = mask_result?;
            let write_result = writer
                .write_all(&masked_xml)
                .with_context(|| format!("write masked XML entry {name}"));
            masked_xml.zeroize();
            write_result?;
            findings.append(&mut entry_findings);
        } else {
            copy_entry_bounded(
                &mut entry,
                &mut writer,
                &mut actual_total,
                limits.total_bytes,
                &name,
            )?;
        }
    }

    let output_file = writer
        .finish()
        .with_context(|| format!("finish output {} zip container", format.label))?;
    output_file
        .as_file()
        .sync_all()
        .with_context(|| format!("sync output document {}", output.display()))?;
    persist_named_temp_file(output_file, output)?;

    Ok(DocumentMaskResult { findings })
}

pub fn extract_ooxml_text_entries(
    scan_rel: &str,
    bytes: &[u8],
    max_file_size_bytes: u64,
) -> Result<Option<Vec<DocumentTextEntry>>> {
    Ok(extract_ooxml_text(scan_rel, bytes, max_file_size_bytes)?.map(|text| text.entries))
}

fn extract_ooxml_text(
    scan_rel: &str,
    bytes: &[u8],
    max_file_size_bytes: u64,
) -> Result<Option<DocumentText>> {
    let Some(mut format) = OoxmlFormat::from_path(scan_rel) else {
        return Ok(None);
    };

    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .with_context(|| format!("read {} zip container", format.label))?;
    if archive.by_name(format.required_entry).is_err() {
        bail!(
            "unsupported {}: missing {}",
            format.label,
            format.required_entry
        );
    }

    ensure_archive_entry_limit(archive.len())?;
    let limits = ooxml_read_limits(max_file_size_bytes);
    format.discover_text_parts(&mut archive, limits.entry_bytes)?;

    let mut entries = Vec::new();
    let mut actual_total = 0u64;
    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .with_context(|| format!("read zip entry {idx}"))?;
        let name = zip_entry_name(&entry)?;
        if entry.is_dir() || !format.is_text_part(&name) {
            continue;
        }

        let remaining = limits.total_bytes.saturating_sub(actual_total);
        let mut entry_bytes =
            read_entry_bounded(&mut entry, limits.entry_bytes.min(remaining), &name)?;
        actual_total = actual_total
            .checked_add(entry_bytes.len() as u64)
            .context("Office document expanded size overflow")?;
        let text_result = extract_xml_text(&entry_bytes, format.text_group)
            .with_context(|| format!("extract XML text from {name}"));
        entry_bytes.zeroize();
        let (text, map) = text_result?;
        if text.is_empty() {
            continue;
        }
        entries.push(DocumentTextEntry::new(name, text, map));
    }

    let workbook = matches!(format.text_group, TextGroupKind::Xlsx).then_some(WorkbookText {
        sheets: format.sheets,
    });
    Ok(Some(DocumentText { entries, workbook }))
}

pub fn extract_document_text_entries(
    scan_rel: &str,
    bytes: &[u8],
    max_file_size_bytes: u64,
) -> Result<Option<Vec<DocumentTextEntry>>> {
    Ok(extract_document_text(scan_rel, bytes, max_file_size_bytes)?.map(|text| text.entries))
}

pub(crate) fn extract_document_text(
    scan_rel: &str,
    bytes: &[u8],
    max_file_size_bytes: u64,
) -> Result<Option<DocumentText>> {
    if let Some(text) = extract_ooxml_text(scan_rel, bytes, max_file_size_bytes)? {
        return Ok(Some(text));
    }
    if is_pdf_path(scan_rel) {
        return Ok(Some(DocumentText {
            entries: extract_pdf_text_entry(bytes)?,
            workbook: None,
        }));
    }
    Ok(None)
}

pub(crate) fn ensure_archive_entry_limit(entries: usize) -> Result<()> {
    if entries > MAX_OOXML_ENTRIES {
        bail!("Office document contains too many zip entries ({entries})");
    }
    Ok(())
}

pub(crate) fn read_entry_bounded(
    reader: &mut impl Read,
    limit: u64,
    name: &str,
) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("read zip entry {name}"))?;
    if bytes.len() as u64 > limit {
        bytes.zeroize();
        bail!("Office zip entry {name} exceeds expanded size limit ({limit} bytes)");
    }
    Ok(bytes)
}

pub(crate) fn copy_entry_bounded<W: Write>(
    reader: &mut impl Read,
    writer: &mut W,
    actual_total: &mut u64,
    total_limit: u64,
    name: &str,
) -> Result<()> {
    let remaining = total_limit.saturating_sub(*actual_total);
    let copied = std::io::copy(&mut reader.take(remaining.saturating_add(1)), writer)
        .with_context(|| format!("copy zip entry {name}"))?;
    if copied > remaining {
        bail!("Office document expanded size exceeds limit ({total_limit} bytes)");
    }
    *actual_total = actual_total
        .checked_add(copied)
        .context("Office document expanded size overflow")?;
    Ok(())
}

/// Whether `extract_document_text_entries` would treat `bytes` at `path` as
/// a document: a `.docx` / `.xlsx` / `.pptx` path holding a zip archive, or
/// a `.pdf` path holding a PDF header. A renamed text file is not one.
pub fn looks_like_document(path: &str, bytes: &[u8]) -> bool {
    if OoxmlFormat::from_path(path).is_some() {
        return bytes.starts_with(b"PK\x03\x04");
    }
    // PDF readers accept the header anywhere in the first kilobyte.
    is_pdf_path(path)
        && bytes[..bytes.len().min(1024)]
            .windows(5)
            .any(|w| w == b"%PDF-")
}

fn is_pdf_path(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("pdf"))
}

fn extract_pdf_text_entry(bytes: &[u8]) -> Result<Vec<DocumentTextEntry>> {
    // pdf-extract is known to panic on malformed PDFs; catch the unwind so a
    // single corrupt file degrades to a skipped finding instead of aborting
    // the whole (rayon-parallel) scan.
    let extracted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        pdf_extract::extract_text_from_mem(bytes)
    }))
    .map_err(|_| anyhow::anyhow!("PDF text extraction panicked (corrupt or unsupported PDF)"))?;
    let mut text = extracted.context("extract PDF text")?;
    if text.trim().is_empty() {
        text.zeroize();
        return Ok(Vec::new());
    }
    Ok(vec![DocumentTextEntry::new("", text, None)])
}

fn is_docx_mask_target(name: &str) -> bool {
    name == "word/document.xml"
}

fn is_xlsx_mask_target(name: &str) -> bool {
    name == "xl/sharedStrings.xml"
        || (name.starts_with("xl/worksheets/sheet") && name.ends_with(".xml"))
}

fn is_pptx_mask_target(name: &str) -> bool {
    (name.starts_with("ppt/slides/slide") && name.ends_with(".xml"))
        || (name.starts_with("ppt/notesSlides/notesSlide") && name.ends_with(".xml"))
        || (name.starts_with("ppt/comments/comment") && name.ends_with(".xml"))
}

fn paths_refer_to_same_target(input: &Path, output: &Path) -> Result<bool> {
    let input_abs = input
        .canonicalize()
        .with_context(|| format!("resolve input document {}", input.display()))?;

    let output_abs = if output.exists() {
        output
            .canonicalize()
            .with_context(|| format!("resolve output document {}", output.display()))?
    } else {
        let parent = output
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent_abs = parent
            .canonicalize()
            .with_context(|| format!("resolve output directory {}", parent.display()))?;
        let Some(file_name) = output.file_name() else {
            return Ok(false);
        };
        parent_abs.join(file_name)
    };

    Ok(input_abs == output_abs)
}

pub(crate) fn zip_entry_name<R: Read>(entry: &zip::read::ZipFile<'_, R>) -> Result<String> {
    Ok(entry.name().context("decode zip entry name")?.into_owned())
}

pub(crate) fn entry_options<R: Read>(entry: &zip::read::ZipFile<'_, R>) -> SimpleFileOptions {
    let mut options = SimpleFileOptions::default().compression_method(entry.compression());
    if let Some(mod_time) = entry.last_modified() {
        options = options.last_modified_time(mod_time);
    }
    if let Some(mode) = entry.unix_mode() {
        options = options.unix_permissions(mode);
    }
    options
}

enum XmlItem {
    Event(Event<'static>),
    Text {
        is_cdata: bool,
        original: String,
        replacement: Option<String>,
    },
}

struct XmlMaskContext<'a> {
    policy: &'a Policy,
    rel_label: &'a str,
    findings: &'a mut Vec<Finding>,
    /// Indices of text items whose content masking actually changed.
    changed_items: std::collections::HashSet<usize>,
}

/// Worksheet cell (`<c>`) being read by the mask path.
struct OpenCell {
    /// Index of the cell's start tag in the item list.
    start: usize,
    depth: usize,
}

/// Direct child element of a worksheet cell, as a range of the cell's items.
struct CellChild {
    local_name: String,
    /// First item (start tag, or the empty-element tag itself).
    first: usize,
    /// Last item, inclusive.
    last: usize,
}

fn cell_children(cell_items: &[XmlItem]) -> Vec<CellChild> {
    let mut children = Vec::new();
    let mut open: Option<(String, usize)> = None;
    let mut depth = 0usize;
    // Item 0 is the cell's own start tag.
    for (idx, item) in cell_items.iter().enumerate().skip(1) {
        let XmlItem::Event(event) = item else {
            continue;
        };
        match event {
            Event::Start(start) => {
                if depth == 0 {
                    open = Some((local_name(start.name().as_ref()).to_string(), idx));
                }
                depth += 1;
            }
            Event::End(_) => {
                depth = depth.saturating_sub(1);
                if depth == 0
                    && let Some((local_name, first)) = open.take()
                {
                    children.push(CellChild {
                        local_name,
                        first,
                        last: idx,
                    });
                }
            }
            Event::Empty(empty) if depth == 0 => children.push(CellChild {
                local_name: local_name(empty.name().as_ref()).to_string(),
                first: idx,
                last: idx,
            }),
            _ => {}
        }
    }
    children
}

/// Masked text of a cell child (its text items concatenated).
fn cell_child_text(cell_items: &[XmlItem], child: &CellChild) -> String {
    let mut text = String::new();
    for item in &cell_items[child.first..=child.last] {
        if let XmlItem::Text {
            original,
            replacement,
            ..
        } = item
        {
            text.push_str(replacement.as_deref().unwrap_or(original));
        }
    }
    text
}

fn masked_text_item(text: String) -> XmlItem {
    XmlItem::Text {
        is_cdata: false,
        original: String::new(),
        replacement: Some(text),
    }
}

/// Keep a masked worksheet cell valid SpreadsheetML.
///
/// Masking writes a placeholder into the text of `<v>` (cached value) and
/// `<f>` (formula). A placeholder is not a number, a shared-string index or a
/// formula, so the cell is retyped once its value or formula text changed:
///
/// - no formula: the cell becomes an inline string holding the masked value;
/// - formula unchanged, value masked: the formula stays and the cached value
///   becomes a formula string (`t="str"`);
/// - formula masked: the formula becomes a string literal of its masked text
///   (keeping the element, so shared-formula references still resolve) and
///   the cached value is that same text.
///
/// `items[cell_start..]` is the cell without its end tag.
fn retype_masked_cell(items: &mut Vec<XmlItem>, cell_start: usize, changed: &[usize]) {
    let mut cell_items = items.split_off(cell_start);
    let children = cell_children(&cell_items);
    let child_changed = |child: &CellChild| {
        changed
            .iter()
            .any(|idx| (child.first..=child.last).contains(&(idx - cell_start)))
    };
    let value = children.iter().find(|child| child.local_name == "v");
    let formula = children.iter().find(|child| child.local_name == "f");
    let value_changed = value.is_some_and(&child_changed);
    let formula_changed = formula.is_some_and(&child_changed);
    let Some(XmlItem::Event(Event::Start(cell_tag))) = cell_items.first() else {
        items.extend(cell_items);
        return;
    };
    if !value_changed && !formula_changed {
        items.extend(cell_items);
        return;
    }

    let cell_name = cell_tag.name().as_ref().to_string();
    let prefix = cell_name
        .rsplit_once(':')
        .map(|(prefix, _)| format!("{prefix}:"))
        .unwrap_or_default();
    let child_name = |local: &str| format!("{prefix}{local}");
    let cell_type = if formula.is_some() {
        "str"
    } else {
        "inlineStr"
    };
    let mut new_tag = quick_xml::events::BytesStart::new(cell_name.clone());
    for attribute in cell_tag.attributes().with_checks(false).flatten() {
        if attribute.key.as_ref() != "t" {
            new_tag.push_attribute(attribute);
        }
    }
    new_tag.push_attribute(("t", cell_type));

    let mut rebuilt = vec![XmlItem::Event(Event::Start(new_tag.into_owned()))];
    let push_element = |rebuilt: &mut Vec<XmlItem>, name: String, text: String| {
        let mut tag = quick_xml::events::BytesStart::new(name.clone());
        if text.starts_with(char::is_whitespace) || text.ends_with(char::is_whitespace) {
            tag.push_attribute(("xml:space", "preserve"));
        }
        rebuilt.push(XmlItem::Event(Event::Start(tag)));
        rebuilt.push(masked_text_item(text));
        rebuilt.push(XmlItem::Event(Event::End(
            quick_xml::events::BytesEnd::new(name),
        )));
    };

    match formula {
        None => {
            let text = value
                .map(|child| cell_child_text(&cell_items, child))
                .unwrap_or_default();
            let is_name = child_name("is");
            rebuilt.push(XmlItem::Event(Event::Start(
                quick_xml::events::BytesStart::new(is_name.clone()),
            )));
            push_element(&mut rebuilt, child_name("t"), text);
            rebuilt.push(XmlItem::Event(Event::End(
                quick_xml::events::BytesEnd::new(is_name),
            )));
        }
        Some(formula) => {
            let formula_text = cell_child_text(&cell_items, formula);
            let value_text = value
                .map(|child| cell_child_text(&cell_items, child))
                .unwrap_or_default();
            if formula_changed {
                // Keep the formula's own start tag (shared / array formula
                // attributes) and make its text a string literal.
                if let XmlItem::Event(Event::Start(tag)) = &cell_items[formula.first] {
                    let name = tag.name().as_ref().to_string();
                    rebuilt.push(XmlItem::Event(Event::Start(tag.clone())));
                    rebuilt.push(masked_text_item(format!(
                        "\"{}\"",
                        formula_text.replace('"', "\"\"")
                    )));
                    rebuilt.push(XmlItem::Event(Event::End(
                        quick_xml::events::BytesEnd::new(name),
                    )));
                }
                push_element(&mut rebuilt, child_name("v"), formula_text);
            } else {
                rebuilt.extend(cell_items.drain(formula.first..=formula.last));
                push_element(&mut rebuilt, child_name("v"), value_text);
            }
        }
    }
    items.extend(rebuilt);
}

/// quick-xml emits entity references (`&amp;`, `&#x3C;`) as separate
/// `GeneralRef` events instead of inline text. Resolve one back to the
/// character it stands for so scanned / rewritten text is contiguous.
/// Returns `None` for entities this code cannot resolve (`&nbsp;` from HTML
/// converters); callers keep those as-is.
pub(crate) fn decode_general_ref(reference: &BytesRef<'_>) -> Result<Option<String>> {
    if let Some(ch) = reference
        .resolve_char_ref()
        .context("resolve XML character reference")?
    {
        return Ok(Some(ch.to_string()));
    }
    let name: &str = reference;
    Ok(quick_xml::escape::resolve_predefined_entity(name).map(str::to_string))
}

/// Text that can be merged into the surrounding run: a resolvable reference
/// to a printable character. Control characters (`&#xD;`) and unknown
/// entities are left as the original reference so the bytes round-trip.
fn mergeable_general_ref(reference: &BytesRef<'_>) -> Result<Option<String>> {
    Ok(decode_general_ref(reference)?.filter(|text| !text.chars().any(char::is_control)))
}

pub(crate) fn decode_xml_text(text: &BytesText<'_>) -> Result<String> {
    Ok(unescape(text.as_ref())
        .context("unescape XML text")?
        .into_owned())
}

fn mask_xml_text(
    xml: &[u8],
    policy: &Policy,
    rel_label: &str,
    text_group: TextGroupKind,
) -> Result<(Vec<u8>, Vec<Finding>)> {
    let mut reader = Reader::from_reader(Cursor::new(xml));
    reader.config_mut().trim_text(false);
    let mut buf = Vec::new();
    let mut items = Vec::new();
    let mut findings = Vec::new();
    let mut group_depth: Option<usize> = None;
    let mut group_text_items = Vec::new();

    {
        let mut mask_context = XmlMaskContext {
            policy,
            rel_label,
            findings: &mut findings,
            changed_items: std::collections::HashSet::new(),
        };
        // Worksheet cells need retyping once their value or formula is
        // masked; see `retype_masked_cell`.
        let mut is_worksheet: Option<bool> = None;
        let mut open_cell: Option<OpenCell> = None;

        loop {
            match reader.read_event_into(&mut buf).context("read XML event")? {
                Event::Eof => break,
                Event::Start(start) => {
                    let local = local_name(start.name().as_ref()).to_string();
                    let in_worksheet = *is_worksheet.get_or_insert_with(|| {
                        matches!(text_group, TextGroupKind::Xlsx) && local == "worksheet"
                    });
                    if let Some(cell) = open_cell.as_mut() {
                        cell.depth += 1;
                    } else if in_worksheet && local == "c" {
                        mask_context.changed_items.clear();
                        open_cell = Some(OpenCell {
                            start: items.len(),
                            depth: 1,
                        });
                    }
                    if let Some(depth) = group_depth.as_mut() {
                        *depth += 1;
                    } else if starts_text_group(start.name().as_ref(), text_group) {
                        group_depth = Some(1);
                        group_text_items.clear();
                    }
                    items.push(XmlItem::Event(Event::Start(start.into_owned())));
                }
                Event::End(end) => {
                    if let Some(depth) = group_depth {
                        if depth == 1 {
                            mask_text_items(&mut items, &group_text_items, &mut mask_context)?;
                            group_depth = None;
                            group_text_items.clear();
                        } else {
                            group_depth = Some(depth - 1);
                        }
                    }
                    let closed_cell = open_cell.as_mut().and_then(|cell| {
                        cell.depth -= 1;
                        (cell.depth == 0).then_some(cell.start)
                    });
                    if let Some(cell_start) = closed_cell {
                        open_cell = None;
                        let changed: Vec<usize> = mask_context
                            .changed_items
                            .drain()
                            .filter(|idx| *idx >= cell_start)
                            .collect();
                        if !changed.is_empty() {
                            retype_masked_cell(&mut items, cell_start, &changed);
                        }
                    }
                    items.push(XmlItem::Event(Event::End(end.into_owned())));
                }
                Event::Text(text) => {
                    let decoded = decode_xml_text(&text)?;
                    push_text_item(
                        &mut items,
                        decoded,
                        false,
                        group_depth,
                        &mut group_text_items,
                        &mut mask_context,
                    )?;
                }
                Event::GeneralRef(reference) => match mergeable_general_ref(&reference)? {
                    Some(decoded) => push_text_item(
                        &mut items,
                        decoded,
                        false,
                        group_depth,
                        &mut group_text_items,
                        &mut mask_context,
                    )?,
                    None => items.push(XmlItem::Event(Event::GeneralRef(reference.into_owned()))),
                },
                Event::CData(cdata) => {
                    let decoded = cdata.as_ref().to_owned();
                    push_text_item(
                        &mut items,
                        decoded,
                        true,
                        group_depth,
                        &mut group_text_items,
                        &mut mask_context,
                    )?;
                }
                event => items.push(XmlItem::Event(event.into_owned())),
            }
            buf.clear();
        }

        if !group_text_items.is_empty() {
            mask_text_items(&mut items, &group_text_items, &mut mask_context)?;
        }
    }

    let mut writer = Writer::new(Vec::with_capacity(xml.len()));
    for item in items {
        match item {
            XmlItem::Event(event) => writer.write_event(event).context("write XML event")?,
            XmlItem::Text {
                is_cdata,
                original,
                replacement,
            } => {
                let text = replacement.as_deref().unwrap_or(&original);
                if is_cdata {
                    writer
                        .write_event(Event::CData(BytesCData::new(text)))
                        .context("write masked XML CDATA")?;
                } else {
                    writer
                        .write_event(Event::Text(BytesText::new(text)))
                        .context("write masked XML text")?;
                }
            }
        }
    }

    Ok((writer.into_inner(), findings))
}

/// The text of a part and, in a workbook, the cells it comes from.
fn extract_xml_text(xml: &[u8], text_group: TextGroupKind) -> Result<(String, Option<PartMap>)> {
    let mut tracker = matches!(text_group, TextGroupKind::Xlsx).then(CellTracker::new);
    let mut reader = Reader::from_reader(Cursor::new(xml));
    reader.config_mut().trim_text(false);
    let mut buf = Vec::new();
    let mut out = String::new();
    let mut group_depth: Option<usize> = None;
    let mut group_text = String::new();

    loop {
        match reader.read_event_into(&mut buf).context("read XML event")? {
            Event::Eof => break,
            Event::Start(start) => {
                if let Some(tracker) = &mut tracker {
                    tracker.open(&start, false);
                }
                if let Some(depth) = group_depth.as_mut() {
                    *depth += 1;
                } else if starts_text_group(start.name().as_ref(), text_group) {
                    group_depth = Some(1);
                    group_text.clear();
                }
            }
            Event::Empty(empty) => {
                if let Some(tracker) = &mut tracker {
                    tracker.open(&empty, true);
                }
            }
            Event::End(end) => {
                if let Some(tracker) = &mut tracker {
                    tracker.close(end.name().as_ref());
                }
                if let Some(depth) = group_depth {
                    if depth == 1 {
                        out.push_str(&group_text);
                        out.push('\n');
                        group_depth = None;
                        group_text.zeroize();
                    } else {
                        group_depth = Some(depth - 1);
                    }
                }
            }
            Event::Text(text) => {
                let mut decoded = decode_xml_text(&text)?;
                if let Some(tracker) = &mut tracker {
                    tracker.text(&decoded, out.len() + group_text.len());
                }
                if group_depth.is_some() {
                    group_text.push_str(&decoded);
                } else {
                    out.push_str(&decoded);
                    out.push('\n');
                }
                decoded.zeroize();
            }
            Event::GeneralRef(reference) => {
                if let Some(mut decoded) = mergeable_general_ref(&reference)? {
                    if let Some(tracker) = &mut tracker {
                        tracker.text(&decoded, out.len() + group_text.len());
                    }
                    if group_depth.is_some() {
                        group_text.push_str(&decoded);
                    } else {
                        out.push_str(&decoded);
                    }
                    decoded.zeroize();
                }
            }
            Event::CData(cdata) => {
                let mut decoded = cdata.as_ref().to_owned();
                if let Some(tracker) = &mut tracker {
                    tracker.text(&decoded, out.len() + group_text.len());
                }
                if group_depth.is_some() {
                    group_text.push_str(&decoded);
                } else {
                    out.push_str(&decoded);
                    out.push('\n');
                }
                decoded.zeroize();
            }
            _ => {}
        }
        buf.clear();
    }

    if !group_text.is_empty() {
        out.push_str(&group_text);
        out.push('\n');
        group_text.zeroize();
    }
    Ok((out, tracker.and_then(CellTracker::finish)))
}

fn push_text_item(
    items: &mut Vec<XmlItem>,
    original: String,
    is_cdata: bool,
    group_depth: Option<usize>,
    group_text_items: &mut Vec<usize>,
    context: &mut XmlMaskContext<'_>,
) -> Result<()> {
    let idx = items.len();
    items.push(XmlItem::Text {
        is_cdata,
        original,
        replacement: None,
    });

    if group_depth.is_some() {
        group_text_items.push(idx);
    } else {
        mask_text_items(items, &[idx], context)?;
    }
    Ok(())
}

fn mask_text_items(
    items: &mut [XmlItem],
    text_item_indices: &[usize],
    context: &mut XmlMaskContext<'_>,
) -> Result<()> {
    if text_item_indices.is_empty() {
        return Ok(());
    }

    let mut combined = String::new();
    let mut original_lengths = Vec::with_capacity(text_item_indices.len());
    for idx in text_item_indices {
        let XmlItem::Text { original, .. } = &items[*idx] else {
            continue;
        };
        original_lengths.push(original.chars().count());
        combined.push_str(original);
    }

    let mask_result = masker::mask_from_policy(&combined, context.policy, context.rel_label);
    combined.zeroize();
    let (mut masked, mut text_findings) = mask_result?;
    let replacements = split_masked_text(&masked, &original_lengths);
    masked.zeroize();

    for (idx, replacement) in text_item_indices.iter().zip(replacements) {
        if let XmlItem::Text {
            original,
            replacement: target,
            ..
        } = &mut items[*idx]
        {
            if replacement != *original {
                context.changed_items.insert(*idx);
            }
            original.zeroize();
            *target = Some(replacement);
        }
    }
    context.findings.append(&mut text_findings);
    Ok(())
}

fn split_masked_text(masked: &str, original_lengths: &[usize]) -> Vec<String> {
    let mut chars = masked.chars();
    let mut out = Vec::with_capacity(original_lengths.len());
    for (idx, len) in original_lengths.iter().enumerate() {
        if idx + 1 == original_lengths.len() {
            out.push(chars.by_ref().collect());
        } else {
            out.push(chars.by_ref().take(*len).collect());
        }
    }
    out
}

/// Parse an Office document exactly as `rewrite_ooxml_text_groups` would,
/// without writing anything, so a dry run reports structural problems early.
pub fn validate_ooxml_text_document(input: &Path, max_file_size_bytes: u64) -> Result<()> {
    process_ooxml_text_groups(
        input,
        None,
        max_file_size_bytes,
        |text| Ok(text.to_string()),
    )
}

/// Rewrite each OOXML text group (paragraph / shared string) by concatenating
/// runs, applying `transform`, and distributing the result back over the
/// original runs by character count so per-run formatting survives.
pub fn rewrite_ooxml_text_groups(
    input: &Path,
    output: &Path,
    max_file_size_bytes: u64,
    transform: impl FnMut(&str) -> Result<String>,
) -> Result<()> {
    process_ooxml_text_groups(input, Some(output), max_file_size_bytes, transform)
}

/// Shared walk for validating and rewriting: every entry is read under the
/// same limits and every text part goes through `transform`; only when
/// `output` is given are the results written to a sibling temp file that
/// atomically replaces the destination.
fn process_ooxml_text_groups(
    input: &Path,
    output: Option<&Path>,
    max_file_size_bytes: u64,
    mut transform: impl FnMut(&str) -> Result<String>,
) -> Result<()> {
    let mut format = OoxmlFormat::from_path(&input.to_string_lossy()).ok_or_else(|| {
        anyhow::anyhow!(
            "unsupported Office document for text rewrite: {}",
            input.display()
        )
    })?;
    if let Some(output) = output
        && paths_refer_to_same_target(input, output)?
    {
        bail!("--output must not be the same as input for Office document rewriting");
    }

    let input_file =
        File::open(input).with_context(|| format!("open input document {}", input.display()))?;
    let mut archive = ZipArchive::new(input_file)
        .with_context(|| format!("read {} zip container", format.label))?;
    if archive.by_name(format.required_entry).is_err() {
        bail!(
            "unsupported {}: missing {}",
            format.label,
            format.required_entry
        );
    }
    ensure_archive_entry_limit(archive.len())?;
    let limits = ooxml_read_limits(max_file_size_bytes);
    format.discover_text_parts(&mut archive, limits.entry_bytes)?;

    let mut writer = output.map(open_ooxml_output).transpose()?;
    let mut declared_total = 0u64;
    let mut actual_total = 0u64;

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .with_context(|| format!("read zip entry {idx}"))?;
        let name = zip_entry_name(&entry)?;
        let options = entry_options(&entry);

        declared_total = declared_total
            .checked_add(entry.size())
            .context("Office document expanded size overflow")?;
        if declared_total > limits.total_bytes {
            bail!(
                "Office document expanded size exceeds limit ({} bytes)",
                limits.total_bytes
            );
        }

        if entry.is_dir() {
            if let Some(writer) = writer.as_mut() {
                writer
                    .add_directory(&name, options)
                    .with_context(|| format!("write directory entry {name}"))?;
            }
            continue;
        }
        if let Some(writer) = writer.as_mut() {
            writer
                .start_file(&name, options)
                .with_context(|| format!("write zip entry {name}"))?;
        }

        if format.is_text_part(&name) {
            let remaining = limits.total_bytes.saturating_sub(actual_total);
            let mut bytes =
                read_entry_bounded(&mut entry, limits.entry_bytes.min(remaining), &name)?;
            let rewritten = rewrite_xml_text_groups(&bytes, format.text_group, &mut transform)
                .with_context(|| format!("rewrite XML entry {name}"))?;
            bytes.zeroize();
            if rewritten.len() as u64 > limits.entry_bytes {
                bail!("rewritten Office XML entry exceeds limit: {name}");
            }
            actual_total = actual_total
                .checked_add(rewritten.len() as u64)
                .context("Office document expanded size overflow")?;
            if actual_total > limits.total_bytes {
                bail!(
                    "rewritten Office document expanded size exceeds limit ({} bytes)",
                    limits.total_bytes
                );
            }
            if let Some(writer) = writer.as_mut() {
                writer
                    .write_all(&rewritten)
                    .with_context(|| format!("write rewritten XML entry {name}"))?;
            }
        } else if let Some(writer) = writer.as_mut() {
            copy_entry_bounded(
                &mut entry,
                writer,
                &mut actual_total,
                limits.total_bytes,
                &name,
            )?;
        } else {
            copy_entry_bounded(
                &mut entry,
                &mut std::io::sink(),
                &mut actual_total,
                limits.total_bytes,
                &name,
            )?;
        }
    }

    if let (Some(writer), Some(output)) = (writer, output) {
        let output_file = writer
            .finish()
            .with_context(|| format!("finish output {} zip container", format.label))?;
        output_file
            .as_file()
            .sync_all()
            .with_context(|| format!("sync output document {}", output.display()))?;
        persist_named_temp_file(output_file, output)?;
    }
    Ok(())
}

/// Sibling temp file for `output`, inheriting its permissions when it exists.
fn open_ooxml_output(output: &Path) -> Result<ZipWriter<NamedTempFile>> {
    let output_parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let output_file = NamedTempFile::new_in(output_parent)
        .with_context(|| format!("create temporary output in {}", output_parent.display()))?;
    if let Ok(metadata) = std::fs::metadata(output) {
        std::fs::set_permissions(output_file.path(), metadata.permissions())
            .with_context(|| format!("preserve output permissions for {}", output.display()))?;
    }
    Ok(ZipWriter::new(output_file))
}

fn rewrite_xml_text_groups(
    xml: &[u8],
    text_group: TextGroupKind,
    transform: &mut impl FnMut(&str) -> Result<String>,
) -> Result<Vec<u8>> {
    let mut reader = Reader::from_reader(Cursor::new(xml));
    reader.config_mut().trim_text(false);
    let mut buf = Vec::new();
    let mut items = Vec::new();
    let mut group_depth: Option<usize> = None;
    let mut group_text_items = Vec::new();

    loop {
        match reader.read_event_into(&mut buf).context("read XML event")? {
            Event::Eof => break,
            Event::Start(start) => {
                if let Some(depth) = group_depth.as_mut() {
                    *depth += 1;
                } else if starts_text_group(start.name().as_ref(), text_group) {
                    group_depth = Some(1);
                    group_text_items.clear();
                }
                items.push(XmlItem::Event(Event::Start(start.into_owned())));
            }
            Event::End(end) => {
                if let Some(depth) = group_depth {
                    if depth == 1 {
                        apply_group_transform(&mut items, &group_text_items, transform)?;
                        group_depth = None;
                        group_text_items.clear();
                    } else {
                        group_depth = Some(depth - 1);
                    }
                }
                items.push(XmlItem::Event(Event::End(end.into_owned())));
            }
            Event::Text(text) => {
                let decoded = decode_xml_text(&text)?;
                push_rewrite_text_item(
                    &mut items,
                    decoded,
                    false,
                    group_depth,
                    &mut group_text_items,
                    transform,
                    text_group,
                )?;
            }
            Event::GeneralRef(reference) => match mergeable_general_ref(&reference)? {
                Some(decoded) => push_rewrite_text_item(
                    &mut items,
                    decoded,
                    false,
                    group_depth,
                    &mut group_text_items,
                    transform,
                    text_group,
                )?,
                None => items.push(XmlItem::Event(Event::GeneralRef(reference.into_owned()))),
            },
            Event::CData(cdata) => {
                let decoded = cdata.as_ref().to_string();
                push_rewrite_text_item(
                    &mut items,
                    decoded,
                    true,
                    group_depth,
                    &mut group_text_items,
                    transform,
                    text_group,
                )?;
            }
            event => items.push(XmlItem::Event(event.into_owned())),
        }
        buf.clear();
    }

    if !group_text_items.is_empty() {
        apply_group_transform(&mut items, &group_text_items, transform)?;
    }

    let mut writer = Writer::new(Vec::with_capacity(xml.len()));
    for item in items {
        match item {
            XmlItem::Event(event) => writer.write_event(event).context("write XML event")?,
            XmlItem::Text {
                is_cdata,
                original,
                replacement,
            } => {
                let text = replacement.as_deref().unwrap_or(&original);
                if is_cdata {
                    writer
                        .write_event(Event::CData(BytesCData::new(text)))
                        .context("write rewritten XML CDATA")?;
                } else {
                    writer
                        .write_event(Event::Text(BytesText::new(text)))
                        .context("write rewritten XML text")?;
                }
            }
        }
    }

    Ok(writer.into_inner())
}

fn push_rewrite_text_item(
    items: &mut Vec<XmlItem>,
    original: String,
    is_cdata: bool,
    group_depth: Option<usize>,
    group_text_items: &mut Vec<usize>,
    transform: &mut impl FnMut(&str) -> Result<String>,
    text_group: TextGroupKind,
) -> Result<()> {
    let idx = items.len();
    items.push(XmlItem::Text {
        is_cdata,
        original,
        replacement: None,
    });
    if group_depth.is_some() {
        group_text_items.push(idx);
    } else if let XmlItem::Text {
        original,
        replacement,
        ..
    } = &mut items[idx]
        && !original.trim().is_empty()
        // In a worksheet, text outside <si>/<is> is a numeric <v> or a formula;
        // rewriting it would corrupt the cell, so only string groups are touched.
        && !matches!(text_group, TextGroupKind::Xlsx)
    {
        // Whitespace between elements never carries PII; skip the scan.
        let rewritten = transform(original)?;
        original.zeroize();
        *replacement = Some(rewritten);
    }
    Ok(())
}

fn apply_group_transform(
    items: &mut [XmlItem],
    text_item_indices: &[usize],
    transform: &mut impl FnMut(&str) -> Result<String>,
) -> Result<()> {
    if text_item_indices.is_empty() {
        return Ok(());
    }
    let mut combined = String::new();
    let mut original_lengths = Vec::with_capacity(text_item_indices.len());
    for idx in text_item_indices {
        if let XmlItem::Text { original, .. } = &items[*idx] {
            original_lengths.push(original.chars().count());
            combined.push_str(original);
        }
    }
    let mut rewritten = transform(&combined)?;
    if rewritten == combined {
        combined.zeroize();
        rewritten.zeroize();
        return Ok(());
    }
    combined.zeroize();
    // Same run-preserving split the masker uses; the last run absorbs any growth.
    let replacements = split_masked_text(&rewritten, &original_lengths);
    rewritten.zeroize();
    for (idx, text) in text_item_indices.iter().zip(replacements) {
        if let XmlItem::Text {
            original,
            replacement,
            ..
        } = &mut items[*idx]
        {
            original.zeroize();
            *replacement = Some(text);
        }
    }
    Ok(())
}

fn starts_text_group(name: &str, kind: TextGroupKind) -> bool {
    let local = local_name(name);
    match kind {
        TextGroupKind::Docx => local == "p",
        TextGroupKind::Xlsx => local == "si" || local == "is",
        TextGroupKind::Pptx => local == "p",
    }
}

pub(crate) fn local_name(name: &str) -> &str {
    name.split_once(':').map(|(_, local)| local).unwrap_or(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;
    use zip::ZipArchive;

    fn synthetic_openai_key(seed: char) -> String {
        format!("sk-proj-{seed}bcdefghijklmnopqrstuvwxyz0123456789")
    }

    #[test]
    fn unchanged_rewrite_preserves_separate_formatted_runs() {
        let xml = br#"<w:p><w:r><w:t>hello </w:t></w:r><w:r><w:rPr><w:b/></w:rPr><w:t>world</w:t></w:r></w:p>"#;
        let rewritten =
            rewrite_xml_text_groups(xml, TextGroupKind::Docx, &mut |text| Ok(text.to_string()))
                .unwrap();
        assert_eq!(rewritten, xml);
    }

    #[test]
    fn masks_docx_document_xml_to_output_file() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("report.docx");
        let output = dir.path().join("report.redacted.docx");
        let secret = synthetic_openai_key('a');
        create_minimal_docx(&input, &format!("hello {secret}")).unwrap();

        let policy = Policy::default();
        let result = mask_docx(&input, &output, &policy).unwrap();

        assert!(!result.findings.is_empty());
        let body = read_docx_document_xml(&output).unwrap();
        assert!(body.contains("[REDACTED]"), "{body}");
        assert!(!body.contains(&secret), "{body}");

        let original = read_docx_document_xml(&input).unwrap();
        assert!(original.contains(&secret), "{original}");
    }

    #[test]
    fn entity_references_stay_part_of_the_group_text() {
        // A `Name <addr>` paragraph stores the brackets as `&lt;` / `&gt;`.
        let addr = ["ada", "@", "example.com"].concat();
        let xml = format!(
            r#"<w:p><w:r><w:t>R&amp;D &lt;</w:t></w:r><w:r><w:t>{addr}</w:t></w:r><w:r><w:t>&gt;</w:t></w:r></w:p>"#
        );
        let mut seen = Vec::new();
        let rewritten = rewrite_xml_text_groups(xml.as_bytes(), TextGroupKind::Docx, &mut |text| {
            seen.push(text.to_string());
            Ok(text.replace(&addr, "TOKEN"))
        })
        .unwrap();
        assert_eq!(seen, vec![format!("R&D <{addr}>")]);
        let out = String::from_utf8(rewritten).unwrap();
        // Runs keep their boundaries by original character count.
        assert!(out.contains("<w:t>R&amp;D &lt;</w:t>"), "{out}");
        assert!(out.contains("<w:t>TOKEN&gt;</w:t>"), "{out}");
        assert!(!out.contains(&addr), "{out}");
        let mut extracted = String::new();
        let mut reader = Reader::from_str(&xml);
        loop {
            match reader.read_event().unwrap() {
                Event::Eof => break,
                Event::Text(text) => extracted.push_str(&decode_xml_text(&text).unwrap()),
                Event::GeneralRef(reference) => {
                    extracted.push_str(&decode_general_ref(&reference).unwrap().unwrap())
                }
                _ => {}
            }
        }
        assert_eq!(extracted, format!("R&D <{addr}>"));
        assert_eq!(decode_general_ref(&BytesRef::new("bogus")).unwrap(), None);
        assert!(decode_general_ref(&BytesRef::new("#xZZ")).is_err());
        // Unknown entities and control-character references round-trip untouched.
        let odd = br#"<w:p><w:r><w:t>a&nbsp;b&#xD;c</w:t></w:r></w:p>"#;
        let rewritten =
            rewrite_xml_text_groups(
                odd,
                TextGroupKind::Docx,
                &mut |text| Ok(text.to_uppercase()),
            )
            .unwrap();
        let out = String::from_utf8(rewritten).unwrap();
        assert!(out.contains("A&nbsp;B&#xD;C"), "{out}");
    }

    #[test]
    fn rewrite_handles_cdata_and_text_outside_groups() {
        let xml = br#"<w:document><w:t>loose</w:t><w:p><w:r><w:t><![CDATA[a]]></w:t></w:r><w:r><w:t>b</w:t></w:r></w:p></w:document>"#;
        let rewritten =
            rewrite_xml_text_groups(
                xml,
                TextGroupKind::Docx,
                &mut |text| Ok(text.to_uppercase()),
            )
            .unwrap();
        let out = String::from_utf8(rewritten).unwrap();
        assert!(out.contains("LOOSE"), "{out}");
        assert!(
            out.contains("<![CDATA[A]]>") && out.contains("<w:t>B</w:t>"),
            "{out}"
        );
    }

    #[test]
    fn rewrite_leaves_worksheet_values_and_formulas_alone() {
        let xml = br#"<worksheet><sheetData><row><c r="A1"><f>LEN(B1)</f><v>0901</v></c><c r="B1" t="inlineStr"><is><t>0901</t></is></c></row></sheetData></worksheet>"#;
        let rewritten = rewrite_xml_text_groups(xml, TextGroupKind::Xlsx, &mut |text| {
            Ok(text.replace("0901", "X"))
        })
        .unwrap();
        let out = String::from_utf8(rewritten).unwrap();
        assert!(out.contains("<f>LEN(B1)</f><v>0901</v>"), "{out}");
        assert!(out.contains("<t>X</t>"), "{out}");
    }

    #[test]
    fn rewrite_ooxml_rejects_unsupported_and_same_path_targets() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("note.docx");
        create_minimal_docx(&input, "hello").unwrap();
        let err =
            rewrite_ooxml_text_groups(&input, &input, 1024, |t| Ok(t.to_string())).unwrap_err();
        assert!(err.to_string().contains("same"), "{err}");
        let txt = dir.path().join("note.txt");
        std::fs::write(&txt, "x").unwrap();
        assert!(
            rewrite_ooxml_text_groups(&txt, &dir.path().join("o.txt"), 1024, |t| Ok(t.to_string()))
                .is_err()
        );
        let missing_part = dir.path().join("empty.docx");
        let mut zip = ZipWriter::new(File::create(&missing_part).unwrap());
        zip.start_file("[Content_Types].xml", deflated_zip_options())
            .unwrap();
        zip.write_all(b"<Types/>").unwrap();
        zip.finish().unwrap();
        assert!(
            rewrite_ooxml_text_groups(&missing_part, &dir.path().join("o.docx"), 1024, |t| Ok(
                t.to_string()
            ))
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn rewrite_ooxml_preserves_existing_output_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let input = dir.path().join("note.docx");
        let output = dir.path().join("out.docx");
        create_minimal_docx(&input, "hello").unwrap();
        std::fs::write(&output, "old").unwrap();
        std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o600)).unwrap();
        rewrite_ooxml_text_groups(&input, &output, 1024 * 1024, |t| Ok(t.to_string())).unwrap();
        let mode = std::fs::metadata(&output).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn rewrite_ooxml_writes_longer_text_to_first_run() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("note.docx");
        let output = dir.path().join("note.out.docx");
        create_minimal_docx(&input, "hello").unwrap();
        rewrite_ooxml_text_groups(&input, &output, 1024 * 1024, |text| {
            Ok(text.replace("hello", "hello-token-longer-than-source"))
        })
        .unwrap();
        let body = read_docx_document_xml(&output).unwrap();
        assert!(body.contains("hello-token-longer-than-source"), "{body}");
        assert!(!body.contains(">hello<"), "{body}");
    }

    #[test]
    fn masks_docx_secret_split_across_text_nodes() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("report.docx");
        let output = dir.path().join("report.redacted.docx");
        let secret = synthetic_openai_key('a');
        let (left, right) = secret.split_at(9);
        create_minimal_docx(&input, &format!("{left}</w:t></w:r><w:r><w:t>{right}")).unwrap();

        let policy = Policy::default();
        let result = mask_docx(&input, &output, &policy).unwrap();

        assert!(!result.findings.is_empty());
        let body = read_docx_document_xml(&output).unwrap();
        let text = xml_text_content(&body).unwrap();
        assert!(text.contains("[REDACTED]"), "{text}");
        assert!(!text.contains(&secret), "{text}");
    }

    #[test]
    fn rejects_same_input_and_output_before_writing() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("report.docx");
        let secret = synthetic_openai_key('a');
        create_minimal_docx(&input, &secret).unwrap();

        let policy = Policy::default();
        let err = mask_docx(&input, &dir.path().join("./report.docx"), &policy).unwrap_err();

        assert!(
            err.to_string()
                .contains("--output must not be the same as input"),
            "{err:?}"
        );
        let original = read_docx_document_xml(&input).unwrap();
        assert!(original.contains(&secret), "{original}");
    }

    #[test]
    fn masks_xlsx_shared_strings_and_inline_strings() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("workbook.xlsx");
        let output = dir.path().join("workbook.redacted.xlsx");
        let shared_secret = synthetic_openai_key('a');
        let inline_secret = synthetic_openai_key('b');
        create_minimal_xlsx(&input, &shared_secret, &inline_secret).unwrap();

        let policy = Policy::default();
        let result = mask_xlsx(&input, &output, &policy).unwrap();

        assert!(result.findings.len() >= 2, "{:?}", result.findings);
        let shared = read_zip_entry(&output, "xl/sharedStrings.xml").unwrap();
        let sheet = read_zip_entry(&output, "xl/worksheets/sheet1.xml").unwrap();
        assert!(shared.contains("[REDACTED]"), "{shared}");
        assert!(sheet.contains("[REDACTED]"), "{sheet}");
        assert!(!shared.contains(&shared_secret), "{shared}");
        assert!(!sheet.contains(&inline_secret), "{sheet}");
    }

    #[test]
    fn xlsx_worksheets_are_found_through_workbook_relationships() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("custom.xlsx");
        let output = dir.path().join("custom.out.xlsx");
        let secret = synthetic_openai_key('c');
        let part = "xl/custom/active.xml";
        let file = File::create(&input).unwrap();
        let mut zip = ZipWriter::new(file);
        for (name, body) in [
            (
                "xl/workbook.xml",
                r#"<workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Active" sheetId="1" r:id="rId7"/></sheets></workbook>"#.to_string(),
            ),
            (
                "xl/_rels/workbook.xml.rels",
                r#"<Relationships><Relationship Id="rId7" Target="custom/active.xml"/></Relationships>"#.to_string(),
            ),
            (
                part,
                format!(
                    r#"<worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>{secret}</t></is></c></row></sheetData></worksheet>"#
                ),
            ),
        ] {
            zip.start_file(name, deflated_zip_options()).unwrap();
            zip.write_all(body.as_bytes()).unwrap();
        }
        zip.finish().unwrap();

        // The scanner (and so `--check-remaining`) reads the sheet text.
        let bytes = std::fs::read(&input).unwrap();
        let entries = extract_ooxml_text_entries("custom.xlsx", &bytes, 1024 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].entry_path, part);
        assert!(entries[0].text.contains(&secret));

        // Restore and Office text mode rewrite it.
        let mut seen = Vec::new();
        rewrite_ooxml_text_groups(&input, &output, 1024 * 1024, |text| {
            seen.push(text.to_string());
            Ok("restored".to_string())
        })
        .unwrap();
        assert_eq!(seen, vec![secret.clone()]);
        let sheet = read_zip_entry(&output, part).unwrap();
        assert!(
            sheet.contains("restored") && !sheet.contains(&secret),
            "{sheet}"
        );

        // Masking finds the same part.
        let masked = dir.path().join("custom.masked.xlsx");
        let result = mask_xlsx(&input, &masked, &Policy::default()).unwrap();
        assert!(!result.findings.is_empty());
        assert!(!read_zip_entry(&masked, part).unwrap().contains(&secret));
    }

    #[test]
    fn masks_xlsx_secret_split_across_rich_text_nodes() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("workbook.xlsx");
        let output = dir.path().join("workbook.redacted.xlsx");
        let shared_secret = synthetic_openai_key('a');
        let inline_secret = synthetic_openai_key('b');
        let (shared_left, shared_right) = shared_secret.split_at(9);
        let (inline_left, inline_right) = inline_secret.split_at(9);
        create_minimal_xlsx(
            &input,
            &format!("{shared_left}</t><r><t>{shared_right}</t></r><t>"),
            &format!("{inline_left}</t><r><t>{inline_right}</t></r><t>"),
        )
        .unwrap();

        let policy = Policy::default();
        let result = mask_xlsx(&input, &output, &policy).unwrap();

        assert!(result.findings.len() >= 2, "{:?}", result.findings);
        let shared =
            xml_text_content(&read_zip_entry(&output, "xl/sharedStrings.xml").unwrap()).unwrap();
        let sheet = xml_text_content(&read_zip_entry(&output, "xl/worksheets/sheet1.xml").unwrap())
            .unwrap();
        assert!(shared.contains("[REDACTED]"), "{shared}");
        assert!(sheet.contains("[REDACTED]"), "{sheet}");
        assert!(!shared.contains(&shared_secret), "{shared}");
        assert!(!sheet.contains(&inline_secret), "{sheet}");
    }

    #[test]
    fn masks_pptx_slide_text() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("slides.pptx");
        let output = dir.path().join("slides.redacted.pptx");
        let secret = synthetic_openai_key('a');
        create_minimal_pptx(&input, &secret).unwrap();

        let policy = Policy::default();
        let result = mask_pptx(&input, &output, &policy).unwrap();

        assert!(!result.findings.is_empty());
        let slide = read_zip_entry(&output, "ppt/slides/slide1.xml").unwrap();
        assert!(slide.contains("[REDACTED]"), "{slide}");
        assert!(!slide.contains(&secret), "{slide}");
    }

    #[test]
    fn masks_pptx_secret_split_across_text_nodes() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("slides.pptx");
        let output = dir.path().join("slides.redacted.pptx");
        let secret = synthetic_openai_key('a');
        let (left, right) = secret.split_at(9);
        create_minimal_pptx(&input, &format!("{left}</a:t></a:r><a:r><a:t>{right}")).unwrap();

        let policy = Policy::default();
        let result = mask_pptx(&input, &output, &policy).unwrap();

        assert!(!result.findings.is_empty());
        let slide = read_zip_entry(&output, "ppt/slides/slide1.xml").unwrap();
        let text = xml_text_content(&slide).unwrap();
        assert!(text.contains("[REDACTED]"), "{text}");
        assert!(!text.contains(&secret), "{text}");
    }

    fn deflated_zip_options() -> SimpleFileOptions {
        SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated)
    }

    fn create_minimal_docx(path: &Path, text: &str) -> Result<()> {
        let file = File::create(path)?;
        let mut zip = ZipWriter::new(file);

        zip.start_file("[Content_Types].xml", deflated_zip_options())?;
        zip.write_all(
            br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#,
        )?;

        zip.start_file("word/document.xml", deflated_zip_options())?;
        write!(
            zip,
            r#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>"#
        )?;
        zip.finish()?;
        Ok(())
    }

    fn create_minimal_xlsx(path: &Path, shared_text: &str, inline_text: &str) -> Result<()> {
        let file = File::create(path)?;
        let mut zip = ZipWriter::new(file);

        zip.start_file("[Content_Types].xml", deflated_zip_options())?;
        zip.write_all(br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>"#)?;

        zip.start_file("xl/workbook.xml", deflated_zip_options())?;
        zip.write_all(br#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets></workbook>"#)?;

        zip.start_file("xl/sharedStrings.xml", deflated_zip_options())?;
        write!(
            zip,
            r#"<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>{shared_text}</t></si></sst>"#
        )?;

        zip.start_file("xl/worksheets/sheet1.xml", deflated_zip_options())?;
        write!(
            zip,
            r#"<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>{inline_text}</t></is></c></row></sheetData></worksheet>"#
        )?;
        zip.finish()?;
        Ok(())
    }

    fn create_minimal_pptx(path: &Path, text: &str) -> Result<()> {
        let file = File::create(path)?;
        let mut zip = ZipWriter::new(file);

        zip.start_file("[Content_Types].xml", deflated_zip_options())?;
        zip.write_all(br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>"#)?;

        zip.start_file("ppt/presentation.xml", deflated_zip_options())?;
        zip.write_all(br#"<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:sldIdLst/></p:presentation>"#)?;

        zip.start_file("ppt/slides/slide1.xml", deflated_zip_options())?;
        write!(
            zip,
            r#"<?xml version="1.0" encoding="UTF-8"?><p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#
        )?;
        zip.finish()?;
        Ok(())
    }

    fn read_docx_document_xml(path: &Path) -> Result<String> {
        read_zip_entry(path, "word/document.xml")
    }

    fn read_zip_entry(path: &Path, name: &str) -> Result<String> {
        let file = File::open(path)?;
        let mut zip = ZipArchive::new(file)?;
        let mut entry = zip.by_name(name)?;
        let mut body = String::new();
        entry.read_to_string(&mut body)?;
        Ok(body)
    }

    fn xml_text_content(xml: &str) -> Result<String> {
        let mut reader = Reader::from_str(xml);
        reader.config_mut().trim_text(false);
        let mut buf = Vec::new();
        let mut out = String::new();

        loop {
            match reader.read_event_into(&mut buf)? {
                Event::Eof => break,
                Event::Text(text) => out.push_str(&decode_xml_text(&text)?),
                Event::CData(cdata) => out.push_str(cdata.as_ref()),
                _ => {}
            }
            buf.clear();
        }

        Ok(out)
    }

    #[test]
    fn rejects_invalid_zip_archive() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("broken.docx");
        std::fs::write(&input, b"not-a-zip").unwrap();
        let output = dir.path().join("out.docx");
        let policy = Policy::default();
        let err = mask_docx(&input, &output, &policy).unwrap_err();
        assert!(
            err.to_string().contains("zip") || err.to_string().contains("archive"),
            "{err}"
        );
    }

    #[test]
    fn rejects_docx_missing_required_entry() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("empty.docx");
        let output = dir.path().join("out.docx");
        {
            let file = File::create(&input).unwrap();
            let mut zip = ZipWriter::new(file);
            zip.start_file("[Content_Types].xml", deflated_zip_options())
                .unwrap();
            zip.write_all(b"<Types/>").unwrap();
            zip.finish().unwrap();
        }
        let policy = Policy::default();
        let err = mask_docx(&input, &output, &policy).unwrap_err();
        assert!(err.to_string().contains("word/document.xml"), "{err}");
    }

    #[test]
    fn bounded_entry_read_rejects_expansion_past_limit() {
        let mut input = Cursor::new(b"12345");

        let err = read_entry_bounded(&mut input, 4, "word/document.xml").unwrap_err();

        assert!(err.to_string().contains("expanded size limit"), "{err}");
    }

    #[test]
    fn failed_mask_preserves_existing_output() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("invalid.docx");
        let output = dir.path().join("existing.docx");
        {
            let file = File::create(&input).unwrap();
            let mut zip = ZipWriter::new(file);
            zip.start_file("word/document.xml", deflated_zip_options())
                .unwrap();
            zip.write_all(b"<w:document><w:t>\xff</w:t></w:document>")
                .unwrap();
            zip.finish().unwrap();
        }
        std::fs::write(&output, b"existing-output").unwrap();

        let err = mask_docx(&input, &output, &Policy::default()).unwrap_err();

        assert!(err.to_string().contains("mask XML entry"), "{err}");
        assert_eq!(std::fs::read(&output).unwrap(), b"existing-output");
    }

    /// Sixteen-digit Luhn-valid test number assembled at runtime.
    fn synthetic_card_number() -> String {
        format!("4{}", "1".repeat(15))
    }

    fn assert_well_formed_xml(xml: &str) {
        let mut reader = Reader::from_str(xml);
        let mut depth = 0usize;
        loop {
            match reader.read_event().expect("well-formed XML") {
                Event::Eof => break,
                Event::Start(_) => depth += 1,
                Event::End(_) => depth -= 1,
                _ => {}
            }
        }
        assert_eq!(depth, 0, "{xml}");
    }

    #[test]
    fn mask_converts_numeric_and_formula_cells_to_inline_strings() {
        let card = synthetic_card_number();
        let key = synthetic_openai_key('c');
        let xml = format!(
            r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" s="3"><v>{card}</v></c><c r="B1" t="str"><f>CONCATENATE("{key}",C1)</f><v>ok</v></c><c r="C1" t="s"><v>0</v></c><c r="D1"><f>SUM(E1:E2)</f><v>42</v></c></row></sheetData></worksheet>"#
        );
        let policy = Policy::default();
        let (masked, findings) =
            mask_xml_text(xml.as_bytes(), &policy, "book.xlsx", TextGroupKind::Xlsx).unwrap();
        let out = String::from_utf8(masked).unwrap();

        assert!(findings.len() >= 2, "{findings:?}");
        assert!(!out.contains(&card), "{out}");
        assert!(!out.contains(&key), "{out}");
        assert_well_formed_xml(&out);
        // A placeholder is neither a number nor a formula.
        assert!(!out.contains("<v>[REDACTED]"), "{out}");
        assert!(!out.contains("<f>CONCATENATE"), "{out}");
        assert!(
            out.contains(r#"<c r="A1" s="3" t="inlineStr"><is><t>[REDACTED]</t></is></c>"#),
            "{out}"
        );
        // A masked formula becomes a string-literal formula with a string value.
        assert!(out.contains(r#"<c r="B1" t="str"><f>&quot;"#), "{out}");
        assert!(out.contains("&quot;</f><v>CONCATENATE("), "{out}");
        // Untouched cells keep their value, type and formula.
        assert!(out.contains(r#"<c r="C1" t="s"><v>0</v></c>"#), "{out}");
        assert!(
            out.contains(r#"<c r="D1"><f>SUM(E1:E2)</f><v>42</v></c>"#),
            "{out}"
        );
    }

    #[test]
    fn masked_xlsx_with_numeric_cell_stays_readable() {
        let dir = tempdir().unwrap();
        let input = dir.path().join("workbook.xlsx");
        let output = dir.path().join("workbook.redacted.xlsx");
        let card = synthetic_card_number();
        create_minimal_xlsx(
            &input,
            "shared",
            &format!(r#"plain</t></is></c><c r="B1"><v>{card}</v></c><c r="C1" t="inlineStr"><is><t>tail"#),
        )
        .unwrap();

        let result = mask_xlsx(&input, &output, &Policy::default()).unwrap();

        assert!(!result.findings.is_empty());
        let sheet = read_zip_entry(&output, "xl/worksheets/sheet1.xml").unwrap();
        assert!(!sheet.contains(&card), "{sheet}");
        assert!(
            sheet.contains(r#"<c r="B1" t="inlineStr"><is><t>[REDACTED]</t></is></c>"#),
            "{sheet}"
        );
        let bytes = std::fs::read(&output).unwrap();
        let entries = extract_ooxml_text_entries("workbook.redacted.xlsx", &bytes, u64::MAX);
        assert!(entries.is_ok(), "{:?}", entries.err());
    }
}
