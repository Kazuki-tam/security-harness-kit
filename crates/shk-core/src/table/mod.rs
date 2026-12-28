//! Shared handling of tables: delimited text (CSV / TSV) and workbooks.

pub mod analyze;
pub mod classify;
pub mod config;
pub mod decode;
pub mod index;
pub mod location;
pub mod reader;
pub(crate) mod workbook;
pub(crate) mod xlsx;
