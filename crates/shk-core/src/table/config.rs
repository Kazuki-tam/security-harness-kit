//! The `[table]` settings of `shk.toml`.
//!
//! The policy keeps them as raw TOML, so a mistake cannot stop an ordinary
//! scan or an AI hook. They are interpreted here, for `--table` only.

use std::collections::HashMap;

use thiserror::Error;

use super::classify::{ColumnCategory, normalize_name};

pub const DEFAULT_MAX_FILE_SIZE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_FILE_SIZE_CAP_BYTES: u64 = 128 * 1024 * 1024;

/// A mistake in `[table]` that cannot be worked around.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("{0}")]
pub struct TableConfigError(String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableConfig {
    /// Size limit of CSV, TSV and Excel files with `--table`.
    pub max_file_size_bytes: u64,
    /// Categories by normalized column name.
    pub(crate) columns: HashMap<String, ColumnCategory>,
    /// Keys that are not known and are ignored.
    pub unknown_keys: Vec<String>,
}

impl TableConfig {
    pub fn from_raw(raw: Option<&toml::Value>) -> Result<Self, TableConfigError> {
        let mut config = Self {
            max_file_size_bytes: DEFAULT_MAX_FILE_SIZE_BYTES,
            columns: HashMap::new(),
            unknown_keys: Vec::new(),
        };
        let Some(raw) = raw else { return Ok(config) };
        let error = |message: String| Err(TableConfigError(message));
        let Some(table) = raw.as_table() else {
            return error("`table` in shk.toml must be a table".into());
        };
        for (key, value) in table {
            match key.as_str() {
                "max_file_size_bytes" => {
                    let size = value.as_integer().and_then(|size| u64::try_from(size).ok());
                    let Some(size) = size.filter(|s| (1..=MAX_FILE_SIZE_CAP_BYTES).contains(s))
                    else {
                        return error(format!(
                            "[table].max_file_size_bytes in shk.toml must be an integer from 1 to {MAX_FILE_SIZE_CAP_BYTES}"
                        ));
                    };
                    config.max_file_size_bytes = size;
                }
                "columns" => {
                    let Some(columns) = value.as_table() else {
                        return error("[table.columns] in shk.toml must be a table".into());
                    };
                    config.read_columns(columns)?;
                }
                _ => config.unknown_keys.push(key.clone()),
            }
        }
        Ok(config)
    }

    /// Errors do not repeat column names, which can hold customer names.
    fn read_columns(
        &mut self,
        columns: &toml::map::Map<String, toml::Value>,
    ) -> Result<(), TableConfigError> {
        for (name, value) in columns {
            let Some(category) = value.as_str().and_then(ColumnCategory::from_id) else {
                let ids: Vec<_> = ColumnCategory::ALL.iter().map(|c| c.id()).collect();
                return Err(TableConfigError(format!(
                    "a value in [table.columns] in shk.toml is not a known category; use one of {}",
                    ids.join(", ")
                )));
            };
            let name = normalize_name(name);
            if name.is_empty() {
                return Err(TableConfigError(
                    "[table.columns] in shk.toml has an empty column name".into(),
                ));
            }
            if self.columns.insert(name, category).is_some() {
                return Err(TableConfigError(
                    "[table.columns] in shk.toml names a column twice (letter case, width, spaces, `_` and `-` are ignored)".into(),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(text: &str) -> Result<TableConfig, TableConfigError> {
        let value: toml::Value = toml::from_str(text).unwrap();
        TableConfig::from_raw(value.get("table"))
    }

    #[test]
    fn reads_limits_and_columns() {
        let default = config("").unwrap();
        assert_eq!(default.max_file_size_bytes, 16_777_216);
        let config = config(
            "[table]\nmax_file_size_bytes = 5\nfuture = 1\n[table.columns]\n\"得意先\" = \"confidential.customer_name\"\n\"Login PW\" = \"secret.credential_column\"\n",
        )
        .unwrap();
        assert_eq!(config.max_file_size_bytes, 5);
        assert_eq!(config.unknown_keys, ["future"]);
        assert_eq!(config.columns["得意先"], ColumnCategory::CustomerName);
        assert_eq!(config.columns["loginpw"], ColumnCategory::Credential);
    }

    #[test]
    fn mistakes_are_errors_without_column_names() {
        for text in [
            "table = 1",
            "[table]\nmax_file_size_bytes = 0",
            "[table]\nmax_file_size_bytes = 134217729",
            "[table]\nmax_file_size_bytes = \"1\"",
            "[table]\ncolumns = 1",
            "[table.columns]\n\"見本商事\" = \"customer\"",
            "[table.columns]\n\"見本商事\" = 1",
            "[table.columns]\n\"_\" = \"free_text\"",
            "[table.columns]\n\"見本 商事\" = \"free_text\"\n\"見本商事\" = \"free_text\"",
        ] {
            let error = config(text).unwrap_err().to_string();
            assert!(!error.contains("見本"), "{error}");
        }
    }
}
