use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::types::Error;

const MAX_DB_VALUE_BYTES: usize = 1_048_576;
const MAX_IDENT_LEN: usize = 64;

/// Access mode for a per-slug JSON collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectionMode {
    /// Owner or admin only for reads and writes.
    #[default]
    Private,
    /// Anyone who passes artifact visibility may read; only owner or admin may write.
    PublicRead,
    /// Anyone who passes artifact visibility may read, write, and delete.
    PublicWrite,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawDbPolicy {
    collections: BTreeMap<String, CollectionMode>,
    max_rows: Option<u64>,
}

#[derive(Debug, Default)]
pub(crate) struct DbPolicy {
    collections: BTreeMap<String, CollectionMode>,
    pub(crate) max_rows: Option<usize>,
}

impl DbPolicy {
    pub(crate) fn mode_for(&self, collection: &str) -> CollectionMode {
        self.collections
            .get(collection)
            .copied()
            .unwrap_or(CollectionMode::Private)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CollectionItem {
    pub key: String,
    pub value: JsonValue,
}

pub fn validate_identifier(label: &str, value: &str) -> Result<(), Error> {
    if value.is_empty() || value.len() > MAX_IDENT_LEN {
        return Err(Error::InvalidInput(format!(
            "{label} length must be between 1 and {MAX_IDENT_LEN} characters"
        )));
    }
    if value == "." || value == ".." || value.contains("..") {
        return Err(Error::InvalidInput(format!(
            "{label} must not contain '..'"
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidInput(format!(
            "{label} must contain only ASCII letters, digits, '-', '_', or '.'"
        )));
    }
    Ok(())
}

pub(crate) fn parse_db_policy(policy: &JsonValue) -> Result<DbPolicy, Error> {
    let raw: RawDbPolicy = serde_json::from_value(policy.clone())
        .map_err(|err| Error::InvalidInput(format!("invalid db grant policy: {err}")))?;
    for name in raw.collections.keys() {
        validate_identifier("collection", name)?;
    }
    let max_rows =
        match raw.max_rows {
            None => None,
            Some(0) => {
                return Err(Error::InvalidInput(
                    "db max_rows must be at least 1".to_string(),
                ));
            }
            Some(n) => Some(usize::try_from(n).map_err(|_| {
                Error::InvalidInput("db max_rows exceeds platform limit".to_string())
            })?),
        };
    Ok(DbPolicy {
        collections: raw.collections,
        max_rows,
    })
}

pub(crate) fn composite_key(collection: &str, key: &str) -> Result<String, Error> {
    validate_identifier("collection", collection)?;
    validate_identifier("key", key)?;
    Ok(format!("{collection}/{key}"))
}

pub(crate) fn validate_value_size(value: &JsonValue) -> Result<(), Error> {
    let serialized = serde_json::to_vec(value)
        .map_err(|err| Error::InvalidInput(format!("failed to serialize value: {err}")))?;
    if serialized.len() > MAX_DB_VALUE_BYTES {
        return Err(Error::PayloadTooLarge {
            size: u64::try_from(serialized.len()).unwrap_or(u64::MAX),
            max: u64::try_from(MAX_DB_VALUE_BYTES).unwrap_or(1_048_576),
        });
    }
    Ok(())
}
