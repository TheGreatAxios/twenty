use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::Value as JsonValue;
use twenty_core::{
    Artifact, Clock, Domain, DomainBinding, DomainStatus, DomainStore, Email, Error, KvStore,
    KvWriteOutcome, MemberRecord, MemberStore, MetaStore, Slug, SystemClock, Visibility,
};

const SQLITE_SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS docs (
    slug TEXT PRIMARY KEY,
    content_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    visibility_json TEXT NOT NULL,
    owner TEXT NOT NULL,
    grants_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_docs_owner ON docs(owner, slug);

CREATE TABLE IF NOT EXISTS members (
    email TEXT PRIMARY KEY,
    role TEXT NOT NULL DEFAULT 'member',
    scopes_json TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS kv_rows (
    slug TEXT NOT NULL,
    key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (slug, key)
);

CREATE TABLE IF NOT EXISTS domains (
    domain TEXT PRIMARY KEY,
    slug TEXT NOT NULL,
    owner TEXT NOT NULL,
    state_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_domains_slug ON domains (slug);
";

/// Shared SQLite store backing [`MetaStore`], member allowlists, and `twenty.db` KV rows.
#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStore").finish_non_exhaustive()
    }
}

impl SqliteStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        let conn = Connection::open(path)
            .map_err(|err| Error::Storage(format!("failed to open sqlite database: {err}")))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000; PRAGMA synchronous = NORMAL; PRAGMA temp_store = MEMORY; PRAGMA cache_size = -16000;",
        )
        .map_err(|err| Error::Storage(format!("failed to configure sqlite pragmas: {err}")))?;
        Self::from_connection(conn)
    }

    pub fn open_in_memory() -> Result<Self, Error> {
        let conn = Connection::open_in_memory().map_err(|err| {
            Error::Storage(format!("failed to open in-memory sqlite database: {err}"))
        })?;
        Self::from_connection(conn)
    }

    fn from_connection(conn: Connection) -> Result<Self, Error> {
        conn.execute_batch(SQLITE_SCHEMA)
            .map_err(|err| Error::Storage(format!("failed to apply sqlite schema: {err}")))?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>, Error> {
        self.conn
            .lock()
            .map_err(|_| Error::Storage("sqlite connection mutex poisoned".to_string()))
    }

    async fn run_blocking<F, T>(&self, label: &'static str, f: F) -> Result<T, Error>
    where
        F: FnOnce(Self) -> Result<T, Error> + Send + 'static,
        T: Send + 'static,
    {
        let store = self.clone();
        tokio::task::spawn_blocking(move || f(store))
            .await
            .map_err(|err| Error::Storage(format!("sqlite {label} task failed: {err}")))?
    }

    fn add_member_sync(
        &self,
        email: &Email,
        role: &str,
        scopes: &[String],
        now_unix: i64,
    ) -> Result<(), Error> {
        let role_trimmed = role.trim();
        if role_trimmed.is_empty() {
            return Err(Error::InvalidInput(
                "member role must not be empty".to_string(),
            ));
        }
        let scopes_json = serde_json::to_string(scopes)
            .map_err(|err| Error::Storage(format!("failed to serialize member scopes: {err}")))?;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO members (email, role, scopes_json, created_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(email) DO UPDATE SET role = excluded.role, scopes_json = excluded.scopes_json",
            params![email.as_str(), role_trimmed, scopes_json, now_unix],
        )
        .map_err(|err| Error::Storage(format!("failed to upsert member: {err}")))?;
        Ok(())
    }

    fn remove_member_sync(&self, email: &Email) -> Result<bool, Error> {
        let conn = self.lock_conn()?;
        let affected = conn
            .execute(
                "DELETE FROM members WHERE email = ?1",
                params![email.as_str()],
            )
            .map_err(|err| Error::Storage(format!("failed to delete member: {err}")))?;
        Ok(affected > 0)
    }

    fn is_member_sync(&self, email: &Email) -> Result<bool, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached("SELECT 1 FROM members WHERE email = ?1")
            .map_err(|err| Error::Storage(format!("failed to prepare member query: {err}")))?;
        let found: Option<i64> = stmt
            .query_row(params![email.as_str()], |row| row.get(0))
            .optional()
            .map_err(|err| Error::Storage(format!("failed to query member: {err}")))?;
        Ok(found.is_some())
    }

    fn list_members_sync(&self) -> Result<Vec<MemberRecord>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT email, role, scopes_json, created_at FROM members ORDER BY email ASC",
            )
            .map_err(|err| Error::Storage(format!("failed to prepare member list query: {err}")))?;
        let rows = stmt
            .query([])
            .map_err(|err| Error::Storage(format!("failed to list members: {err}")))?;
        collect_rows(rows, "member", decode_member_row)
    }

    fn kv_get_sync(&self, slug: &str, key: &str) -> Result<Option<JsonValue>, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached("SELECT value_json FROM kv_rows WHERE slug = ?1 AND key = ?2")
            .map_err(|err| Error::Storage(format!("failed to prepare kv lookup: {err}")))?;
        let raw: Option<String> = stmt
            .query_row(params![slug, key], |row| row.get(0))
            .optional()
            .map_err(|err| Error::Storage(format!("failed to read kv row: {err}")))?;
        match raw {
            Some(text) => serde_json::from_str(&text)
                .map(Some)
                .map_err(|err| Error::Storage(format!("failed to decode kv value: {err}"))),
            None => Ok(None),
        }
    }

    fn kv_set_sync(
        &self,
        slug: &str,
        key: &str,
        value: &JsonValue,
        now_unix: i64,
    ) -> Result<(), Error> {
        let encoded = serde_json::to_string(value)
            .map_err(|err| Error::Storage(format!("failed to encode kv value: {err}")))?;
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "INSERT INTO kv_rows (slug, key, value_json, updated_at) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(slug, key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
            )
            .map_err(|err| Error::Storage(format!("failed to prepare kv upsert: {err}")))?;
        stmt.execute(params![slug, key, encoded, now_unix])
            .map_err(|err| Error::Storage(format!("failed to upsert kv row: {err}")))?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn kv_set_capped_sync(
        &self,
        slug: &str,
        key: &str,
        value: &JsonValue,
        if_absent: bool,
        max_rows: Option<usize>,
        now_unix: i64,
    ) -> Result<KvWriteOutcome, Error> {
        let encoded = serde_json::to_string(value)
            .map_err(|err| Error::Storage(format!("failed to encode kv value: {err}")))?;
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| {
                Error::Storage(format!("failed to begin kv write transaction: {err}"))
            })?;

        let exists = tx
            .query_row(
                "SELECT 1 FROM kv_rows WHERE slug = ?1 AND key = ?2",
                params![slug, key],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(|err| Error::Storage(format!("failed to check kv row existence: {err}")))?
            .is_some();

        if exists && if_absent {
            return Ok(KvWriteOutcome::AlreadyExists);
        }
        if !exists && !key.starts_with("_tok:") {
            if let Some(limit) = max_rows {
                let count: i64 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM kv_rows WHERE slug = ?1 AND substr(key, 1, 5) != '_tok:'",
                        params![slug],
                        |row| row.get(0),
                    )
                    .map_err(|err| Error::Storage(format!("failed to count kv rows: {err}")))?;
                let count_usize = usize::try_from(count).unwrap_or(usize::MAX);
                if count_usize >= limit {
                    return Ok(KvWriteOutcome::LimitExceeded);
                }
            }
        }

        tx.execute(
            "INSERT INTO kv_rows (slug, key, value_json, updated_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(slug, key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
            params![slug, key, encoded, now_unix],
        )
        .map_err(|err| Error::Storage(format!("failed to upsert kv row: {err}")))?;
        tx.commit()
            .map_err(|err| Error::Storage(format!("failed to commit kv write: {err}")))?;
        Ok(KvWriteOutcome::Written)
    }

    fn kv_delete_sync(&self, slug: &str, key: &str) -> Result<bool, Error> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached("DELETE FROM kv_rows WHERE slug = ?1 AND key = ?2")
            .map_err(|err| Error::Storage(format!("failed to prepare kv delete: {err}")))?;
        let affected = stmt
            .execute(params![slug, key])
            .map_err(|err| Error::Storage(format!("failed to delete kv row: {err}")))?;
        Ok(affected > 0)
    }

    fn kv_list_sync(
        &self,
        slug: &str,
        prefix: Option<&str>,
    ) -> Result<Vec<(String, JsonValue)>, Error> {
        let conn = self.lock_conn()?;
        match prefix.filter(|p| !p.is_empty()) {
            None => {
                let mut stmt = conn
                    .prepare_cached(
                        "SELECT key, value_json FROM kv_rows WHERE slug = ?1 ORDER BY key ASC",
                    )
                    .map_err(|err| {
                        Error::Storage(format!("failed to prepare kv list query: {err}"))
                    })?;
                let rows = stmt
                    .query(params![slug])
                    .map_err(|err| Error::Storage(format!("failed to query kv rows: {err}")))?;
                collect_rows(rows, "kv", decode_kv_row)
            }
            Some(p) => {
                if let Some(upper) = prefix_upper_bound(p) {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT key, value_json FROM kv_rows
                             WHERE slug = ?1 AND key >= ?2 AND key < ?3
                             ORDER BY key ASC",
                        )
                        .map_err(|err| {
                            Error::Storage(format!("failed to prepare kv list query: {err}"))
                        })?;
                    let rows = stmt
                        .query(params![slug, p, upper])
                        .map_err(|err| Error::Storage(format!("failed to query kv rows: {err}")))?;
                    collect_rows(rows, "kv", decode_kv_row)
                } else {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT key, value_json FROM kv_rows
                             WHERE slug = ?1 AND key >= ?2
                             ORDER BY key ASC",
                        )
                        .map_err(|err| {
                            Error::Storage(format!("failed to prepare kv list query: {err}"))
                        })?;
                    let rows = stmt
                        .query(params![slug, p])
                        .map_err(|err| Error::Storage(format!("failed to query kv rows: {err}")))?;
                    collect_rows(rows, "kv", decode_kv_row)
                }
            }
        }
    }
}

fn collect_rows<T, F>(
    mut rows: rusqlite::Rows<'_>,
    label: &str,
    mut decode: F,
) -> Result<Vec<T>, Error>
where
    F: FnMut(&rusqlite::Row<'_>) -> Result<T, Error>,
{
    let mut out = Vec::new();
    while let Some(row) = rows
        .next()
        .map_err(|err| Error::Storage(format!("failed to read {label} row: {err}")))?
    {
        out.push(decode(row)?);
    }
    Ok(out)
}

fn decode_member_row(row: &rusqlite::Row<'_>) -> Result<MemberRecord, Error> {
    let raw_email: String = row
        .get(0)
        .map_err(|err| Error::Storage(format!("failed to decode member email: {err}")))?;
    let role: String = row
        .get(1)
        .map_err(|err| Error::Storage(format!("failed to decode member role: {err}")))?;
    let scopes_raw: String = row
        .get(2)
        .map_err(|err| Error::Storage(format!("failed to decode member scopes: {err}")))?;
    let created_at: i64 = row
        .get(3)
        .map_err(|err| Error::Storage(format!("failed to decode member created_at: {err}")))?;
    let email = Email::try_from(raw_email)
        .map_err(|err| Error::Storage(format!("stored member email invalid: {err}")))?;
    let scopes: Vec<String> = serde_json::from_str(&scopes_raw)
        .map_err(|err| Error::Storage(format!("failed to decode member scopes: {err}")))?;
    Ok(MemberRecord {
        email,
        role,
        scopes,
        created_at,
    })
}

fn decode_kv_row(row: &rusqlite::Row<'_>) -> Result<(String, JsonValue), Error> {
    let key: String = row
        .get(0)
        .map_err(|err| Error::Storage(format!("failed to decode kv key: {err}")))?;
    let raw_val: String = row
        .get(1)
        .map_err(|err| Error::Storage(format!("failed to decode kv value: {err}")))?;
    let val: JsonValue = serde_json::from_str(&raw_val)
        .map_err(|err| Error::Storage(format!("failed to parse kv value JSON: {err}")))?;
    Ok((key, val))
}

fn prefix_upper_bound(prefix: &str) -> Option<String> {
    let mut chars: Vec<char> = prefix.chars().collect();
    while let Some(ch) = chars.pop() {
        let next_u32 = match u32::from(ch).checked_add(1) {
            Some(0xD800) => 0xE000,
            Some(n) => n,
            None => continue,
        };
        if let Some(next_ch) = char::from_u32(next_u32) {
            chars.push(next_ch);
            return Some(chars.into_iter().collect());
        }
    }
    None
}

fn decode_artifact_row(row: &rusqlite::Row<'_>) -> Result<Artifact, Error> {
    let slug_raw: String = row
        .get(0)
        .map_err(|err| Error::Storage(format!("failed to read slug column: {err}")))?;
    let slug = Slug::try_from(slug_raw)
        .map_err(|err| Error::Storage(format!("stored slug invalid: {err}")))?;
    let content_type: String = row
        .get(1)
        .map_err(|err| Error::Storage(format!("failed to read content_type column: {err}")))?;
    let size_i64: i64 = row
        .get(2)
        .map_err(|err| Error::Storage(format!("failed to read size_bytes column: {err}")))?;
    let size_bytes = u64::try_from(size_i64)
        .map_err(|_| Error::Storage("stored size_bytes is negative".to_string()))?;
    let visibility_raw: String = row
        .get(3)
        .map_err(|err| Error::Storage(format!("failed to read visibility_json column: {err}")))?;
    let visibility: Visibility = serde_json::from_str(&visibility_raw)
        .map_err(|err| Error::Storage(format!("failed to decode visibility JSON: {err}")))?;
    let owner: String = row
        .get(4)
        .map_err(|err| Error::Storage(format!("failed to read owner column: {err}")))?;
    let grants_raw: String = row
        .get(5)
        .map_err(|err| Error::Storage(format!("failed to read grants_json column: {err}")))?;
    let grants: BTreeMap<String, JsonValue> = serde_json::from_str(&grants_raw)
        .map_err(|err| Error::Storage(format!("failed to decode grants JSON: {err}")))?;
    let created_at: i64 = row
        .get(6)
        .map_err(|err| Error::Storage(format!("failed to read created_at column: {err}")))?;

    Ok(Artifact {
        slug,
        content_type,
        size_bytes,
        visibility,
        owner,
        grants,
        created_at,
    })
}

#[async_trait::async_trait]
impl MetaStore for SqliteStore {
    async fn put(&self, artifact: &Artifact) -> Result<(), Error> {
        let size_i64 = i64::try_from(artifact.size_bytes).map_err(|_| {
            Error::InvalidInput("artifact size exceeds sqlite i64 limit".to_string())
        })?;
        let visibility_json = serde_json::to_string(&artifact.visibility)
            .map_err(|err| Error::Storage(format!("failed to serialize visibility: {err}")))?;
        let grants_json = serde_json::to_string(&artifact.grants)
            .map_err(|err| Error::Storage(format!("failed to serialize grants: {err}")))?;
        let slug = artifact.slug.as_str().to_string();
        let content_type = artifact.content_type.clone();
        let owner = artifact.owner.clone();
        let created_at = artifact.created_at;

        self.run_blocking("put", move |store| {
            let conn = store.lock_conn()?;
            let mut stmt = conn
                .prepare_cached(
                    "INSERT INTO docs (slug, content_type, size_bytes, visibility_json, owner, grants_json, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(slug) DO UPDATE SET
                       content_type = excluded.content_type,
                       size_bytes = excluded.size_bytes,
                       visibility_json = excluded.visibility_json,
                       owner = excluded.owner,
                       grants_json = excluded.grants_json,
                       created_at = excluded.created_at
                     WHERE docs.owner = excluded.owner",
                )
                .map_err(|err| Error::Storage(format!("failed to prepare doc upsert: {err}")))?;
            let affected = stmt
                .execute(params![
                    slug,
                    content_type,
                    size_i64,
                    visibility_json,
                    owner,
                    grants_json,
                    created_at,
                ])
                .map_err(|err| Error::Storage(format!("failed to upsert doc: {err}")))?;
            if affected == 0 {
                return Err(Error::Forbidden(
                    "artifact slug is owned by another principal".to_string(),
                ));
            }
            Ok(())
        })
        .await
    }

    async fn get(&self, slug: &Slug) -> Result<Option<Artifact>, Error> {
        let slug = slug.as_str().to_string();
        self.run_blocking("get", move |store| {
            let conn = store.lock_conn()?;
            let mut stmt = conn
                .prepare_cached(
                    "SELECT slug, content_type, size_bytes, visibility_json, owner, grants_json, created_at
                     FROM docs WHERE slug = ?1",
                )
                .map_err(|err| Error::Storage(format!("failed to prepare doc lookup: {err}")))?;
            stmt.query_row(params![slug], |row| Ok(decode_artifact_row(row)))
                .optional()
                .map_err(|err| Error::Storage(format!("failed to query doc: {err}")))?
                .transpose()
        })
        .await
    }

    async fn list(&self, owner: Option<&str>) -> Result<Vec<Artifact>, Error> {
        let owner = owner.map(str::to_string);
        self.run_blocking("list", move |store| {
            let conn = store.lock_conn()?;
            match owner {
                None => {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT slug, content_type, size_bytes, visibility_json, owner, grants_json, created_at
                             FROM docs ORDER BY slug ASC",
                        )
                        .map_err(|err| {
                            Error::Storage(format!("failed to prepare list query: {err}"))
                        })?;
                    let rows = stmt
                        .query([])
                        .map_err(|err| Error::Storage(format!("failed to query docs: {err}")))?;
                    collect_rows(rows, "doc", decode_artifact_row)
                }
                Some(owner) => {
                    let mut stmt = conn
                        .prepare_cached(
                            "SELECT slug, content_type, size_bytes, visibility_json, owner, grants_json, created_at
                             FROM docs WHERE owner = ?1 ORDER BY slug ASC",
                        )
                        .map_err(|err| {
                            Error::Storage(format!("failed to prepare list query: {err}"))
                        })?;
                    let rows = stmt
                        .query(params![owner])
                        .map_err(|err| Error::Storage(format!("failed to query docs: {err}")))?;
                    collect_rows(rows, "doc", decode_artifact_row)
                }
            }
        })
        .await
    }

    async fn delete(&self, slug: &Slug) -> Result<(), Error> {
        let slug = slug.as_str().to_string();
        self.run_blocking("delete", move |store| {
            let conn = store.lock_conn()?;
            let mut stmt = conn
                .prepare_cached("DELETE FROM docs WHERE slug = ?1")
                .map_err(|err| Error::Storage(format!("failed to prepare doc delete: {err}")))?;
            stmt.execute(params![slug])
                .map_err(|err| Error::Storage(format!("failed to delete doc: {err}")))?;
            Ok(())
        })
        .await
    }
}

fn decode_domain_row(row: &rusqlite::Row<'_>) -> Result<DomainBinding, Error> {
    let domain_raw: String = row
        .get(0)
        .map_err(|err| Error::Storage(format!("failed to read domain column: {err}")))?;
    let domain = Domain::try_from(domain_raw)
        .map_err(|err| Error::Storage(format!("stored domain invalid: {err}")))?;
    let slug_raw: String = row
        .get(1)
        .map_err(|err| Error::Storage(format!("failed to read domain slug column: {err}")))?;
    let slug = Slug::try_from(slug_raw)
        .map_err(|err| Error::Storage(format!("stored domain slug invalid: {err}")))?;
    let owner: String = row
        .get(2)
        .map_err(|err| Error::Storage(format!("failed to read domain owner column: {err}")))?;
    let state_raw: String = row
        .get(3)
        .map_err(|err| Error::Storage(format!("failed to read domain state_json column: {err}")))?;
    let state: DomainStatus = serde_json::from_str(&state_raw)
        .map_err(|err| Error::Storage(format!("failed to decode domain state JSON: {err}")))?;

    Ok(DomainBinding {
        domain,
        slug,
        owner,
        state,
    })
}

#[async_trait::async_trait]
impl DomainStore for SqliteStore {
    async fn put_domain(&self, binding: &DomainBinding) -> Result<(), Error> {
        let domain = binding.domain.as_str().to_string();
        let slug = binding.slug.as_str().to_string();
        let owner = binding.owner.clone();
        let state_json = serde_json::to_string(&binding.state)
            .map_err(|err| Error::Storage(format!("failed to serialize domain state: {err}")))?;

        self.run_blocking("put_domain", move |store| {
            let conn = store.lock_conn()?;
            let mut stmt = conn
                .prepare_cached(
                    "INSERT INTO domains (domain, slug, owner, state_json)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(domain) DO UPDATE SET
                       slug = excluded.slug,
                       owner = excluded.owner,
                       state_json = excluded.state_json",
                )
                .map_err(|err| Error::Storage(format!("failed to prepare domain upsert: {err}")))?;
            stmt.execute(params![domain, slug, owner, state_json])
                .map_err(|err| Error::Storage(format!("failed to upsert domain: {err}")))?;
            Ok(())
        })
        .await
    }

    async fn get_domain(&self, domain: &Domain) -> Result<Option<DomainBinding>, Error> {
        let domain = domain.as_str().to_string();
        self.run_blocking("get_domain", move |store| {
            let conn = store.lock_conn()?;
            let mut stmt = conn
                .prepare_cached(
                    "SELECT domain, slug, owner, state_json FROM domains WHERE domain = ?1",
                )
                .map_err(|err| Error::Storage(format!("failed to prepare domain lookup: {err}")))?;
            stmt.query_row(params![domain], |row| Ok(decode_domain_row(row)))
                .optional()
                .map_err(|err| Error::Storage(format!("failed to query domain: {err}")))?
                .transpose()
        })
        .await
    }

    async fn list_domains_for_slug(&self, slug: &Slug) -> Result<Vec<DomainBinding>, Error> {
        let slug = slug.as_str().to_string();
        self.run_blocking("list_domains_for_slug", move |store| {
            let conn = store.lock_conn()?;
            let mut stmt = conn
                .prepare_cached(
                    "SELECT domain, slug, owner, state_json
                     FROM domains WHERE slug = ?1 ORDER BY domain ASC",
                )
                .map_err(|err| {
                    Error::Storage(format!("failed to prepare domain list query: {err}"))
                })?;
            let rows = stmt
                .query(params![slug])
                .map_err(|err| Error::Storage(format!("failed to query domains: {err}")))?;
            collect_rows(rows, "domain", decode_domain_row)
        })
        .await
    }

    async fn delete_domain(&self, domain: &Domain) -> Result<bool, Error> {
        let domain = domain.as_str().to_string();
        self.run_blocking("delete_domain", move |store| {
            let conn = store.lock_conn()?;
            let mut stmt = conn
                .prepare_cached("DELETE FROM domains WHERE domain = ?1")
                .map_err(|err| Error::Storage(format!("failed to prepare domain delete: {err}")))?;
            let affected = stmt
                .execute(params![domain])
                .map_err(|err| Error::Storage(format!("failed to delete domain: {err}")))?;
            Ok(affected > 0)
        })
        .await
    }

    async fn delete_domains_for_slug(&self, slug: &Slug) -> Result<(), Error> {
        let slug = slug.as_str().to_string();
        self.run_blocking("delete_domains_for_slug", move |store| {
            let conn = store.lock_conn()?;
            let mut stmt = conn
                .prepare_cached("DELETE FROM domains WHERE slug = ?1")
                .map_err(|err| {
                    Error::Storage(format!("failed to prepare slug domains delete: {err}"))
                })?;
            stmt.execute(params![slug]).map_err(|err| {
                Error::Storage(format!("failed to delete domains for slug: {err}"))
            })?;
            Ok(())
        })
        .await
    }
}

#[async_trait::async_trait]
impl KvStore for SqliteStore {
    async fn kv_get(&self, slug: &str, key: &str) -> Result<Option<JsonValue>, Error> {
        let slug = slug.to_string();
        let key = key.to_string();
        self.run_blocking("kv_get", move |store| store.kv_get_sync(&slug, &key))
            .await
    }

    async fn kv_set(&self, slug: &str, key: &str, value: &JsonValue) -> Result<(), Error> {
        let slug = slug.to_string();
        let key = key.to_string();
        let value = value.clone();
        let now_unix = SystemClock.now_unix();
        self.run_blocking("kv_set", move |store| {
            store.kv_set_sync(&slug, &key, &value, now_unix)
        })
        .await
    }

    async fn kv_set_capped(
        &self,
        slug: &str,
        key: &str,
        value: &JsonValue,
        if_absent: bool,
        max_rows: Option<usize>,
    ) -> Result<KvWriteOutcome, Error> {
        let slug = slug.to_string();
        let key = key.to_string();
        let value = value.clone();
        let now_unix = SystemClock.now_unix();
        self.run_blocking("kv_set_capped", move |store| {
            store.kv_set_capped_sync(&slug, &key, &value, if_absent, max_rows, now_unix)
        })
        .await
    }

    async fn kv_list(&self, slug: &str, prefix: &str) -> Result<Vec<(String, JsonValue)>, Error> {
        let slug = slug.to_string();
        let prefix = (!prefix.is_empty()).then(|| prefix.to_string());
        self.run_blocking("kv_list", move |store| {
            store.kv_list_sync(&slug, prefix.as_deref())
        })
        .await
    }

    async fn kv_delete(&self, slug: &str, key: &str) -> Result<bool, Error> {
        let slug = slug.to_string();
        let key = key.to_string();
        self.run_blocking("kv_delete", move |store| store.kv_delete_sync(&slug, &key))
            .await
    }

    async fn kv_delete_slug(&self, slug: &str) -> Result<(), Error> {
        let slug = slug.to_string();
        self.run_blocking("kv_delete_slug", move |store| {
            let conn = store.lock_conn()?;
            conn.execute("DELETE FROM kv_rows WHERE slug = ?1", params![slug])
                .map_err(|err| {
                    Error::Storage(format!("failed to delete kv rows for slug: {err}"))
                })?;
            Ok(())
        })
        .await
    }
}

#[async_trait::async_trait]
impl MemberStore for SqliteStore {
    async fn add_member(
        &self,
        email: &Email,
        role: &str,
        scopes: &[String],
        created_at: i64,
    ) -> Result<(), Error> {
        let email = email.clone();
        let role = role.to_string();
        let scopes = scopes.to_vec();
        self.run_blocking("add_member", move |store| {
            store.add_member_sync(&email, &role, &scopes, created_at)
        })
        .await
    }

    async fn remove_member(&self, email: &Email) -> Result<bool, Error> {
        let email = email.clone();
        self.run_blocking("remove_member", move |store| {
            store.remove_member_sync(&email)
        })
        .await
    }

    async fn list_members(&self) -> Result<Vec<MemberRecord>, Error> {
        self.run_blocking("list_members", move |store| store.list_members_sync())
            .await
    }

    async fn is_member(&self, email: &Email) -> Result<bool, Error> {
        let email = email.clone();
        self.run_blocking("is_member", move |store| store.is_member_sync(&email))
            .await
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use serde_json::json;

    use super::*;

    fn sample_artifact(slug: &str, owner: &str) -> Artifact {
        let mut grants = BTreeMap::new();
        grants.insert("db".to_string(), json!({ "allow": ["viewer"] }));
        Artifact {
            slug: Slug::try_from(slug).expect("slug"),
            content_type: "text/html".to_string(),
            size_bytes: 128,
            visibility: Visibility::Signed {
                expires_at: 1_900_000_000,
            },
            owner: owner.to_string(),
            grants,
            created_at: 1_700_000_000,
        }
    }

    #[tokio::test]
    async fn docs_roundtrip_list_and_delete() {
        let store = SqliteStore::open_in_memory().expect("open");
        let a1 = sample_artifact("alpha-doc", "alice@example.com");
        let a2 = sample_artifact("beta-doc", "bob@example.com");

        store.put(&a1).await.expect("put a1");
        store.put(&a2).await.expect("put a2");

        assert_eq!(store.get(&a1.slug).await.expect("get"), Some(a1.clone()));
        assert_eq!(store.list(None).await.expect("list all").len(), 2);
        assert_eq!(
            store
                .list(Some("alice@example.com"))
                .await
                .expect("list alice"),
            vec![a1.clone()]
        );

        store.delete(&a1.slug).await.expect("delete");
        assert_eq!(store.get(&a1.slug).await.expect("get gone"), None);
        assert_eq!(store.list(None).await.expect("list remaining"), vec![a2]);
    }

    #[tokio::test]
    async fn members_and_kv_helpers() {
        let store = SqliteStore::open_in_memory().expect("open");
        let alice = Email::try_from("Alice@Example.com").expect("email");
        let mallory = Email::try_from("mallory@example.com").expect("email");

        store
            .add_member(&alice, "admin", &["publish".to_string()], 1_700_000_000)
            .await
            .expect("add member");
        assert!(store.is_member(&alice).await.expect("is member"));
        assert!(!store.is_member(&mallory).await.expect("not member"));
        let members = store.list_members().await.expect("list");
        assert_eq!(members.len(), 1);
        assert_eq!(
            members.first().expect("first member").scopes,
            vec!["publish"]
        );
        assert!(store.remove_member(&alice).await.expect("remove"));
        assert!(!store.is_member(&alice).await.expect("removed"));

        store
            .kv_set("demo-app", "items/1", &json!({"title": "one"}))
            .await
            .expect("kv set 1");
        store
            .kv_set("demo-app", "items/2", &json!({"title": "two"}))
            .await
            .expect("kv set 2");
        store
            .kv_set("demo-app", "meta/v", &json!(1))
            .await
            .expect("kv set 3");

        assert_eq!(
            store.kv_get("demo-app", "items/1").await.expect("kv get"),
            Some(json!({"title": "one"}))
        );
        assert_eq!(
            store
                .kv_list("demo-app", "items/")
                .await
                .expect("kv list")
                .len(),
            2
        );
        assert!(store
            .kv_delete("demo-app", "items/1")
            .await
            .expect("kv delete"));
        assert_eq!(
            store.kv_get("demo-app", "items/1").await.expect("kv gone"),
            None
        );
    }

    #[tokio::test]
    async fn domains_roundtrip_list_and_delete() {
        let store = SqliteStore::open_in_memory().expect("open");
        let slug = Slug::try_from("demo-app").expect("slug");
        let other_slug = Slug::try_from("other-app").expect("slug");
        let d1 = Domain::try_from("alpha.example.test").expect("d1");
        let d2 = Domain::try_from("beta.example.test").expect("d2");
        let d3 = Domain::try_from("gamma.example.test").expect("d3");

        let b1 = DomainBinding {
            domain: d1.clone(),
            slug: slug.clone(),
            owner: "alice@example.com".to_string(),
            state: DomainStatus::Pending {
                token: "deadbeef".to_string(),
                created_at: 1_700_000_000,
            },
        };
        let b2 = DomainBinding {
            domain: d2.clone(),
            slug: slug.clone(),
            owner: "alice@example.com".to_string(),
            state: DomainStatus::Verified {
                verified_at: 1_700_000_050,
                last_checked_at: 1_700_000_060,
            },
        };
        let b3 = DomainBinding {
            domain: d3.clone(),
            slug: other_slug.clone(),
            owner: "bob@example.com".to_string(),
            state: DomainStatus::Verified {
                verified_at: 1_700_000_070,
                last_checked_at: 1_700_000_070,
            },
        };

        store.put_domain(&b1).await.expect("put b1");
        store.put_domain(&b2).await.expect("put b2");
        store.put_domain(&b3).await.expect("put b3");

        assert_eq!(
            store.get_domain(&d1).await.expect("get d1"),
            Some(b1.clone())
        );
        assert_eq!(
            store.list_domains_for_slug(&slug).await.expect("list slug"),
            vec![b1.clone(), b2.clone()]
        );

        assert!(store.delete_domain(&d1).await.expect("delete d1"));
        assert!(!store.delete_domain(&d1).await.expect("delete d1 again"));
        assert_eq!(store.get_domain(&d1).await.expect("get d1 gone"), None);

        store
            .delete_domains_for_slug(&slug)
            .await
            .expect("delete slug domains");
        assert_eq!(
            store
                .list_domains_for_slug(&slug)
                .await
                .expect("list empty"),
            Vec::<DomainBinding>::new()
        );
        assert_eq!(
            store.get_domain(&d3).await.expect("other slug intact"),
            Some(b3)
        );
    }

    #[tokio::test]
    async fn kv_store_trait_capped_excludes_tok_keys_and_cleans_slug() {
        let store = SqliteStore::open_in_memory().expect("open");
        assert_eq!(
            store
                .kv_set_capped("demo-app", "leads/1", &json!({"v": 1}), true, Some(1))
                .await
                .expect("first insert"),
            KvWriteOutcome::Written
        );
        assert_eq!(
            store
                .kv_set_capped("demo-app", "leads/1", &json!({"v": 2}), true, Some(1))
                .await
                .expect("duplicate insert ignored"),
            KvWriteOutcome::AlreadyExists
        );
        assert_eq!(
            store
                .kv_set_capped("demo-app", "_tok:leads/1", &json!("hash"), false, Some(1))
                .await
                .expect("tok key excluded from max_rows"),
            KvWriteOutcome::Written
        );
        assert_eq!(
            store
                .kv_set_capped("demo-app", "leads/2", &json!({"v": 2}), true, Some(1))
                .await
                .expect("second data row hits cap"),
            KvWriteOutcome::LimitExceeded
        );
        assert_eq!(
            store.kv_get("demo-app", "leads/1").await.expect("get"),
            Some(json!({"v": 1}))
        );
        store.kv_delete_slug("demo-app").await.expect("delete slug");
        assert_eq!(
            store.kv_get("demo-app", "leads/1").await.expect("gone"),
            None
        );
    }
}
