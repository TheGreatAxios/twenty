use std::fs;
use std::io::Read as _;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use squelch::style::{Align, Badge, Card, Color, Palette, Style, Table};
use twenty_core::http::percent_encode;
use twenty_core::{
    Artifact, Error, MintedToken, PrincipalInfo, SignedLinkResponse, TokenRecord, Visibility,
};

use crate::cli::{
    ClientArgs, DbDeleteArgs, DbGetArgs, DbListArgs, DbPutArgs, DeleteArgs, ListArgs, LogoutArgs,
    SignArgs, TokenCreateArgs, TokenListArgs, TokenRevokeArgs, WhoamiArgs,
};
use crate::credentials::remove_host_credential;
use crate::http_client::{check_empty_response, decode_json_response, prepare_client};
use crate::oauth::LoginResult;

const SECONDS_PER_MINUTE: u64 = 60;
const SECONDS_PER_HOUR: u64 = 3_600;
const SECONDS_PER_DAY: u64 = 86_400;
const MAX_DB_PUT_FILE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub(crate) struct LogoutResult {
    pub(crate) server: String,
    pub(crate) removed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct DeleteResult {
    pub(crate) slug: String,
    pub(crate) deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TokenListResponse {
    pub(crate) tokens: Vec<TokenRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct TokenRevokeResponse {
    pub(crate) revoked: bool,
    pub(crate) id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct DbCollectionItem {
    pub(crate) key: String,
    pub(crate) value: JsonValue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct DbListResponse {
    pub(crate) slug: String,
    pub(crate) collection: String,
    pub(crate) items: Vec<DbCollectionItem>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct DbGetResult {
    pub(crate) slug: String,
    pub(crate) collection: String,
    pub(crate) key: String,
    pub(crate) value: JsonValue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct DbPutResponse {
    pub(crate) ok: bool,
    pub(crate) slug: String,
    pub(crate) collection: String,
    pub(crate) key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct DbDeleteResponse {
    pub(crate) deleted: bool,
    pub(crate) slug: String,
    pub(crate) collection: String,
    pub(crate) key: String,
}

#[derive(Debug, Serialize)]
struct SignRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_seconds: Option<u64>,
}

#[derive(Debug, Serialize)]
struct TokenCreateRequest<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    scopes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ttl_seconds: Option<u64>,
}

#[derive(Debug, Serialize)]
struct DbPutRequest<'a> {
    key: &'a str,
    value: &'a JsonValue,
}

/// Parses a human duration such as `30d`, `24h`, `15m`, `60s`, or plain integer seconds.
pub(crate) fn parse_duration_seconds(raw: &str) -> Result<u64, Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidInput(
            "duration must not be empty".to_string(),
        ));
    }
    let (num_str, multiplier) = match trimmed.as_bytes().last().copied() {
        Some(b's' | b'S') => (trimmed.get(..trimmed.len() - 1).unwrap_or(""), 1_u64),
        Some(b'm' | b'M') => (
            trimmed.get(..trimmed.len() - 1).unwrap_or(""),
            SECONDS_PER_MINUTE,
        ),
        Some(b'h' | b'H') => (
            trimmed.get(..trimmed.len() - 1).unwrap_or(""),
            SECONDS_PER_HOUR,
        ),
        Some(b'd' | b'D') => (
            trimmed.get(..trimmed.len() - 1).unwrap_or(""),
            SECONDS_PER_DAY,
        ),
        _ => (trimmed, 1_u64),
    };
    let value = num_str.parse::<u64>().map_err(|_| {
        Error::InvalidInput(format!(
            "invalid duration '{raw}': expected seconds or suffix s/m/h/d (e.g. 30d, 24h, 3600)"
        ))
    })?;
    if value == 0 {
        return Err(Error::InvalidInput(
            "duration must be greater than zero".to_string(),
        ));
    }
    value
        .checked_mul(multiplier)
        .ok_or_else(|| Error::InvalidInput(format!("duration '{raw}' overflows u64 seconds")))
}

fn parse_json_or_at_file(raw: &str) -> Result<JsonValue, Error> {
    let payload = if let Some(path) = raw.strip_prefix('@') {
        if path.is_empty() {
            return Err(Error::InvalidInput(
                "file path after '@' must not be empty".to_string(),
            ));
        }
        let file = fs::File::open(path).map_err(|err| {
            Error::InvalidInput(format!("failed to open JSON file '{path}': {err}"))
        })?;
        let mut bytes = Vec::new();
        file.take(MAX_DB_PUT_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|err| Error::Storage(format!("failed to read JSON file '{path}': {err}")))?;
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if size > MAX_DB_PUT_FILE_BYTES {
            return Err(Error::PayloadTooLarge {
                size,
                max: MAX_DB_PUT_FILE_BYTES,
            });
        }
        String::from_utf8(bytes).map_err(|err| {
            Error::InvalidInput(format!("JSON file '{path}' is not valid UTF-8: {err}"))
        })?
    } else {
        raw.to_string()
    };

    serde_json::from_str(&payload)
        .map_err(|err| Error::InvalidInput(format!("invalid JSON value: {err}")))
}

pub(crate) fn run_logout(args: &LogoutArgs) -> Result<LogoutResult, Error> {
    let (server, removed) = remove_host_credential(args.server.as_deref())?;
    Ok(LogoutResult { server, removed })
}

pub(crate) async fn run_whoami(args: &WhoamiArgs) -> Result<PrincipalInfo, Error> {
    let (server_base, token, client) = prepare_client(&args.client)?;
    let endpoint = format!("{server_base}/api/me");
    let resp = client
        .get(&endpoint)
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|err| Error::Storage(format!("whoami request failed: {err}")))?;
    decode_json_response(resp, "whoami").await
}

pub(crate) async fn run_list(args: &ListArgs) -> Result<Vec<Artifact>, Error> {
    let (server_base, token, client) = prepare_client(&args.client)?;
    let endpoint = format!("{server_base}/api/docs");
    let resp = client
        .get(&endpoint)
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|err| Error::Storage(format!("list request failed: {err}")))?;
    decode_json_response(resp, "list").await
}

pub(crate) async fn run_delete(args: &DeleteArgs) -> Result<DeleteResult, Error> {
    let (server_base, token, client) = prepare_client(&args.client)?;
    let endpoint = format!("{server_base}/api/docs/{}", args.slug);
    let resp = client
        .delete(&endpoint)
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|err| Error::Storage(format!("delete request failed: {err}")))?;
    check_empty_response(resp, "delete").await?;
    Ok(DeleteResult {
        slug: args.slug.to_string(),
        deleted: true,
    })
}

pub(crate) async fn run_sign(args: &SignArgs) -> Result<SignedLinkResponse, Error> {
    let ttl_seconds = match &args.ttl {
        Some(raw) => Some(parse_duration_seconds(raw)?),
        None => None,
    };
    let (server_base, token, client) = prepare_client(&args.client)?;
    let endpoint = format!("{server_base}/api/docs/{}/sign", args.slug);
    let resp = client
        .post(&endpoint)
        .bearer_auth(&token)
        .json(&SignRequest { ttl_seconds })
        .send()
        .await
        .map_err(|err| Error::Storage(format!("sign request failed: {err}")))?;
    decode_json_response(resp, "sign").await
}

pub(crate) async fn run_token_create(args: &TokenCreateArgs) -> Result<MintedToken, Error> {
    let ttl_seconds = match args.expires_days {
        Some(days) => {
            if days == 0 {
                return Err(Error::InvalidInput(
                    "--expires-days must be greater than zero".to_string(),
                ));
            }
            Some(days.checked_mul(SECONDS_PER_DAY).ok_or_else(|| {
                Error::InvalidInput("--expires-days overflows u64 seconds".to_string())
            })?)
        }
        None => None,
    };
    let scopes = if args.scopes.is_empty() {
        None
    } else {
        Some(args.scopes.clone())
    };
    let (server_base, token, client) = prepare_client(&args.client)?;
    let endpoint = format!("{server_base}/api/admin/tokens");
    let resp = client
        .post(&endpoint)
        .bearer_auth(&token)
        .json(&TokenCreateRequest {
            name: &args.name,
            scopes,
            ttl_seconds,
        })
        .send()
        .await
        .map_err(|err| Error::Storage(format!("token create request failed: {err}")))?;
    decode_json_response(resp, "token create").await
}

pub(crate) async fn run_token_list(args: &TokenListArgs) -> Result<TokenListResponse, Error> {
    let (server_base, token, client) = prepare_client(&args.client)?;
    let endpoint = format!("{server_base}/api/admin/tokens");
    let resp = client
        .get(&endpoint)
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|err| Error::Storage(format!("token list request failed: {err}")))?;
    decode_json_response(resp, "token list").await
}

pub(crate) async fn run_token_revoke(args: &TokenRevokeArgs) -> Result<TokenRevokeResponse, Error> {
    let (server_base, token, client) = prepare_client(&args.client)?;
    let endpoint = format!(
        "{server_base}/api/admin/tokens/{}",
        percent_encode(&args.id)
    );
    let resp = client
        .delete(&endpoint)
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|err| Error::Storage(format!("token revoke request failed: {err}")))?;
    decode_json_response(resp, "token revoke").await
}

async fn fetch_db_collection(
    client_args: &ClientArgs,
    slug: &str,
    collection: &str,
) -> Result<DbListResponse, Error> {
    let (server_base, token, client) = prepare_client(client_args)?;
    let endpoint = format!(
        "{server_base}/api/db/{}/{}",
        percent_encode(slug),
        percent_encode(collection)
    );
    let resp = client
        .get(&endpoint)
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|err| Error::Storage(format!("db list request failed: {err}")))?;
    decode_json_response(resp, "db list").await
}

pub(crate) async fn run_db_list(args: &DbListArgs) -> Result<DbListResponse, Error> {
    fetch_db_collection(&args.client, args.slug.as_str(), &args.collection).await
}

pub(crate) async fn run_db_get(args: &DbGetArgs) -> Result<DbGetResult, Error> {
    let listed = fetch_db_collection(&args.client, args.slug.as_str(), &args.collection).await?;
    let found = listed
        .items
        .into_iter()
        .find(|item| item.key == args.key)
        .ok_or_else(|| {
            Error::NotFound(format!(
                "key '{}' not found in '{}/{}'",
                args.key, args.slug, args.collection
            ))
        })?;
    Ok(DbGetResult {
        slug: listed.slug,
        collection: listed.collection,
        key: found.key,
        value: found.value,
    })
}

pub(crate) async fn run_db_put(args: &DbPutArgs) -> Result<DbPutResponse, Error> {
    let value = parse_json_or_at_file(&args.value)?;
    let (server_base, token, client) = prepare_client(&args.client)?;
    let endpoint = format!(
        "{server_base}/api/db/{}/{}",
        percent_encode(args.slug.as_str()),
        percent_encode(&args.collection)
    );
    let resp = client
        .post(&endpoint)
        .bearer_auth(&token)
        .json(&DbPutRequest {
            key: &args.key,
            value: &value,
        })
        .send()
        .await
        .map_err(|err| Error::Storage(format!("db put request failed: {err}")))?;
    decode_json_response(resp, "db put").await
}

pub(crate) async fn run_db_delete(args: &DbDeleteArgs) -> Result<DbDeleteResponse, Error> {
    let (server_base, token, client) = prepare_client(&args.client)?;
    let endpoint = format!(
        "{server_base}/api/db/{}/{}/{}",
        percent_encode(args.slug.as_str()),
        percent_encode(&args.collection),
        percent_encode(&args.key)
    );
    let resp = client
        .delete(&endpoint)
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|err| Error::Storage(format!("db delete request failed: {err}")))?;
    decode_json_response(resp, "db delete").await
}

fn render_label(key: &str, value: &str) -> String {
    let label = Style::new().fg(Palette::MUTED).render(key);
    format!("{label} {value}")
}

fn render_muted(text: &str) -> String {
    Style::new().fg(Palette::MUTED).render(text)
}

pub(crate) fn render_visibility_badge(visibility: &Visibility) -> String {
    let (label, bg) = match visibility {
        Visibility::Public => ("public", Palette::SUCCESS),
        Visibility::Private => ("private", Palette::MUTED),
        Visibility::Signed { .. } => ("signed", Palette::INFO),
    };
    Badge::new(label).fg(Color::Ansi(0)).bg(bg).render()
}

pub(crate) fn render_login_human(res: &LoginResult) -> String {
    let scopes = if res.scopes.is_empty() {
        "(none)".to_string()
    } else {
        res.scopes.join(", ")
    };
    Card::new("Logged In to Twenty")
        .line(render_label("Server:   ", &res.server))
        .line(render_label("Principal:", &res.principal))
        .line(render_label("Scopes:   ", &scopes))
        .render()
}

pub(crate) fn render_logout_human(res: &LogoutResult) -> String {
    if res.removed {
        Style::new()
            .fg(Palette::SUCCESS)
            .render(&format!("Logged out of {}.", res.server))
    } else {
        render_muted(&format!("No stored credentials found for {}.", res.server))
    }
}

pub(crate) fn render_whoami_human(info: &PrincipalInfo) -> String {
    let role = if info.is_admin {
        Badge::new("admin")
            .fg(Color::Ansi(0))
            .bg(Palette::ACCENT)
            .render()
    } else {
        Badge::new("member")
            .fg(Color::Ansi(0))
            .bg(Palette::INFO)
            .render()
    };
    let scopes = if info.scopes.is_empty() {
        "(none)".to_string()
    } else {
        info.scopes.join(", ")
    };
    Card::new("Twenty Identity")
        .line(render_label(
            "Principal:",
            &format!("{} {role}", info.principal),
        ))
        .line(render_label("Scopes:   ", &scopes))
        .render()
}

pub(crate) fn render_list_human(docs: &[Artifact]) -> String {
    if docs.is_empty() {
        return render_muted("No artifacts found.");
    }
    let mut table = Table::new(["Slug", "Visibility", "Size", "Owner"]).align_col(2, Align::Right);
    for doc in docs {
        table = table.row([
            doc.slug.as_str().to_string(),
            render_visibility_badge(&doc.visibility),
            format!("{}B", doc.size_bytes),
            doc.owner.clone(),
        ]);
    }
    table.render()
}

pub(crate) fn render_delete_human(res: &DeleteResult) -> String {
    format!(
        "{} {}",
        Badge::new("deleted")
            .fg(Color::Ansi(0))
            .bg(Palette::WARN)
            .render(),
        res.slug
    )
}

pub(crate) fn render_sign_human(res: &SignedLinkResponse) -> String {
    format!(
        "{}\n{}",
        Style::new()
            .fg(Palette::SUCCESS)
            .bold()
            .render("Signed link ready:"),
        res.signed_url
    )
}

pub(crate) fn render_token_create_human(minted: &MintedToken) -> String {
    let scopes = if minted.scopes.is_empty() {
        "(none)".to_string()
    } else {
        minted.scopes.join(", ")
    };
    let card = Card::new("API Token Minted")
        .line(render_label("Name:  ", &minted.name))
        .line(render_label("ID:    ", &minted.id))
        .line(render_label("Scopes:", &scopes))
        .render();
    format!("{card}\n{}", minted.token)
}

pub(crate) fn render_token_list_human(resp: &TokenListResponse) -> String {
    if resp.tokens.is_empty() {
        return render_muted("No API tokens found.");
    }
    let mut table = Table::new(["ID", "Name", "Status", "Scopes"]);
    for tok in &resp.tokens {
        let status = if tok.revoked_at.is_some() {
            Badge::new("revoked")
                .fg(Color::Ansi(0))
                .bg(Palette::ERROR)
                .render()
        } else {
            Badge::new("active")
                .fg(Color::Ansi(0))
                .bg(Palette::SUCCESS)
                .render()
        };
        table = table.row([
            tok.id.clone(),
            tok.name.clone(),
            status,
            tok.scopes.join(", "),
        ]);
    }
    table.render()
}

pub(crate) fn render_token_revoke_human(resp: &TokenRevokeResponse) -> String {
    if resp.revoked {
        format!(
            "{} token '{}'",
            Badge::new("revoked")
                .fg(Color::Ansi(0))
                .bg(Palette::WARN)
                .render(),
            resp.id
        )
    } else {
        render_muted(&format!(
            "Token '{}' was not found or already revoked.",
            resp.id
        ))
    }
}

pub(crate) fn render_db_list_human(resp: &DbListResponse) -> String {
    if resp.items.is_empty() {
        return render_muted(&format!("No items in '{}/{}'.", resp.slug, resp.collection));
    }
    let mut table = Table::new(["Key", "Value"]);
    for item in &resp.items {
        let encoded = serde_json::to_string(&item.value).unwrap_or_else(|_| "null".to_string());
        table = table.row([item.key.clone(), encoded]);
    }
    table.render()
}

pub(crate) fn render_db_get_human(res: &DbGetResult) -> String {
    serde_json::to_string_pretty(&res.value).unwrap_or_else(|_| "null".to_string())
}

pub(crate) fn render_db_put_human(resp: &DbPutResponse) -> String {
    format!(
        "{} {}/{}/{}",
        Badge::new("saved")
            .fg(Color::Ansi(0))
            .bg(Palette::SUCCESS)
            .render(),
        resp.slug,
        resp.collection,
        resp.key
    )
}

pub(crate) fn render_db_delete_human(resp: &DbDeleteResponse) -> String {
    if resp.deleted {
        format!(
            "{} {}/{}/{}",
            Badge::new("deleted")
                .fg(Color::Ansi(0))
                .bg(Palette::WARN)
                .render(),
            resp.slug,
            resp.collection,
            resp.key
        )
    } else {
        render_muted(&format!(
            "Key '{}/{}/{}' was not found.",
            resp.slug, resp.collection, resp.key
        ))
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parse_duration_seconds_handles_units_and_rejects_invalid() {
        assert_eq!(parse_duration_seconds("60").expect("plain"), 60);
        assert_eq!(parse_duration_seconds("45s").expect("sec"), 45);
        assert_eq!(parse_duration_seconds("15m").expect("min"), 900);
        assert_eq!(parse_duration_seconds("24h").expect("hr"), 86_400);
        assert_eq!(parse_duration_seconds("30d").expect("day"), 2_592_000);

        for bad in ["", "0", "0d", "-5s", "abc", "12w"] {
            assert!(
                parse_duration_seconds(bad).is_err(),
                "expected invalid duration: {bad:?}"
            );
        }
    }

    #[test]
    fn parse_json_or_at_file_reads_inline_and_file() {
        assert_eq!(
            parse_json_or_at_file(r#"{"ok":true}"#).expect("inline"),
            serde_json::json!({ "ok": true })
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("item.json");
        fs::write(&file, r#"{"count":42}"#).expect("write");
        let arg = format!("@{}", file.display());
        assert_eq!(
            parse_json_or_at_file(&arg).expect("from file"),
            serde_json::json!({ "count": 42 })
        );
    }

    #[test]
    fn styled_human_formatters_render_cards_tables_and_badges() {
        let whoami = PrincipalInfo {
            principal: "alice@example.test".to_string(),
            is_admin: true,
            mfa_enrolled: false,
            scopes: vec!["publish".to_string(), "read".to_string()],
        };
        let whoami_plain = squelch::style::strip_ansi(&render_whoami_human(&whoami));
        assert!(whoami_plain.contains("Twenty Identity"));
        assert!(whoami_plain.contains("alice@example.test"));
        assert!(whoami_plain.contains("admin"));

        let list = TokenListResponse {
            tokens: vec![TokenRecord {
                id: "tok_1".to_string(),
                name: "ci".to_string(),
                principal: "alice@example.test".to_string(),
                scopes: vec!["publish".to_string()],
                created_at: 1_700_000_000,
                expires_at: None,
                revoked_at: None,
            }],
        };
        let list_plain = squelch::style::strip_ansi(&render_token_list_human(&list));
        assert!(list_plain.contains("tok_1"));
        assert!(list_plain.contains("active"));
        assert!(list_plain.contains("publish"));
    }
}
