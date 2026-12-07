use std::fmt::Write as _;

use hmac::{Hmac, Mac};
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use sha2::Sha256;
use time::format_description::FormatItem;
use time::macros::format_description;
use time::OffsetDateTime;
use twenty_core::{sha256_hex, BlobKey, BlobStore, Error, SecretString, Slug};

use super::http_util::{
    build_http_client, read_body_limited, validate_http_url, DEFAULT_CONNECT_TIMEOUT_SECS,
    DEFAULT_REQUEST_TIMEOUT_SECS,
};

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_MAX_READ_BYTES: usize = 64 * 1024 * 1024;
const MAX_LIST_PAGES: usize = 100;
const MAX_LIST_XML_BYTES: usize = 4 * 1024 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 16 * 1024;
const DEFAULT_CONTENT_TYPE: &str = "application/octet-stream";

const AMZ_DATE_FORMAT: &[FormatItem<'static>] =
    format_description!("[year][month][day]T[hour][minute][second]Z");
const DATE_STAMP_FORMAT: &[FormatItem<'static>] = format_description!("[year][month][day]");

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    #[serde(default = "default_region")]
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: SecretString,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,
    #[serde(default = "default_max_read_bytes")]
    pub max_read_bytes: usize,
}

fn default_region() -> String {
    "auto".to_string()
}

fn default_connect_timeout_secs() -> u64 {
    DEFAULT_CONNECT_TIMEOUT_SECS
}

fn default_request_timeout_secs() -> u64 {
    DEFAULT_REQUEST_TIMEOUT_SECS
}

fn default_max_read_bytes() -> usize {
    DEFAULT_MAX_READ_BYTES
}

/// Lean AWS `SigV4` [`BlobStore`] compatible with Cloudflare R2, AWS S3, `MinIO`, and Tigris.
#[derive(Debug, Clone)]
pub struct S3BlobStore {
    config: S3Config,
    endpoint_origin: String,
    endpoint_path_prefix: String,
    host_header: String,
    client: reqwest::Client,
}

impl S3BlobStore {
    pub fn new(mut config: S3Config) -> Result<Self, Error> {
        config.bucket = config.bucket.trim().to_string();
        config.region = config.region.trim().to_string();
        config.access_key_id = config.access_key_id.trim().to_string();

        if config.bucket.is_empty() {
            return Err(Error::InvalidConfig(
                "S3 bucket must not be empty".to_string(),
            ));
        }
        if config.region.is_empty() {
            return Err(Error::InvalidConfig(
                "S3 region must not be empty".to_string(),
            ));
        }
        if config.access_key_id.is_empty() {
            return Err(Error::InvalidConfig(
                "S3 access_key_id must not be empty".to_string(),
            ));
        }

        let endpoint_base = config.endpoint.trim().trim_end_matches('/');
        let parsed = validate_http_url(endpoint_base, "S3 endpoint URL")?;
        let host = parsed
            .host_str()
            .ok_or_else(|| Error::InvalidConfig("S3 endpoint URL has no host".to_string()))?;
        let host_header = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        let endpoint_origin = format!("{}://{host_header}", parsed.scheme());
        let endpoint_path_prefix = parsed.path().trim_end_matches('/').to_string();

        let client = build_http_client(
            config.connect_timeout_secs,
            config.request_timeout_secs,
            "S3",
        )?;

        Ok(Self {
            config,
            endpoint_origin,
            endpoint_path_prefix,
            host_header,
            client,
        })
    }

    fn normalized_prefix(&self) -> Option<&str> {
        self.config
            .prefix
            .as_deref()
            .map(|p| p.trim_matches('/'))
            .filter(|p| !p.is_empty())
    }

    fn full_object_key(&self, key: &str) -> String {
        match self.normalized_prefix() {
            Some(prefix) => format!("{prefix}/{key}"),
            None => key.to_string(),
        }
    }

    fn strip_config_prefix<'a>(&self, full_key: &'a str) -> &'a str {
        match self.normalized_prefix() {
            Some(prefix) => full_key
                .strip_prefix(prefix)
                .and_then(|rest| rest.strip_prefix('/'))
                .unwrap_or(full_key),
            None => full_key,
        }
    }

    fn object_canonical_uri(&self, full_key: &str) -> String {
        let encoded_bucket = percent_encode_segment(&self.config.bucket);
        let encoded_key = percent_encode_path(full_key);
        format!(
            "{}/{encoded_bucket}/{encoded_key}",
            self.endpoint_path_prefix
        )
    }

    fn bucket_canonical_uri(&self) -> String {
        format!(
            "{}/{}",
            self.endpoint_path_prefix,
            percent_encode_segment(&self.config.bucket)
        )
    }

    async fn send_signed(
        &self,
        method: Method,
        canonical_uri: &str,
        query: &[(&str, &str)],
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> Result<reqwest::Response, Error> {
        let now = OffsetDateTime::now_utc();
        let signed = sign_request(
            &self.config,
            &self.host_header,
            method.as_str(),
            canonical_uri,
            query,
            content_type,
            &body,
            now,
        )?;

        let url = if signed.canonical_query.is_empty() {
            format!("{}{}", self.endpoint_origin, canonical_uri)
        } else {
            format!(
                "{}{}?{}",
                self.endpoint_origin, canonical_uri, signed.canonical_query
            )
        };

        let mut req = self
            .client
            .request(method, &url)
            .header("host", &self.host_header)
            .header("x-amz-date", &signed.amz_date)
            .header("x-amz-content-sha256", &signed.payload_hash)
            .header("authorization", &signed.authorization);

        if let Some(ct) = content_type {
            req = req.header("content-type", ct);
        }

        if !body.is_empty() {
            req = req.body(body);
        }

        req.send()
            .await
            .map_err(|err| Error::Storage(format!("S3 request failed: {err}")))
    }
}

async fn check_status(resp: reqwest::Response, op: &str) -> Result<reqwest::Response, Error> {
    let status = resp.status();
    if !status.is_success() {
        let _ = read_body_limited(resp, MAX_ERROR_BODY_BYTES).await;
        return Err(Error::Storage(format!(
            "S3 {op} failed with HTTP status {}",
            status.as_u16()
        )));
    }
    Ok(resp)
}

#[async_trait::async_trait]
impl BlobStore for S3BlobStore {
    async fn put(&self, key: &BlobKey, bytes: &[u8], content_type: &str) -> Result<(), Error> {
        let full_key = self.full_object_key(key.as_str());
        let uri = self.object_canonical_uri(&full_key);

        let resp = self
            .send_signed(Method::PUT, &uri, &[], Some(content_type), bytes.to_vec())
            .await?;
        let _ = check_status(resp, "PUT").await?;
        Ok(())
    }

    async fn get(&self, key: &BlobKey) -> Result<Option<(Vec<u8>, String)>, Error> {
        let full_key = self.full_object_key(key.as_str());
        let uri = self.object_canonical_uri(&full_key);

        let resp = self
            .send_signed(Method::GET, &uri, &[], None, Vec::new())
            .await?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let resp = check_status(resp, "GET").await?;

        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|val| val.to_str().ok())
            .filter(|val| !val.trim().is_empty())
            .unwrap_or(DEFAULT_CONTENT_TYPE)
            .to_string();

        let bytes = read_body_limited(resp, self.config.max_read_bytes).await?;
        Ok(Some((bytes, content_type)))
    }

    async fn delete(&self, key: &BlobKey) -> Result<(), Error> {
        let full_key = self.full_object_key(key.as_str());
        let obj_uri = self.object_canonical_uri(&full_key);
        let del_resp = self
            .send_signed(Method::DELETE, &obj_uri, &[], None, Vec::new())
            .await?;
        if del_resp.status() == StatusCode::NOT_FOUND {
            return Ok(());
        }
        let _ = check_status(del_resp, "DELETE").await?;
        Ok(())
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<BlobKey>, Error> {
        let full_prefix = self.full_object_key(prefix);
        let bucket_uri = self.bucket_canonical_uri();
        let mut continuation_token: Option<String> = None;
        let mut out = Vec::new();

        for _ in 0..MAX_LIST_PAGES {
            let mut query: Vec<(&str, &str)> = vec![("list-type", "2"), ("prefix", &full_prefix)];
            if let Some(ref token) = continuation_token {
                query.push(("continuation-token", token.as_str()));
            }

            let resp = self
                .send_signed(Method::GET, &bucket_uri, &query, None, Vec::new())
                .await?;
            let resp = check_status(resp, "ListObjectsV2").await?;

            let xml_bytes = read_body_limited(resp, MAX_LIST_XML_BYTES).await?;
            let xml = String::from_utf8(xml_bytes)
                .map_err(|err| Error::Storage(format!("S3 list response is not UTF-8: {err}")))?;

            for raw_key in extract_xml_tags(&xml, "Key") {
                let stripped = self.strip_config_prefix(&raw_key);
                if let Ok(key) = BlobKey::try_from(stripped) {
                    out.push(key);
                }
            }

            let truncated = extract_xml_tags(&xml, "IsTruncated")
                .first()
                .is_some_and(|val| val.eq_ignore_ascii_case("true"));
            if !truncated {
                return Ok(out);
            }
            continuation_token = extract_xml_tags(&xml, "NextContinuationToken")
                .into_iter()
                .next();
            if continuation_token.is_none() {
                return Ok(out);
            }
        }

        Err(Error::Storage(format!(
            "S3 list_prefix exceeded pagination limit ({MAX_LIST_PAGES} pages) for '{prefix}'"
        )))
    }

    async fn delete_prefix(&self, slug: &Slug) -> Result<(), Error> {
        let prefix = format!("{slug}/");
        for key in self.list_prefix(&prefix).await? {
            self.delete(&key).await?;
        }
        Ok(())
    }
}

struct SignedHeaders {
    amz_date: String,
    payload_hash: String,
    canonical_query: String,
    authorization: String,
}

#[allow(clippy::too_many_arguments)]
fn sign_request(
    config: &S3Config,
    host_header: &str,
    method: &str,
    canonical_uri: &str,
    query: &[(&str, &str)],
    content_type: Option<&str>,
    body: &[u8],
    now: OffsetDateTime,
) -> Result<SignedHeaders, Error> {
    let amz_date = now
        .format(AMZ_DATE_FORMAT)
        .map_err(|err| Error::Storage(format!("failed to format amz date: {err}")))?;
    let date_stamp = now
        .format(DATE_STAMP_FORMAT)
        .map_err(|err| Error::Storage(format!("failed to format date stamp: {err}")))?;

    let payload_hash = sha256_hex(body);

    let mut encoded_query: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (percent_encode_segment(k), percent_encode_segment(v)))
        .collect();
    encoded_query.sort();
    let canonical_query = encoded_query
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let mut headers: Vec<(&str, String)> = vec![
        ("host", host_header.to_string()),
        ("x-amz-content-sha256", payload_hash.clone()),
        ("x-amz-date", amz_date.clone()),
    ];
    if let Some(ct) = content_type {
        headers.push(("content-type", ct.trim().to_string()));
    }
    headers.sort_by(|a, b| a.0.cmp(b.0));

    let mut canonical_headers = String::new();
    for (k, v) in &headers {
        let _ = writeln!(canonical_headers, "{k}:{v}");
    }
    let signed_headers = headers
        .iter()
        .map(|(k, _)| *k)
        .collect::<Vec<_>>()
        .join(";");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let canonical_request_hash = sha256_hex(canonical_request.as_bytes());

    let scope = format!("{date_stamp}/{}/s3/aws4_request", config.region);
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_request_hash}");

    let k_secret = format!("AWS4{}", config.secret_access_key.as_str());
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, config.region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, b"s3")?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        config.access_key_id
    );

    Ok(SignedHeaders {
        amz_date,
        payload_hash,
        canonical_query,
        authorization,
    })
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], Error> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|_| Error::InvalidConfig("failed to initialize SigV4 HMAC".to_string()))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

fn percent_encode_path(path: &str) -> String {
    path.split('/')
        .map(percent_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn percent_encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(char::from(*byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn extract_xml_tags(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut values = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after_open = &rest[start + open.len()..];
        let Some(end) = after_open.find(&close) else {
            break;
        };
        let raw = &after_open[..end];
        values.push(unescape_xml(raw));
        rest = &after_open[end + close.len()..];
    }
    values
}

fn unescape_xml(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    input
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn test_config() -> S3Config {
        S3Config {
            endpoint: "https://s3.example.test".to_string(),
            bucket: "twenty-bucket".to_string(),
            region: "us-east-1".to_string(),
            access_key_id: "AKIAEXAMPLE".to_string(),
            secret_access_key: SecretString::new("super-secret-key-value").expect("secret"),
            prefix: None,
            connect_timeout_secs: 5,
            request_timeout_secs: 15,
            max_read_bytes: DEFAULT_MAX_READ_BYTES,
        }
    }

    #[test]
    fn debug_redacts_secret_access_key() {
        let cfg = test_config();
        let cfg_debug = format!("{cfg:?}");
        assert!(!cfg_debug.contains("super-secret-key-value"));
        assert!(cfg_debug.contains("[REDACTED]"));

        let store = S3BlobStore::new(cfg).expect("store");
        let store_debug = format!("{store:?}");
        assert!(!store_debug.contains("super-secret-key-value"));
        assert!(store_debug.contains("[REDACTED]"));
    }

    #[test]
    fn sigv4_signature_is_deterministic_and_well_formed() {
        let cfg = test_config();
        let now = OffsetDateTime::from_unix_timestamp(1_700_000_000).expect("timestamp");
        let signed = sign_request(
            &cfg,
            "s3.example.test",
            "PUT",
            "/twenty-bucket/demo/index.html",
            &[],
            Some("text/html"),
            b"<h1>hello</h1>",
            now,
        )
        .expect("sign");

        assert!(signed.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20231114/us-east-1/s3/aws4_request"
        ));
        assert!(signed
            .authorization
            .contains("SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date"));
        assert_eq!(signed.amz_date, "20231114T221320Z");
    }

    #[test]
    fn rejects_invalid_config_fields() {
        let mut cfg = test_config();
        cfg.endpoint = "file:///etc/passwd".to_string();
        assert!(matches!(
            S3BlobStore::new(cfg),
            Err(Error::InvalidConfig(_))
        ));

        let mut empty_region = test_config();
        empty_region.region = "   ".to_string();
        assert!(matches!(
            S3BlobStore::new(empty_region),
            Err(Error::InvalidConfig(_))
        ));
    }

    #[test]
    fn xml_key_extraction_handles_double_escaped_entities() {
        let xml = "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>demo/index.html</Key></Contents><Contents><Key>demo/a&amp;b.js</Key></Contents><Contents><Key>demo/a&amp;lt;b.js</Key></Contents></ListBucketResult>";
        assert_eq!(
            extract_xml_tags(xml, "Key"),
            vec!["demo/index.html", "demo/a&b.js", "demo/a&lt;b.js"]
        );
        assert_eq!(extract_xml_tags(xml, "IsTruncated"), vec!["false"]);
    }
}
