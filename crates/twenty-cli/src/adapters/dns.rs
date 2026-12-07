use twenty_core::{
    parse_doh_txt_match, DomainVerifier, Error, DEFAULT_DOH_ENDPOINT, DOH_MAX_RESPONSE_BYTES,
};

use super::http_util::{build_http_client, read_body_limited, validate_http_url};

const DOH_TIMEOUT_SECS: u64 = 5;

/// DNS-over-HTTPS TXT verifier using RFC 8484 JSON `DoH` responses.
#[derive(Debug, Clone)]
pub struct DohDomainVerifier {
    client: reqwest::Client,
    endpoint: reqwest::Url,
}

impl DohDomainVerifier {
    pub fn new() -> Result<Self, Error> {
        Self::with_endpoint(DEFAULT_DOH_ENDPOINT)
    }

    pub fn with_endpoint(endpoint: &str) -> Result<Self, Error> {
        let parsed = validate_http_url(endpoint, "doh_endpoint")?;
        let client = build_http_client(DOH_TIMEOUT_SECS, DOH_TIMEOUT_SECS, "DoH")?;
        Ok(Self {
            client,
            endpoint: parsed,
        })
    }
}

#[async_trait::async_trait]
impl DomainVerifier for DohDomainVerifier {
    async fn has_txt_record(&self, txt_host: &str, expected_value: &str) -> Result<bool, Error> {
        let mut url = self.endpoint.clone();
        url.query_pairs_mut()
            .append_pair("name", txt_host)
            .append_pair("type", "TXT");

        let response = self
            .client
            .get(url)
            .header(reqwest::header::ACCEPT, "application/dns-json")
            .send()
            .await
            .map_err(|err| {
                Error::Storage(format!("DoH TXT lookup failed for {txt_host}: {err}"))
            })?;

        if !response.status().is_success() {
            return Err(Error::Storage(format!(
                "DoH TXT lookup returned HTTP {} for {txt_host}",
                response.status()
            )));
        }

        let body = read_body_limited(response, DOH_MAX_RESPONSE_BYTES).await?;
        parse_doh_txt_match(&body, expected_value)
    }
}
