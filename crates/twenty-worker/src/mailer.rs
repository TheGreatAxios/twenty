use serde::Serialize;
use twenty_core::{Error, Mailer, SecretString};
use wasm_bindgen::JsValue;
use worker::{Fetch, Headers, Method, Request, RequestInit, Url};

#[derive(Serialize)]
struct WebhookMailPayload<'a> {
    from: &'a str,
    to: &'a str,
    subject: &'a str,
    text: &'a str,
}

/// Cloudflare Workers HTTP webhook mailer posting JSON `{ "from", "to", "subject", "text" }`
/// with `Authorization: Bearer <token>` via `worker::Fetch`.
#[derive(Debug, Clone)]
pub(crate) struct WorkerWebhookMailer {
    url: String,
    token: SecretString,
    from: String,
}

impl WorkerWebhookMailer {
    pub(crate) fn new(
        url: &str,
        token: SecretString,
        from: impl Into<String>,
    ) -> Result<Self, Error> {
        let from = from.into();
        if from.trim().is_empty() {
            return Err(Error::InvalidConfig(
                "webhook mailer 'from' address must not be empty".to_string(),
            ));
        }
        let parsed = Url::parse(url.trim())
            .map_err(|err| Error::InvalidConfig(format!("invalid webhook mailer URL: {err}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(Error::InvalidConfig(
                "webhook mailer URL must use http or https scheme".to_string(),
            ));
        }
        Ok(Self {
            url: parsed.into(),
            token,
            from,
        })
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Mailer for WorkerWebhookMailer {
    async fn send(&self, to: &str, subject: &str, body: &str) -> Result<(), Error> {
        let payload = WebhookMailPayload {
            from: &self.from,
            to,
            subject,
            text: body,
        };
        let encoded = serde_json::to_string(&payload)
            .map_err(|err| Error::Storage(format!("failed to encode mailer payload: {err}")))?;

        let headers = Headers::new();
        headers
            .set("Content-Type", "application/json")
            .map_err(|err| Error::Storage(format!("failed to set mailer header: {err}")))?;
        headers
            .set("Authorization", &format!("Bearer {}", self.token.as_str()))
            .map_err(|err| Error::Storage(format!("failed to set mailer auth header: {err}")))?;

        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(JsValue::from_str(&encoded)));
        let req = Request::new_with_init(&self.url, &init)
            .map_err(|err| Error::Storage(format!("failed to build mailer request: {err}")))?;

        let resp = Fetch::Request(req)
            .send()
            .await
            .map_err(|err| Error::Storage(format!("webhook mailer request failed: {err}")))?;
        let status = resp.status_code();
        if !(200..300).contains(&status) {
            return Err(Error::Storage(format!(
                "webhook mailer rejected email with HTTP status {status}"
            )));
        }
        Ok(())
    }
}
