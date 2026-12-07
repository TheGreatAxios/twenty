use crate::{Error, Plugin, PluginContext};
use serde::Serialize;
use serde_json::{json, Value as JsonValue};

use super::util::{encode_json_response, validate_empty_body};

const ID_PLUGIN_ID: &str = "id";

/// Identity plugin exposing the authenticated caller principal to granted artifacts.
#[derive(Debug, Default, Clone, Copy)]
pub struct IdPlugin;

impl IdPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[derive(Debug, Serialize)]
struct MeResponse {
    authenticated: bool,
    id: Option<String>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for IdPlugin {
    fn id(&self) -> &'static str {
        ID_PLUGIN_ID
    }

    fn capabilities_schema(&self, _policy: &JsonValue) -> JsonValue {
        json!({
            "methods": {
                "me": {
                    "description": "Returns the caller authentication status and principal identifier.",
                    "input": {},
                    "output": {
                        "authenticated": "boolean",
                        "id": "string | null"
                    }
                }
            }
        })
    }

    async fn handle(
        &self,
        ctx: PluginContext,
        method: &str,
        body: &[u8],
    ) -> Result<Vec<u8>, Error> {
        match method {
            "me" => {
                validate_empty_body(body)?;
                let response = MeResponse {
                    authenticated: ctx.principal.is_some(),
                    id: ctx.principal.map(|principal| principal.id),
                };
                encode_json_response(&response)
            }
            _ => Err(Error::NotFound(format!(
                "unknown method '{method}' on plugin '{ID_PLUGIN_ID}'"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{CallerKind, Principal, Slug};

    use super::*;

    fn ctx_with_principal(principal: Option<Principal>) -> PluginContext {
        PluginContext {
            slug: Slug::try_from("demo-app").expect("slug"),
            owner: "owner@example.com".to_string(),
            principal,
            caller: CallerKind::Viewer,
            grant_policy: json!({}),
        }
    }

    #[tokio::test]
    async fn me_returns_authenticated_and_unauthenticated_states() {
        let plugin = IdPlugin::new();

        let authed_bytes = plugin
            .handle(
                ctx_with_principal(Some(Principal {
                    id: "alice@example.com".to_string(),
                })),
                "me",
                b"{}",
            )
            .await
            .expect("authed call");
        let authed: JsonValue = serde_json::from_slice(&authed_bytes).expect("json");
        assert_eq!(
            authed,
            json!({ "authenticated": true, "id": "alice@example.com" })
        );

        let anon_bytes = plugin
            .handle(ctx_with_principal(None), "me", b"")
            .await
            .expect("unauthed call");
        let anon: JsonValue = serde_json::from_slice(&anon_bytes).expect("json");
        assert_eq!(anon, json!({ "authenticated": false, "id": null }));

        assert!(plugin
            .capabilities_schema(&json!({}))
            .get("methods")
            .is_some());
    }
}
