use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;

#[cfg(not(target_arch = "wasm32"))]
use crate::SystemClock;
use crate::{DynClock, DynMemberStore, Email, Error, Plugin, PluginContext};
use serde::Deserialize;
use serde_json::{json, Value as JsonValue};

use super::util::{decode_json_body, encode_json_response, validate_empty_body};

const INVITES_PLUGIN_ID: &str = "invites";

/// Admin-only plugin for managing the permanent member email allowlist via [`crate::MemberStore`].
#[derive(Clone)]
pub struct InvitesPlugin {
    members: DynMemberStore,
    admin_owners: Vec<Email>,
    clock: DynClock,
}

impl fmt::Debug for InvitesPlugin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvitesPlugin")
            .field("admin_owners", &self.admin_owners)
            .finish_non_exhaustive()
    }
}

impl InvitesPlugin {
    #[cfg(not(target_arch = "wasm32"))]
    pub fn new(members: DynMemberStore, admin_owners: Vec<Email>) -> Self {
        Self::new_with_clock(members, admin_owners, Arc::new(SystemClock))
    }

    pub fn new_with_clock(
        members: DynMemberStore,
        admin_owners: Vec<Email>,
        clock: DynClock,
    ) -> Self {
        Self {
            members,
            admin_owners,
            clock,
        }
    }

    fn is_admin_email(&self, candidate: &str) -> bool {
        let normalized = candidate.trim().to_ascii_lowercase();
        self.admin_owners
            .iter()
            .any(|admin| admin.as_str() == normalized)
    }

    fn require_admin(&self, ctx: &PluginContext) -> Result<(), Error> {
        let Some(principal) = &ctx.principal else {
            return Err(Error::Forbidden(
                "admin authentication required to manage invites".to_string(),
            ));
        };
        if !self.is_admin_email(&principal.id) {
            return Err(Error::Forbidden(
                "caller is not an authorized site admin".to_string(),
            ));
        }
        if !self.is_admin_email(&ctx.owner) {
            return Err(Error::Forbidden(
                "artifact owner is not an authorized site admin".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteAddRequest {
    email: Email,
    #[serde(default = "default_role")]
    role: String,
    #[serde(default)]
    scopes: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteRemoveRequest {
    email: Email,
}

fn default_role() -> String {
    "member".to_string()
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for InvitesPlugin {
    fn id(&self) -> &'static str {
        INVITES_PLUGIN_ID
    }

    fn capabilities_schema(&self, _policy: &JsonValue) -> JsonValue {
        json!({
            "admin_only": true,
            "methods": {
                "list": {
                    "description": "Lists all allowlisted member emails, roles, and scopes.",
                    "input": {}
                },
                "add": {
                    "description": "Adds or updates an allowlisted email address.",
                    "input": { "email": "string", "role": "string?", "scopes": "string[]?" }
                },
                "remove": {
                    "description": "Removes an email address from the allowlist.",
                    "input": { "email": "string" }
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
        self.require_admin(&ctx)?;

        match method {
            "list" => {
                validate_empty_body(body)?;
                let members = self.members.list_members().await?;
                encode_json_response(&json!({ "members": members }))
            }
            "add" => {
                let req: InviteAddRequest = decode_json_body(body)?;
                let role = req.role.trim();
                if role.is_empty() {
                    return Err(Error::InvalidInput(
                        "member role must not be empty".to_string(),
                    ));
                }
                let now = self.clock.now_unix();
                self.members
                    .add_member(&req.email, role, &req.scopes, now)
                    .await?;
                encode_json_response(&json!({
                    "ok": true,
                    "email": req.email,
                    "role": role,
                    "scopes": req.scopes,
                }))
            }
            "remove" => {
                let req: InviteRemoveRequest = decode_json_body(body)?;
                let removed = self.members.remove_member(&req.email).await?;
                encode_json_response(&json!({
                    "removed": removed,
                    "email": req.email,
                }))
            }
            _ => Err(Error::NotFound(format!(
                "unknown method '{method}' on plugin '{INVITES_PLUGIN_ID}'"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{CallerKind, InMemoryMemberStore, MemberStore, Principal, Slug};

    use super::*;

    fn ctx(owner: &str, principal: Option<&str>) -> PluginContext {
        PluginContext {
            slug: Slug::try_from("admin").expect("slug"),
            owner: owner.to_string(),
            principal: principal.map(|id| Principal { id: id.to_string() }),
            caller: CallerKind::Viewer,
            grant_policy: json!({}),
        }
    }

    #[tokio::test]
    async fn admin_add_list_remove_and_non_admin_forbidden() {
        let store = Arc::new(InMemoryMemberStore::new());
        let admin_email = Email::try_from("admin@example.com").expect("email");
        let plugin = InvitesPlugin::new(store.clone(), vec![admin_email]);

        let non_admin_err = plugin
            .handle(
                ctx("admin@example.com", Some("viewer@example.com")),
                "list",
                b"{}",
            )
            .await
            .expect_err("non-admin must fail");
        assert_eq!(non_admin_err.status_code(), 403);

        let non_admin_owner_err = plugin
            .handle(
                ctx("attacker@example.com", Some("admin@example.com")),
                "list",
                b"{}",
            )
            .await
            .expect_err("non-admin artifact owner must fail");
        assert_eq!(non_admin_owner_err.status_code(), 403);

        let anon_err = plugin
            .handle(ctx("admin@example.com", None), "list", b"{}")
            .await
            .expect_err("anon must fail");
        assert_eq!(anon_err.status_code(), 403);

        let add_body = serde_json::to_vec(&json!({
            "email": "Bob@Example.com",
            "role": "editor",
            "scopes": ["publish", "read"]
        }))
        .expect("add body");
        plugin
            .handle(
                ctx("Admin@Example.com", Some("Admin@Example.com")),
                "add",
                &add_body,
            )
            .await
            .expect("admin add");
        let bob = Email::try_from("bob@example.com").expect("bob");
        assert!(store.is_member(&bob).await.expect("is_member"));

        let list_res: JsonValue = serde_json::from_slice(
            &plugin
                .handle(
                    ctx("admin@example.com", Some("admin@example.com")),
                    "list",
                    b"{}",
                )
                .await
                .expect("admin list"),
        )
        .expect("json");
        let first_member = list_res
            .get("members")
            .and_then(|m| m.get(0))
            .expect("first member");
        assert_eq!(first_member.get("email"), Some(&json!("bob@example.com")));
        assert_eq!(first_member.get("role"), Some(&json!("editor")));
        assert_eq!(
            first_member.get("scopes"),
            Some(&json!(["publish", "read"]))
        );

        let remove_body = serde_json::to_vec(&json!({ "email": "bob@example.com" })).expect("rm");
        let rm_res: JsonValue = serde_json::from_slice(
            &plugin
                .handle(
                    ctx("admin@example.com", Some("admin@example.com")),
                    "remove",
                    &remove_body,
                )
                .await
                .expect("admin remove"),
        )
        .expect("json");
        assert_eq!(rm_res.get("removed"), Some(&json!(true)));
        assert!(!store.is_member(&bob).await.expect("removed"));
    }
}
