use serde::Deserialize;
use serde_json::{json, Value as JsonValue};

use crate::traits::Plugin;
use crate::types::{Artifact, Error, PublishRequest, Visibility};
use crate::validate::{is_valid_dns_label, MAX_DOMAIN_LEN};

pub const STRICT_CSP: &str = "default-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; base-uri 'none'; frame-ancestors 'self'; form-action 'none'";
pub const GRANTED_CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'self'; form-action 'self'";

const IMMUTABLE_CACHE_THRESHOLD_SECONDS: u32 = 86_400;
const MAX_CACHE_MAX_AGE_SECONDS: u32 = 31_536_000;

#[derive(Debug, Default, Clone, Copy)]
pub struct SecurityHeadersPlugin;

impl SecurityHeadersPlugin {
    pub fn new() -> Self {
        Self
    }
}

pub fn validate_csp_origin(origin: &str) -> Result<(), Error> {
    if origin.is_empty()
        || origin
            .bytes()
            .any(|b| !b.is_ascii_graphic() || matches!(b, b';' | b',' | b'\'' | b'"' | b'*'))
    {
        return Err(Error::InvalidInput(format!(
            "invalid security-headers origin '{origin}': contains disallowed CSP characters"
        )));
    }

    let (is_http, authority) = if let Some(rest) = origin.strip_prefix("https://") {
        (false, rest)
    } else if let Some(rest) = origin.strip_prefix("http://") {
        (true, rest)
    } else {
        return Err(Error::InvalidInput(format!(
            "invalid security-headers origin '{origin}': must use https:// or http://localhost"
        )));
    };

    if authority.is_empty() || authority.contains(['/', '?', '#', '@', '\\']) {
        return Err(Error::InvalidInput(format!(
            "invalid security-headers origin '{origin}': must not contain path, query, fragment, or userinfo"
        )));
    }

    let host = if let Some((h, port_str)) = authority.split_once(':') {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidInput(format!(
                "invalid security-headers origin '{origin}': invalid port"
            )));
        }
        let port = port_str.parse::<u16>().map_err(|_| {
            Error::InvalidInput(format!(
                "invalid security-headers origin '{origin}': port out of range"
            ))
        })?;
        if port == 0 {
            return Err(Error::InvalidInput(format!(
                "invalid security-headers origin '{origin}': port must be non-zero"
            )));
        }
        h
    } else {
        authority
    };

    if host.is_empty() || host.len() > MAX_DOMAIN_LEN {
        return Err(Error::InvalidInput(format!(
            "invalid security-headers origin '{origin}': invalid host"
        )));
    }

    for label in host.split('.') {
        if !is_valid_dns_label(label) {
            return Err(Error::InvalidInput(format!(
                "invalid security-headers origin '{origin}': invalid host label"
            )));
        }
    }

    if is_http {
        let lower_host = host.to_ascii_lowercase();
        if lower_host != "localhost" && !lower_host.ends_with(".localhost") {
            return Err(Error::InvalidInput(format!(
                "invalid security-headers origin '{origin}': http:// is only allowed for localhost"
            )));
        }
    }

    Ok(())
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawSecurityHeadersPolicy {
    origins: Option<Vec<String>>,
    frame_ancestors: Option<Vec<String>>,
    indexable: bool,
    unsafe_eval: bool,
    cache_max_age: Option<u32>,
}

#[derive(Default)]
struct SecurityHeadersPolicy {
    origins: Vec<String>,
    frame_ancestors: Vec<String>,
    indexable: bool,
    unsafe_eval: bool,
    cache_max_age: Option<u32>,
}

fn validate_and_dedup_origins(entries: Option<Vec<String>>) -> Result<Vec<String>, Error> {
    let Some(entries) = entries else {
        return Ok(Vec::new());
    };
    let mut origins = Vec::with_capacity(entries.len());
    for origin in entries {
        validate_csp_origin(&origin)?;
        if !origins.iter().any(|existing| existing == &origin) {
            origins.push(origin);
        }
    }
    Ok(origins)
}

fn parse_security_headers_policy(policy: &JsonValue) -> Result<SecurityHeadersPolicy, Error> {
    let raw: RawSecurityHeadersPolicy = serde_json::from_value(policy.clone()).map_err(|err| {
        Error::InvalidInput(format!("invalid security-headers grant policy: {err}"))
    })?;

    let origins = validate_and_dedup_origins(raw.origins)?;
    let frame_ancestors = validate_and_dedup_origins(raw.frame_ancestors)?;

    if let Some(secs) = raw.cache_max_age {
        if secs > MAX_CACHE_MAX_AGE_SECONDS {
            return Err(Error::InvalidInput(format!(
                "security-headers grant 'cache_max_age' must be between 0 and {MAX_CACHE_MAX_AGE_SECONDS}"
            )));
        }
    }

    Ok(SecurityHeadersPolicy {
        origins,
        frame_ancestors,
        indexable: raw.indexable,
        unsafe_eval: raw.unsafe_eval,
        cache_max_age: raw.cache_max_age,
    })
}

fn split_csp_directives(csp: &str) -> Vec<String> {
    csp.split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
}

fn replace_csp_directive(csp: &str, directive: &str, value: &str) -> String {
    let mut parts = split_csp_directives(csp);

    let mut found = false;
    for part in &mut parts {
        if part.split_whitespace().next() == Some(directive) {
            *part = format!("{directive} {value}");
            found = true;
            break;
        }
    }
    if !found {
        parts.push(format!("{directive} {value}"));
    }
    parts.join("; ")
}

pub fn append_csp_directive_tokens(csp: &str, directive: &str, tokens: &[&str]) -> String {
    if tokens.is_empty() {
        return csp.to_string();
    }

    let mut parts = split_csp_directives(csp);

    let mut found = false;
    for part in &mut parts {
        let mut iter = part.split_whitespace();
        if iter.next() == Some(directive) {
            let existing: Vec<&str> = iter.collect();
            let mut additions: Vec<&str> = Vec::new();
            for &token in tokens {
                if !existing.contains(&token) && !additions.contains(&token) {
                    additions.push(token);
                }
            }
            if !additions.is_empty() {
                part.push(' ');
                part.push_str(&additions.join(" "));
            }
            found = true;
            break;
        }
    }

    if !found {
        let mut values = vec!["'self'"];
        for &token in tokens {
            if !values.contains(&token) {
                values.push(token);
            }
        }
        parts.push(format!("{directive} {}", values.join(" ")));
    }

    parts.join("; ")
}

fn apply_csp_policy(csp: &str, policy: &SecurityHeadersPolicy) -> String {
    let mut updated = if policy.origins.is_empty() {
        csp.to_string()
    } else {
        let refs: Vec<&str> = policy.origins.iter().map(String::as_str).collect();
        let updated = append_csp_directive_tokens(csp, "script-src", &refs);
        let updated = append_csp_directive_tokens(&updated, "style-src", &refs);
        append_csp_directive_tokens(&updated, "connect-src", &refs)
    };
    if policy.unsafe_eval {
        updated = append_csp_directive_tokens(&updated, "script-src", &["'unsafe-eval'"]);
    }
    if !policy.frame_ancestors.is_empty() {
        let value = format!("'self' {}", policy.frame_ancestors.join(" "));
        updated = replace_csp_directive(&updated, "frame-ancestors", &value);
    }
    updated
}

fn push_header_if_absent(headers: &mut Vec<(String, String)>, name: &str, value: String) {
    if !headers
        .iter()
        .any(|(existing, _)| existing.eq_ignore_ascii_case(name))
    {
        headers.push((name.to_string(), value));
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl Plugin for SecurityHeadersPlugin {
    fn id(&self) -> &'static str {
        "security-headers"
    }

    async fn before_publish(&self, req: &mut PublishRequest) -> Result<(), Error> {
        if let Some(policy) = req.grants.get(self.id()) {
            parse_security_headers_policy(policy)?;
        }
        Ok(())
    }

    fn capabilities_schema(&self, policy: &JsonValue) -> JsonValue {
        let parsed = parse_security_headers_policy(policy).unwrap_or_default();
        json!({
            "description": "Configures response security headers, optional search-engine indexing, optional frame embedding, optional public caching, and optional cross-origin CSP allowlist.",
            "policy": {
                "origins": "string[]?",
                "frame_ancestors": "string[]?",
                "indexable": "boolean?",
                "unsafe_eval": "boolean?",
                "cache_max_age": "integer?"
            },
            "origins": parsed.origins,
            "frame_ancestors": parsed.frame_ancestors,
            "indexable": parsed.indexable,
            "unsafe_eval": parsed.unsafe_eval,
            "cache_max_age": parsed.cache_max_age,
        })
    }

    async fn before_serve(
        &self,
        artifact: &Artifact,
        headers: &mut Vec<(String, String)>,
    ) -> Result<(), Error> {
        let parsed = if let Some(policy) = artifact.grants.get(self.id()) {
            parse_security_headers_policy(policy)?
        } else {
            SecurityHeadersPolicy::default()
        };

        let has_capability_grants = artifact.grants.keys().any(|k| k != self.id());
        let base_csp = if has_capability_grants {
            GRANTED_CSP
        } else {
            STRICT_CSP
        };

        if let Some((_, existing_csp)) = headers
            .iter_mut()
            .find(|(existing, _)| existing.eq_ignore_ascii_case("Content-Security-Policy"))
        {
            if !parsed.origins.is_empty()
                || !parsed.frame_ancestors.is_empty()
                || parsed.unsafe_eval
            {
                *existing_csp = apply_csp_policy(existing_csp, &parsed);
            }
        } else {
            headers.push((
                "Content-Security-Policy".to_string(),
                apply_csp_policy(base_csp, &parsed),
            ));
        }

        push_header_if_absent(headers, "X-Content-Type-Options", "nosniff".to_string());
        push_header_if_absent(headers, "Referrer-Policy", "no-referrer".to_string());

        if !parsed.indexable {
            push_header_if_absent(headers, "X-Robots-Tag", "noindex".to_string());
        }

        if artifact.visibility == Visibility::Public {
            push_header_if_absent(headers, "Access-Control-Allow-Origin", "*".to_string());
            push_header_if_absent(
                headers,
                "Cross-Origin-Resource-Policy",
                "cross-origin".to_string(),
            );

            if let Some(max_age) = parsed.cache_max_age {
                let value = if max_age == 0 {
                    "no-store".to_string()
                } else if max_age >= IMMUTABLE_CACHE_THRESHOLD_SECONDS {
                    format!("public, max-age={max_age}, immutable")
                } else {
                    format!("public, max-age={max_age}")
                };
                push_header_if_absent(headers, "Cache-Control", value);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::types::PublishAsset;
    use crate::validate::{AssetPath, Slug};

    fn sample_artifact(visibility: Visibility, grants: BTreeMap<String, JsonValue>) -> Artifact {
        Artifact {
            slug: Slug::try_from("ui").expect("valid slug"),
            content_type: "text/html".to_string(),
            size_bytes: 12,
            visibility,
            owner: "alice".to_string(),
            grants,
            created_at: 1_700_000_000,
        }
    }

    fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn append_csp_directive_tokens_deduplicates_self_and_repeated_tokens() {
        let added = append_csp_directive_tokens(
            "default-src 'none'",
            "script-src",
            &["'self'", "https://a.test", "https://a.test"],
        );
        assert_eq!(
            added,
            "default-src 'none'; script-src 'self' https://a.test"
        );

        let merged = append_csp_directive_tokens(
            "script-src 'self'",
            "script-src",
            &["'self'", "https://a.test", "https://a.test"],
        );
        assert_eq!(merged, "script-src 'self' https://a.test");
    }

    #[tokio::test]
    async fn cors_headers_only_emitted_for_public_artifacts() {
        let plugin = SecurityHeadersPlugin::new();

        let public_artifact = sample_artifact(Visibility::Public, BTreeMap::new());
        let mut public_headers = Vec::new();
        plugin
            .before_serve(&public_artifact, &mut public_headers)
            .await
            .expect("public before_serve");
        assert_eq!(
            header_value(&public_headers, "access-control-allow-origin"),
            Some("*")
        );
        assert_eq!(
            header_value(&public_headers, "cross-origin-resource-policy"),
            Some("cross-origin")
        );

        let private_artifact = sample_artifact(Visibility::Private, BTreeMap::new());
        let mut private_headers = Vec::new();
        plugin
            .before_serve(&private_artifact, &mut private_headers)
            .await
            .expect("private before_serve");
        assert!(header_value(&private_headers, "access-control-allow-origin").is_none());
        assert!(header_value(&private_headers, "cross-origin-resource-policy").is_none());

        let signed_artifact = sample_artifact(
            Visibility::Signed {
                expires_at: 1_700_003_600,
            },
            BTreeMap::new(),
        );
        let mut signed_headers = Vec::new();
        plugin
            .before_serve(&signed_artifact, &mut signed_headers)
            .await
            .expect("signed before_serve");
        assert!(header_value(&signed_headers, "access-control-allow-origin").is_none());
        assert!(header_value(&signed_headers, "cross-origin-resource-policy").is_none());
    }

    #[tokio::test]
    async fn valid_origins_extend_script_style_and_connect_csp() {
        let plugin = SecurityHeadersPlugin::new();
        let mut grants = BTreeMap::new();
        grants.insert(
            "security-headers".to_string(),
            json!({
                "origins": [
                    "https://kit.twenty.sh",
                    "http://kit.localhost:8787"
                ]
            }),
        );

        let mut req = PublishRequest {
            slug: Slug::try_from("ui").expect("valid slug"),
            visibility: Visibility::Public,
            grants: grants.clone(),
            assets: vec![PublishAsset {
                path: AssetPath::try_from("index.html").expect("valid path"),
                content_type: "text/html".to_string(),
                bytes: b"<h1>hi</h1>".to_vec(),
            }],
        };
        plugin
            .before_publish(&mut req)
            .await
            .expect("valid origins accepted at publish");

        let artifact = sample_artifact(Visibility::Public, grants);
        let mut headers = Vec::new();
        plugin
            .before_serve(&artifact, &mut headers)
            .await
            .expect("valid origins served");

        let csp = header_value(&headers, "Content-Security-Policy").expect("csp header");
        assert!(csp.contains("script-src 'self' https://kit.twenty.sh http://kit.localhost:8787"));
        assert!(!csp.contains("script-src 'self' 'unsafe-inline'"));
        assert!(csp.contains(
            "style-src 'self' 'unsafe-inline' https://kit.twenty.sh http://kit.localhost:8787"
        ));
        assert!(csp.contains("connect-src 'self' https://kit.twenty.sh http://kit.localhost:8787"));
        assert!(csp.contains("frame-ancestors 'self'"));
        assert!(csp.contains("base-uri 'none'"));

        let mut pre_existing = vec![(
            "Content-Security-Policy".to_string(),
            "default-src 'self'; script-src 'self'".to_string(),
        )];
        plugin
            .before_serve(&artifact, &mut pre_existing)
            .await
            .expect("merge into existing CSP");
        let merged = header_value(&pre_existing, "Content-Security-Policy").expect("merged csp");
        assert!(
            merged.contains("script-src 'self' https://kit.twenty.sh http://kit.localhost:8787")
        );
        assert!(
            merged.contains("connect-src 'self' https://kit.twenty.sh http://kit.localhost:8787")
        );

        let schema = plugin.capabilities_schema(
            artifact
                .grants
                .get("security-headers")
                .expect("security-headers grant"),
        );
        assert_eq!(
            schema
                .get("policy")
                .and_then(|p| p.get("origins"))
                .and_then(JsonValue::as_str),
            Some("string[]?")
        );
    }

    #[tokio::test]
    async fn invalid_origins_are_rejected_at_publish_and_serve() {
        let plugin = SecurityHeadersPlugin::new();
        for bad_origin in [
            "*",
            "http://example.test",
            "https://example.com; script-src *",
            "https://example.com/path",
            "https://example.com?q=1",
            "https://example.com#frag",
            "https://user@example.com",
            "https://*.twenty.sh",
            "http://notlocalhost:8787",
            "https://example.com:0",
            "",
        ] {
            let mut grants = BTreeMap::new();
            grants.insert(
                "security-headers".to_string(),
                json!({ "origins": [bad_origin] }),
            );

            let mut req = PublishRequest {
                slug: Slug::try_from("ui").expect("valid slug"),
                visibility: Visibility::Public,
                grants: grants.clone(),
                assets: vec![PublishAsset {
                    path: AssetPath::try_from("index.html").expect("valid path"),
                    content_type: "text/html".to_string(),
                    bytes: b"<h1>hi</h1>".to_vec(),
                }],
            };
            let pub_err = plugin
                .before_publish(&mut req)
                .await
                .expect_err("bad origin must fail before_publish");
            assert!(
                matches!(pub_err, Error::InvalidInput(_)),
                "expected InvalidInput for {bad_origin:?}, got {pub_err:?}"
            );

            let artifact = sample_artifact(Visibility::Public, grants);
            let mut headers = Vec::new();
            let serve_err = plugin
                .before_serve(&artifact, &mut headers)
                .await
                .expect_err("bad origin must fail before_serve");
            assert!(
                matches!(serve_err, Error::InvalidInput(_)),
                "expected InvalidInput for {bad_origin:?}, got {serve_err:?}"
            );
        }
    }

    #[tokio::test]
    async fn indexable_opt_in_controls_robots_header_and_validates_type() {
        let plugin = SecurityHeadersPlugin::new();

        let default_artifact = sample_artifact(Visibility::Public, BTreeMap::new());
        let mut default_headers = Vec::new();
        plugin
            .before_serve(&default_artifact, &mut default_headers)
            .await
            .expect("default before_serve");
        assert_eq!(
            header_value(&default_headers, "x-robots-tag"),
            Some("noindex")
        );

        let mut indexable_grants = BTreeMap::new();
        indexable_grants.insert("security-headers".to_string(), json!({ "indexable": true }));
        let mut ok_req = PublishRequest {
            slug: Slug::try_from("blog").expect("valid slug"),
            visibility: Visibility::Public,
            grants: indexable_grants.clone(),
            assets: vec![PublishAsset {
                path: AssetPath::try_from("index.html").expect("valid path"),
                content_type: "text/html".to_string(),
                bytes: b"<h1>blog</h1>".to_vec(),
            }],
        };
        plugin
            .before_publish(&mut ok_req)
            .await
            .expect("indexable: true must pass before_publish");

        let indexable_artifact = sample_artifact(Visibility::Public, indexable_grants.clone());
        let mut indexable_headers = Vec::new();
        plugin
            .before_serve(&indexable_artifact, &mut indexable_headers)
            .await
            .expect("indexable before_serve");
        assert!(header_value(&indexable_headers, "x-robots-tag").is_none());

        let schema = plugin.capabilities_schema(
            indexable_grants
                .get("security-headers")
                .expect("security-headers grant"),
        );
        assert_eq!(
            schema
                .get("policy")
                .and_then(|p| p.get("indexable"))
                .and_then(JsonValue::as_str),
            Some("boolean?")
        );
        assert_eq!(
            schema.get("indexable").and_then(JsonValue::as_bool),
            Some(true)
        );

        let mut bad_grants = BTreeMap::new();
        bad_grants.insert(
            "security-headers".to_string(),
            json!({ "indexable": "yes" }),
        );
        let mut bad_req = PublishRequest {
            slug: Slug::try_from("blog").expect("valid slug"),
            visibility: Visibility::Public,
            grants: bad_grants,
            assets: vec![PublishAsset {
                path: AssetPath::try_from("index.html").expect("valid path"),
                content_type: "text/html".to_string(),
                bytes: b"<h1>blog</h1>".to_vec(),
            }],
        };
        let err = plugin
            .before_publish(&mut bad_req)
            .await
            .expect_err("non-boolean indexable must fail before_publish");
        assert_eq!(err.status_code(), 400);
        assert!(matches!(err, Error::InvalidInput(_)));
    }

    #[tokio::test]
    async fn frame_ancestors_and_cache_max_age_guardrails() {
        let plugin = SecurityHeadersPlugin::new();
        let make_req = |policy: JsonValue| PublishRequest {
            slug: Slug::try_from("embed").expect("valid slug"),
            visibility: Visibility::Public,
            grants: BTreeMap::from([("security-headers".to_string(), policy)]),
            assets: Vec::new(),
        };

        for bad_policy in [
            json!({ "frame_ancestors": ["*"] }),
            json!({ "frame_ancestors": ["https://example.com/path"] }),
            json!({ "frame_ancestors": ["http://example.com"] }),
            json!({ "cache_max_age": -1 }),
            json!({ "cache_max_age": 31_536_001 }),
            json!({ "cache_max_age": 60.5 }),
            json!({ "cache_max_age": "3600" }),
            json!({ "unknown_field": true }),
        ] {
            let mut req = make_req(bad_policy.clone());
            let err = plugin
                .before_publish(&mut req)
                .await
                .expect_err("invalid policy must fail before_publish");
            assert_eq!(
                err.status_code(),
                400,
                "policy {bad_policy} should fail 400"
            );
        }

        let policy = json!({
            "frame_ancestors": ["https://app.example.com", "http://localhost:3000"],
            "cache_max_age": 86_400
        });
        let mut ok_req = make_req(policy.clone());
        plugin
            .before_publish(&mut ok_req)
            .await
            .expect("valid policy accepted");

        let grants = BTreeMap::from([("security-headers".to_string(), policy.clone())]);
        let mut public_headers = Vec::new();
        plugin
            .before_serve(
                &sample_artifact(Visibility::Public, grants.clone()),
                &mut public_headers,
            )
            .await
            .expect("public before_serve");
        let csp = header_value(&public_headers, "Content-Security-Policy").expect("csp");
        assert!(
            csp.contains("frame-ancestors 'self' https://app.example.com http://localhost:3000")
        );
        assert!(!csp.contains("frame-ancestors 'none'"));
        assert_eq!(
            header_value(&public_headers, "cache-control"),
            Some("public, max-age=86400, immutable")
        );

        for (max_age, expected) in [(300, "public, max-age=300"), (0, "no-store")] {
            let mut hdrs = Vec::new();
            let g = BTreeMap::from([(
                "security-headers".to_string(),
                json!({ "cache_max_age": max_age }),
            )]);
            plugin
                .before_serve(&sample_artifact(Visibility::Public, g), &mut hdrs)
                .await
                .expect("cache before_serve");
            assert_eq!(header_value(&hdrs, "cache-control"), Some(expected));
        }

        for vis in [
            Visibility::Private,
            Visibility::Signed {
                expires_at: 1_700_003_600,
            },
        ] {
            let mut hdrs = Vec::new();
            plugin
                .before_serve(&sample_artifact(vis, grants.clone()), &mut hdrs)
                .await
                .expect("non-public before_serve");
            assert!(header_value(&hdrs, "cache-control").is_none());
        }

        let schema = plugin.capabilities_schema(&policy);
        assert_eq!(
            schema.pointer("/policy/frame_ancestors"),
            Some(&json!("string[]?"))
        );
        assert_eq!(
            schema.pointer("/policy/cache_max_age"),
            Some(&json!("integer?"))
        );
    }

    #[tokio::test]
    async fn unsafe_eval_opt_in_controls_script_src_and_validates_type() {
        let plugin = SecurityHeadersPlugin::new();

        let default_artifact = sample_artifact(Visibility::Public, BTreeMap::new());
        let mut default_headers = Vec::new();
        plugin
            .before_serve(&default_artifact, &mut default_headers)
            .await
            .expect("default before_serve");
        let default_csp =
            header_value(&default_headers, "Content-Security-Policy").expect("default csp");
        assert!(!default_csp.contains("'unsafe-eval'"));

        let mut eval_grants = BTreeMap::new();
        eval_grants.insert(
            "security-headers".to_string(),
            json!({ "unsafe_eval": true }),
        );
        let mut ok_req = PublishRequest {
            slug: Slug::try_from("docs").expect("valid slug"),
            visibility: Visibility::Public,
            grants: eval_grants.clone(),
            assets: vec![PublishAsset {
                path: AssetPath::try_from("index.html").expect("valid path"),
                content_type: "text/html".to_string(),
                bytes: b"<h1>docs</h1>".to_vec(),
            }],
        };
        plugin
            .before_publish(&mut ok_req)
            .await
            .expect("unsafe_eval: true must pass before_publish");

        let eval_artifact = sample_artifact(Visibility::Public, eval_grants.clone());
        let mut eval_headers = Vec::new();
        plugin
            .before_serve(&eval_artifact, &mut eval_headers)
            .await
            .expect("unsafe_eval before_serve");
        let eval_csp = header_value(&eval_headers, "Content-Security-Policy").expect("eval csp");
        assert!(eval_csp.contains("script-src 'self' 'unsafe-eval'"));

        let mut pre_existing = vec![(
            "Content-Security-Policy".to_string(),
            "default-src 'self'; script-src 'self'".to_string(),
        )];
        plugin
            .before_serve(&eval_artifact, &mut pre_existing)
            .await
            .expect("merge unsafe_eval into existing CSP");
        let merged = header_value(&pre_existing, "Content-Security-Policy").expect("merged csp");
        assert!(merged.contains("script-src 'self' 'unsafe-eval'"));

        let schema = plugin.capabilities_schema(
            eval_grants
                .get("security-headers")
                .expect("security-headers grant"),
        );
        assert_eq!(
            schema.pointer("/policy/unsafe_eval"),
            Some(&json!("boolean?"))
        );
        assert_eq!(schema.get("unsafe_eval"), Some(&json!(true)));

        let mut bad_grants = BTreeMap::new();
        bad_grants.insert(
            "security-headers".to_string(),
            json!({ "unsafe_eval": "yes" }),
        );
        let mut bad_req = PublishRequest {
            slug: Slug::try_from("docs").expect("valid slug"),
            visibility: Visibility::Public,
            grants: bad_grants,
            assets: vec![PublishAsset {
                path: AssetPath::try_from("index.html").expect("valid path"),
                content_type: "text/html".to_string(),
                bytes: b"<h1>docs</h1>".to_vec(),
            }],
        };
        let err = plugin
            .before_publish(&mut bad_req)
            .await
            .expect_err("non-boolean unsafe_eval must fail before_publish");
        assert_eq!(err.status_code(), 400);
        assert!(matches!(err, Error::InvalidInput(_)));
    }
}
