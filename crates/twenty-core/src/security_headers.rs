use serde::Deserialize;
use serde_json::Value as JsonValue;

use crate::types::{Artifact, Error, Visibility};
use crate::validate::{is_valid_dns_label, MAX_DOMAIN_LEN};

pub const STRICT_CSP: &str = "default-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; base-uri 'none'; frame-ancestors 'self'; form-action 'none'";
pub const GRANTED_CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'self'; form-action 'self'";

const IMMUTABLE_CACHE_THRESHOLD_SECONDS: u32 = 86_400;
const MAX_CACHE_MAX_AGE_SECONDS: u32 = 31_536_000;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct SecurityHeadersPolicy {
    origins: Vec<String>,
    frame_ancestors: Vec<String>,
    indexable: bool,
    unsafe_eval: bool,
    cache_max_age: Option<u32>,
}

pub fn validate_csp_origin(origin: &str) -> Result<(), Error> {
    if origin.is_empty()
        || origin
            .bytes()
            .any(|b| !b.is_ascii_graphic() || matches!(b, b';' | b',' | b'\'' | b'"' | b'*'))
    {
        return Err(Error::InvalidInput(format!(
            "invalid security-headers origin '{origin}'"
        )));
    }
    let (is_http, authority) = if let Some(rest) = origin.strip_prefix("https://") {
        (false, rest)
    } else if let Some(rest) = origin.strip_prefix("http://") {
        (true, rest)
    } else {
        return Err(Error::InvalidInput(format!(
            "origin '{origin}' must use https:// or http://localhost"
        )));
    };
    if authority.is_empty() || authority.contains(['/', '?', '#', '@', '\\']) {
        return Err(Error::InvalidInput(format!("invalid origin '{origin}'")));
    }
    let host = if let Some((h, port)) = authority.split_once(':') {
        if port.parse::<u16>().ok().filter(|p| *p > 0).is_none() {
            return Err(Error::InvalidInput(format!("invalid port in '{origin}'")));
        }
        h
    } else {
        authority
    };
    if host.is_empty() || host.len() > MAX_DOMAIN_LEN || !host.split('.').all(is_valid_dns_label) {
        return Err(Error::InvalidInput(format!("invalid host in '{origin}'")));
    }
    if is_http {
        let lower = host.to_ascii_lowercase();
        if lower != "localhost" && !lower.ends_with(".localhost") {
            return Err(Error::InvalidInput(format!(
                "http:// origin '{origin}' is only allowed for localhost"
            )));
        }
    }
    Ok(())
}

pub(crate) fn validate_security_headers_policy(policy: &JsonValue) -> Result<(), Error> {
    parse_policy(policy).map(|_| ())
}

fn parse_policy(policy: &JsonValue) -> Result<SecurityHeadersPolicy, Error> {
    let parsed: SecurityHeadersPolicy = serde_json::from_value(policy.clone())
        .map_err(|err| Error::InvalidInput(format!("invalid security-headers grant: {err}")))?;
    for origin in parsed.origins.iter().chain(parsed.frame_ancestors.iter()) {
        validate_csp_origin(origin)?;
    }
    if parsed
        .cache_max_age
        .is_some_and(|secs| secs > MAX_CACHE_MAX_AGE_SECONDS)
    {
        return Err(Error::InvalidInput(format!(
            "cache_max_age must be <= {MAX_CACHE_MAX_AGE_SECONDS}"
        )));
    }
    Ok(parsed)
}

fn apply_csp(base: &str, policy: &SecurityHeadersPolicy) -> String {
    let mut parts: Vec<String> = base
        .split(';')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect();
    let append = |parts: &mut Vec<String>, directive: &str, tokens: &[&str]| {
        if tokens.is_empty() {
            return;
        }
        if let Some(part) = parts
            .iter_mut()
            .find(|p| p.split_whitespace().next() == Some(directive))
        {
            for &tok in tokens {
                if !part.split_whitespace().skip(1).any(|t| t == tok) {
                    part.push(' ');
                    part.push_str(tok);
                }
            }
        } else {
            parts.push(format!("{directive} 'self' {}", tokens.join(" ")));
        }
    };
    if !policy.origins.is_empty() {
        let refs: Vec<&str> = policy.origins.iter().map(String::as_str).collect();
        append(&mut parts, "script-src", &refs);
        append(&mut parts, "style-src", &refs);
        append(&mut parts, "connect-src", &refs);
    }
    if policy.unsafe_eval {
        append(&mut parts, "script-src", &["'unsafe-eval'"]);
    }
    if !policy.frame_ancestors.is_empty() {
        let val = format!(
            "frame-ancestors 'self' {}",
            policy.frame_ancestors.join(" ")
        );
        if let Some(part) = parts
            .iter_mut()
            .find(|p| p.split_whitespace().next() == Some("frame-ancestors"))
        {
            *part = val;
        } else {
            parts.push(val);
        }
    }
    parts.join("; ")
}

/// Builds response security headers for a served artifact.
pub fn build_security_headers(artifact: &Artifact) -> Result<Vec<(String, String)>, Error> {
    let policy = match artifact.grants.get("security-headers") {
        Some(raw) => parse_policy(raw)?,
        None => SecurityHeadersPolicy::default(),
    };
    let base_csp = if artifact.grants.contains_key("db") {
        GRANTED_CSP
    } else {
        STRICT_CSP
    };
    let mut headers = vec![
        (
            "Content-Security-Policy".to_string(),
            apply_csp(base_csp, &policy),
        ),
        ("X-Content-Type-Options".to_string(), "nosniff".to_string()),
        ("Referrer-Policy".to_string(), "no-referrer".to_string()),
    ];
    if !policy.indexable {
        headers.push(("X-Robots-Tag".to_string(), "noindex".to_string()));
    }
    if artifact.visibility == Visibility::Public {
        headers.push(("Access-Control-Allow-Origin".to_string(), "*".to_string()));
        headers.push((
            "Cross-Origin-Resource-Policy".to_string(),
            "cross-origin".to_string(),
        ));
        if let Some(max_age) = policy.cache_max_age {
            let val = if max_age == 0 {
                "no-store".to_string()
            } else if max_age >= IMMUTABLE_CACHE_THRESHOLD_SECONDS {
                format!("public, max-age={max_age}, immutable")
            } else {
                format!("public, max-age={max_age}")
            };
            headers.push(("Cache-Control".to_string(), val));
        }
    }
    Ok(headers)
}
