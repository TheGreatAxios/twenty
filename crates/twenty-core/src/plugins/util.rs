use crate::{DynBlobStore, Error, PluginContext};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value as JsonValue;

const BYTES_PER_MIB: u32 = 1024 * 1024;
const MAX_POLICY_MIB: u32 = 1024;

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmptyRequest {}

pub(crate) fn is_owner(ctx: &PluginContext) -> bool {
    ctx.principal.as_ref().is_some_and(|principal| {
        principal.id == ctx.owner && principal.allows_scope(ctx.slug.as_str())
    })
}

pub(crate) async fn delete_blob_prefix(blobs: &DynBlobStore, prefix: &str) -> Result<(), Error> {
    for key in blobs.list_prefix(prefix).await? {
        blobs.delete(&key).await?;
    }
    Ok(())
}

pub(crate) fn decode_json_body<T: DeserializeOwned>(body: &[u8]) -> Result<T, Error> {
    serde_json::from_slice(body)
        .map_err(|err| Error::InvalidInput(format!("invalid JSON request body: {err}")))
}

pub(crate) fn validate_empty_body(body: &[u8]) -> Result<(), Error> {
    let trimmed = std::str::from_utf8(body)
        .map_err(|_| Error::InvalidInput("request body must be valid UTF-8".to_string()))?
        .trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(());
    }
    let _: EmptyRequest = decode_json_body(trimmed.as_bytes())?;
    Ok(())
}

pub(crate) fn encode_json_response<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(value)
        .map_err(|err| Error::Plugin(format!("failed to encode plugin response: {err}")))
}

pub(crate) fn parse_max_bytes_from_policy(
    policy: &JsonValue,
    default_mb: u64,
) -> Result<usize, Error> {
    let obj = policy
        .as_object()
        .ok_or_else(|| Error::InvalidInput("grant policy must be a JSON object".to_string()))?;
    let bytes_per_mib_u64 = u64::from(BYTES_PER_MIB);
    let max_policy_mib_u64 = u64::from(MAX_POLICY_MIB);
    let max_bytes_u64 = match obj.get("max_mb") {
        None => default_mb.saturating_mul(bytes_per_mib_u64),
        Some(value) => {
            if let Some(int_mb) = value.as_u64() {
                if int_mb == 0 || int_mb > max_policy_mib_u64 {
                    return Err(Error::InvalidInput(format!(
                        "policy 'max_mb' must be between 1 and {MAX_POLICY_MIB}"
                    )));
                }
                int_mb.saturating_mul(bytes_per_mib_u64)
            } else if let Some(float_mb) = value.as_f64() {
                if !float_mb.is_finite() || float_mb <= 0.0 || float_mb > f64::from(MAX_POLICY_MIB)
                {
                    return Err(Error::InvalidInput(format!(
                        "policy 'max_mb' must be > 0 and <= {MAX_POLICY_MIB}"
                    )));
                }
                let raw = (float_mb * f64::from(BYTES_PER_MIB)).floor();
                if raw < 1.0 {
                    1
                } else {
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    let bounded = raw as u64;
                    bounded
                }
            } else {
                return Err(Error::InvalidInput(
                    "policy 'max_mb' must be a positive number".to_string(),
                ));
            }
        }
    };

    usize::try_from(max_bytes_u64).map_err(|_| {
        Error::InvalidConfig("policy 'max_mb' exceeds platform usize limit".to_string())
    })
}

pub(crate) fn policy_max_mb_f64(policy: &JsonValue, default_mb: u64) -> f64 {
    let default_f64 = f64::from(u32::try_from(default_mb).unwrap_or(MAX_POLICY_MIB));
    parse_max_bytes_from_policy(policy, default_mb)
        .ok()
        .and_then(|bytes| u32::try_from(bytes).ok())
        .map_or(default_f64, |bytes| {
            f64::from(bytes) / f64::from(BYTES_PER_MIB)
        })
}
