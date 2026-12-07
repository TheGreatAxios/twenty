use serde::Deserialize;

use crate::Error;

pub const DEFAULT_DOH_ENDPOINT: &str = "https://cloudflare-dns.com/dns-query";
pub const DOH_MAX_RESPONSE_BYTES: usize = 64 * 1024;
const DNS_RR_TYPE_TXT: u16 = 16;

#[derive(Debug, Deserialize)]
struct DohResponse {
    #[serde(rename = "Status")]
    status: Option<u32>,
    #[serde(rename = "TC", default)]
    truncated: bool,
    #[serde(rename = "Answer", default)]
    answer: Vec<DohAnswer>,
}

#[derive(Debug, Deserialize)]
struct DohAnswer {
    #[serde(rename = "type")]
    rr_type: Option<u16>,
    data: Option<String>,
}

pub fn parse_doh_txt_match(body: &[u8], expected_value: &str) -> Result<bool, Error> {
    let parsed: DohResponse = serde_json::from_slice(body)
        .map_err(|err| Error::Storage(format!("failed to decode DoH JSON response: {err}")))?;

    if parsed.status != Some(0) || parsed.truncated {
        return Ok(false);
    }

    Ok(parsed.answer.into_iter().any(|ans| {
        if ans.rr_type != Some(DNS_RR_TYPE_TXT) {
            return false;
        }
        ans.data
            .as_deref()
            .is_some_and(|raw| unquote_dns_txt(raw) == expected_value)
    }))
}

/// Unquotes RFC 1035 / `DoH` TXT record data, joining multi-chunk `"a" "b"` segments.
fn unquote_dns_txt(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.starts_with('"') {
        return trimmed.to_string();
    }

    let mut out = String::with_capacity(trimmed.len());
    let mut in_quotes = false;
    let mut escaped = false;

    for ch in trimmed.chars() {
        if in_quotes {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            } else {
                out.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if !ch.is_ascii_whitespace() {
            out.push(ch);
        }
    }

    out
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn unquote_dns_txt_handles_single_multichunk_and_escapes() {
        assert_eq!(
            unquote_dns_txt("\"twenty-verify=abcdef0123456789\""),
            "twenty-verify=abcdef0123456789"
        );
        assert_eq!(
            unquote_dns_txt("\"twenty-verify=\" \"abcdef\" \"012345\""),
            "twenty-verify=abcdef012345"
        );
        assert_eq!(
            unquote_dns_txt("\"escaped \\\"quote\\\" and \\\\slash\""),
            "escaped \"quote\" and \\slash"
        );
        assert_eq!(
            unquote_dns_txt("twenty-verify=plain"),
            "twenty-verify=plain"
        );
    }

    #[test]
    fn parse_doh_txt_match_checks_txt_answers_and_missing_records() {
        let matched = br#"{"Status":0,"Answer":[{"name":"_twenty.docs.example.test","type":16,"TTL":60,"data":"\"twenty-\" \"verify=deadbeef\""}]}"#;
        assert!(parse_doh_txt_match(matched, "twenty-verify=deadbeef").expect("parse"));
        assert!(!parse_doh_txt_match(matched, "twenty-verify=wrong").expect("parse"));

        let missing = br#"{"Status":3}"#;
        assert!(!parse_doh_txt_match(missing, "twenty-verify=deadbeef").expect("parse missing"));

        let non_txt = br#"{"Status":0,"Answer":[{"name":"_twenty.docs.example.test","type":1,"TTL":60,"data":"\"twenty-verify=deadbeef\""}]}"#;
        assert!(!parse_doh_txt_match(non_txt, "twenty-verify=deadbeef").expect("ignore A record"));

        let non_zero_status = br#"{"Status":2,"Answer":[{"name":"_twenty.docs.example.test","type":16,"TTL":60,"data":"\"twenty-verify=deadbeef\""}]}"#;
        assert!(
            !parse_doh_txt_match(non_zero_status, "twenty-verify=deadbeef")
                .expect("reject non-zero status")
        );

        let missing_status = br#"{"Answer":[{"name":"_twenty.docs.example.test","type":16,"TTL":60,"data":"\"twenty-verify=deadbeef\""}]}"#;
        assert!(
            !parse_doh_txt_match(missing_status, "twenty-verify=deadbeef")
                .expect("reject missing status")
        );

        let truncated = br#"{"Status":0,"TC":true,"Answer":[{"name":"_twenty.docs.example.test","type":16,"TTL":60,"data":"\"twenty-verify=deadbeef\""}]}"#;
        assert!(!parse_doh_txt_match(truncated, "twenty-verify=deadbeef")
            .expect("reject truncated response"));

        let missing_type = br#"{"Status":0,"Answer":[{"name":"_twenty.docs.example.test","TTL":60,"data":"\"twenty-verify=deadbeef\""}]}"#;
        assert!(!parse_doh_txt_match(missing_type, "twenty-verify=deadbeef")
            .expect("reject missing rr type"));
    }
}
