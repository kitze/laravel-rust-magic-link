use std::net::IpAddr;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use url::Url;

use crate::error::MagicLinkError;

/// Entropy size of generated magic-link tokens in bytes (256 bits).
pub const RAW_TOKEN_BYTES: usize = 32;
/// Sentinel IP bucket matching Better Auth's unknown-IP bucket (`0.0.0.0`).
pub const UNKNOWN_IP_BUCKET: &str = "0.0.0.0";

const MIN_TOKEN_LEN: usize = 16;
const MAX_TOKEN_LEN: usize = 256;
const MAX_EMAIL_BYTES: usize = 320;
const MAX_CALLBACK_URL_BYTES: usize = 2048;

/// Generates a cryptographically random 32-byte token encoded as unpadded base64url (43 ASCII chars).
///
/// # Panics
///
/// Panics only if the operating system's CSPRNG (`getrandom`) fails.
#[must_use]
pub fn generate_token() -> String {
    try_generate_token().expect("OS CSPRNG failed while generating magic-link token")
}

pub(crate) fn random_bytes_with<const N: usize, E>(
    fill: impl FnOnce(&mut [u8]) -> Result<(), E>,
) -> Result<[u8; N], MagicLinkError> {
    let mut bytes = [0u8; N];
    fill(&mut bytes).map_err(|_| MagicLinkError::RandomnessUnavailable)?;
    Ok(bytes)
}

pub(crate) fn try_generate_token() -> Result<String, MagicLinkError> {
    let bytes = random_bytes_with::<RAW_TOKEN_BYTES, _>(getrandom::fill)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Computes the lowercase SHA-256 hex digest (64 chars) of a raw magic-link token.
#[must_use]
pub fn hash_token(raw_token: &str) -> String {
    hex::encode(Sha256::digest(raw_token.as_bytes()))
}

/// Generates a unique 32-character hex primary-key ID for `verifications` / `rate_limit` rows.
pub(crate) fn try_generate_record_id() -> Result<String, MagicLinkError> {
    let bytes = random_bytes_with::<16, _>(getrandom::fill)?;
    Ok(hex::encode(bytes))
}

/// Returns `true` when `raw_token` has a plausible length and safe ASCII characters.
#[must_use]
pub fn is_valid_raw_token(raw_token: &str) -> bool {
    let len = raw_token.len();
    (MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&len)
        && raw_token.is_ascii()
        && !raw_token
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
}

/// Trims, validates, and lowercases an email address for storage and eligibility lookup.
pub fn normalize_email(raw: &str) -> Result<String, MagicLinkError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_EMAIL_BYTES {
        return Err(MagicLinkError::InvalidEmail(
            "Email must be between 1 and 320 bytes.".into(),
        ));
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(MagicLinkError::InvalidEmail(
            "Email must not contain whitespace or control characters.".into(),
        ));
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err(MagicLinkError::InvalidEmail(
            "Email must contain an '@' symbol.".into(),
        ));
    };
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || domain.is_empty()
        || domain.contains('@')
    {
        return Err(MagicLinkError::InvalidEmail(
            "Email must have a valid local part and domain.".into(),
        ));
    }
    if !domain.contains('.')
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
        })
    {
        return Err(MagicLinkError::InvalidEmail(
            "Email domain must contain valid dot-separated hostname labels.".into(),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validates a magic-link `callback_url` against open-redirect vectors.
///
/// Accepts site-local relative paths starting with `/` (rejecting `//`, backslashes, and control
/// characters) as well as absolute `http`/`https` URLs matching `allowed_origin`.
pub fn validate_callback_url(
    raw: &str,
    allowed_origin: Option<&str>,
) -> Result<String, MagicLinkError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CALLBACK_URL_BYTES {
        return Err(MagicLinkError::InvalidCallbackUrl(
            "Callback URL must be 1..=2048 bytes.".into(),
        ));
    }
    if trimmed.bytes().any(|b| b <= 32 || b == b'\\' || b == 0x7f) {
        return Err(MagicLinkError::InvalidCallbackUrl(
            "Callback URL must not contain whitespace, control characters, or backslashes.".into(),
        ));
    }

    if trimmed.starts_with('/') {
        if trimmed.starts_with("//") {
            return Err(MagicLinkError::InvalidCallbackUrl(
                "Protocol-relative callback URLs are not allowed.".into(),
            ));
        }
        let path_part = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
        if has_percent_encoded_byte(path_part) {
            return Err(MagicLinkError::InvalidCallbackUrl(
                "Percent-encoded bytes in callback URL path are not allowed.".into(),
            ));
        }
        return Ok(trimmed.to_owned());
    }

    if let Some(origin) = allowed_origin
        && let Ok(parsed) = Url::parse(trimmed)
        && matches!(parsed.scheme(), "http" | "https")
        && parsed.origin().ascii_serialization() == origin
    {
        return Ok(trimmed.to_owned());
    }

    Err(MagicLinkError::InvalidCallbackUrl(
        "Callback URL must be a relative path starting with '/' or match the configured app origin."
            .into(),
    ))
}

fn has_percent_encoded_byte(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes
        .windows(3)
        .any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit())
}

/// Normalizes a single client IP string for rate-limit bucketing (matching `client-ip.ts`):
/// - Strict single IP only (no port, brackets, zone ID, CIDR, or comma-separated list).
/// - IPv4-mapped IPv6 addresses (`::ffff:203.0.113.7`) unwrap to IPv4 (`203.0.113.7`).
/// - Other IPv6 addresses normalize to their `/64` subnet (`xxxx:xxxx:xxxx:xxxx::/64`).
#[must_use]
pub fn normalize_ip(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    let ip: IpAddr = trimmed.parse().ok()?;
    match ip {
        IpAddr::V4(v4) => Some(v4.to_string()),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return Some(mapped.to_string());
            }
            let segs = v6.segments();
            Some(format!(
                "{:04x}:{:04x}:{:04x}:{:04x}::/64",
                segs[0], segs[1], segs[2], segs[3]
            ))
        }
    }
}

/// Resolves `(bucket_ip, is_unknown)` for rate-limit storage.
///
/// Missing, invalid, or unspecified (`0.0.0.0`, `::`) IPs all share the strict
/// [`UNKNOWN_IP_BUCKET`] (`"0.0.0.0"`).
#[must_use]
pub(crate) fn rate_limit_bucket_ip(ip: Option<&str>) -> (String, bool) {
    let Some(raw) = ip else {
        return (UNKNOWN_IP_BUCKET.to_owned(), true);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return (UNKNOWN_IP_BUCKET.to_owned(), true);
    }
    let Ok(addr) = trimmed.parse::<IpAddr>() else {
        return (UNKNOWN_IP_BUCKET.to_owned(), true);
    };
    let unspecified = match addr {
        IpAddr::V4(v4) => v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_unspecified() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_unspecified())
        }
    };
    if unspecified {
        return (UNKNOWN_IP_BUCKET.to_owned(), true);
    }
    let Some(normalized) = normalize_ip(trimmed) else {
        return (UNKNOWN_IP_BUCKET.to_owned(), true);
    };
    (normalized, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_loopback_is_known_while_unspecified_addresses_are_unknown() {
        assert_eq!(
            rate_limit_bucket_ip(Some("::1")),
            ("0000:0000:0000:0000::/64".to_owned(), false)
        );
        assert_eq!(
            rate_limit_bucket_ip(Some("::")),
            (UNKNOWN_IP_BUCKET.to_owned(), true)
        );
        assert_eq!(
            rate_limit_bucket_ip(Some("0.0.0.0")),
            (UNKNOWN_IP_BUCKET.to_owned(), true)
        );
        assert_eq!(
            rate_limit_bucket_ip(Some("::ffff:0.0.0.0")),
            (UNKNOWN_IP_BUCKET.to_owned(), true)
        );
    }

    #[test]
    fn random_bytes_with_propagates_rng_error() {
        let err = random_bytes_with::<32, _>(|_| Err("rng offline")).unwrap_err();
        assert!(matches!(err, MagicLinkError::RandomnessUnavailable));
    }
}
