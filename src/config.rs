use laravel::config::Section;
use url::Url;

pub const DEFAULT_TTL_SECS: u64 = 900;
pub const DEFAULT_RATE_LIMIT_WINDOW_SECS: u64 = 60;
pub const DEFAULT_RATE_LIMIT_MAX: u32 = 3;
pub const DEFAULT_UNKNOWN_IP_WINDOW_SECS: u64 = 600;
pub const DEFAULT_UNKNOWN_IP_MAX: u32 = 3;
pub const DEFAULT_VERIFY_PATH: &str = "/api/auth/magic-link/verify";

/// Configuration for `laravel-rust-magic-link`, discovered automatically by
/// [`crate::MagicLinkServiceProvider`].
#[derive(Debug, Clone, Section)]
#[non_exhaustive]
pub struct MagicLinkConfig {
    /// Magic-link token TTL in seconds (default `900` = 15 minutes).
    #[env("MAGIC_LINK_TTL_SECS", default = 900)]
    pub ttl_secs: u64,

    /// Fixed rate-limit window in seconds for known client IPs (default `60`).
    #[env("MAGIC_LINK_RATE_LIMIT_WINDOW_SECS", default = 60)]
    pub rate_limit_window_secs: u64,

    /// Maximum requests per IP per rate-limit window (default `3`; `0` disables throttling).
    #[env("MAGIC_LINK_RATE_LIMIT_MAX", default = 3)]
    pub rate_limit_max: u32,

    /// Longer rate-limit window in seconds applied when the caller's IP is missing or invalid
    /// (default `600`, matching Better Auth's unknown-IP policy).
    #[env("MAGIC_LINK_UNKNOWN_IP_WINDOW_SECS", default = 600)]
    pub unknown_ip_window_secs: u64,

    /// Maximum requests allowed in the shared unknown-IP bucket (default `3`, capped by
    /// `rate_limit_max`).
    #[env("MAGIC_LINK_UNKNOWN_IP_MAX", default = 3)]
    pub unknown_ip_max: u32,

    /// Relative HTTP path used when constructing magic-link verification URLs.
    #[env("MAGIC_LINK_VERIFY_PATH", default = "/api/auth/magic-link/verify")]
    pub verify_path: String,

    /// Optional application base origin (e.g. `https://www.kitze.io`), used to populate
    /// [`crate::IssuedMagicLink::verify_url`] and allow same-origin absolute callback URLs.
    #[env("MAGIC_LINK_APP_URL", "AUTH_URL", default = "")]
    pub app_url: String,
}

impl MagicLinkConfig {
    /// Returns the effective token TTL in seconds (clamped to at least 1 second).
    #[must_use]
    pub fn effective_ttl_secs(&self) -> u64 {
        self.ttl_secs.max(1)
    }

    /// Returns the effective known-IP rate-limit window in seconds (at least 1 second).
    #[must_use]
    pub fn effective_rate_limit_window_secs(&self) -> u64 {
        self.rate_limit_window_secs.max(1)
    }

    /// Returns the effective unknown-IP rate-limit window in seconds (at least
    /// `rate_limit_window_secs`).
    #[must_use]
    pub fn effective_unknown_ip_window_secs(&self) -> u64 {
        self.unknown_ip_window_secs
            .max(self.rate_limit_window_secs)
            .max(1)
    }

    /// Returns the effective unknown-IP max requests (capped by `rate_limit_max`).
    #[must_use]
    pub fn effective_unknown_ip_max(&self) -> u32 {
        self.unknown_ip_max.min(self.rate_limit_max)
    }

    /// Returns the normalized verification endpoint path (guaranteed to start with `/`).
    #[must_use]
    pub fn normalized_verify_path(&self) -> &str {
        let trimmed = self.verify_path.trim();
        if trimmed.starts_with('/') && !trimmed.starts_with("//") {
            trimmed
        } else {
            DEFAULT_VERIFY_PATH
        }
    }

    /// Returns the normalized application origin (`scheme://host[:port]`) if `app_url` is set and
    /// valid `http`/`https`.
    #[must_use]
    pub fn normalized_app_origin(&self) -> Option<String> {
        let raw = self.app_url.trim();
        if raw.is_empty() {
            return None;
        }
        let parsed = Url::parse(raw).ok()?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return None;
        }
        let origin = parsed.origin().ascii_serialization();
        (origin != "null").then_some(origin)
    }

    /// Builds a full verification URL (`{app_url}{verify_path}?token=...[&callbackURL=...]`)
    /// when `app_url` is configured.
    #[must_use]
    pub fn build_verify_url(&self, raw_token: &str, callback_url: Option<&str>) -> Option<String> {
        let origin = self.normalized_app_origin()?;
        let mut url = Url::parse(&format!("{origin}{}", self.normalized_verify_path())).ok()?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("token", raw_token);
            if let Some(cb) = callback_url.map(str::trim).filter(|s| !s.is_empty()) {
                pairs.append_pair("callbackURL", cb);
            }
        }
        Some(url.into())
    }
}
