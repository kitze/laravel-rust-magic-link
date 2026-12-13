use std::fmt;
use std::sync::Arc;

use laravel::db;
use laravel::time::Timestamp;
use serde::{Deserialize, Serialize};

use crate::config::MagicLinkConfig;
use crate::eligibility::{AllowAllEligibility, MagicLinkEligibility};
use crate::error::MagicLinkError;
use crate::token::{
    hash_token, is_valid_raw_token, normalize_email, rate_limit_bucket_ip, try_generate_record_id,
    try_generate_token, validate_callback_url,
};

const ISSUE_RATE_LIMIT_PATH: &str = "/sign-in/magic-link";
const VERIFY_RATE_LIMIT_PATH: &str = "/magic-link/verify";

/// JSON payload serialized into `"verifications"."value"`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredMagicLinkValue {
    email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    callback_url: Option<String>,
}

#[derive(Debug, db::FromRow)]
struct VerificationRow {
    #[allow(dead_code)]
    id: String,
    #[allow(dead_code)]
    identifier: String,
    value: String,
    #[db(rename = "expiresAt")]
    expires_at: Timestamp,
    #[db(rename = "createdAt")]
    created_at: Timestamp,
    #[allow(dead_code)]
    #[db(rename = "updatedAt")]
    updated_at: Timestamp,
}

#[derive(Debug, db::FromRow)]
struct RateLimitStateRow {
    count: i32,
    #[db(rename = "lastRequest")]
    last_request: i64,
}

/// Magic link minted by [`MagicLinkService::issue_link`].
///
/// `Debug` intentionally redacts `token` and `verify_url` so raw bearer tokens never reach logs.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuedMagicLink {
    pub id: String,
    pub email: String,
    pub token: String,
    pub callback_url: Option<String>,
    pub verify_url: Option<String>,
    pub expires_at: Timestamp,
}

impl fmt::Debug for IssuedMagicLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedMagicLink")
            .field("id", &self.id)
            .field("email", &self.email)
            .field("token", &"[REDACTED]")
            .field("callback_url", &self.callback_url)
            .field(
                "verify_url",
                &self.verify_url.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Outcome returned by [`MagicLinkService::issue_link`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssueMagicLinkOutcome {
    /// Email passed eligibility checks and a one-time hashed token was stored.
    Issued(IssuedMagicLink),
    /// Email was declined by [`MagicLinkEligibility`]; no token was stored and no email should be
    /// sent. Callers should return the same HTTP response as `Issued` to prevent email enumeration.
    Ineligible,
}

impl IssueMagicLinkOutcome {
    #[must_use]
    pub fn issued(self) -> Option<IssuedMagicLink> {
        match self {
            Self::Issued(link) => Some(link),
            Self::Ineligible => None,
        }
    }

    #[must_use]
    pub fn as_issued(&self) -> Option<&IssuedMagicLink> {
        match self {
            Self::Issued(link) => Some(link),
            Self::Ineligible => None,
        }
    }

    #[must_use]
    pub fn is_issued(&self) -> bool {
        matches!(self, Self::Issued(_))
    }

    #[must_use]
    pub fn is_ineligible(&self) -> bool {
        matches!(self, Self::Ineligible)
    }
}

/// Verified payload returned once when [`MagicLinkService::verify_and_consume`] atomically
/// consumes a valid, unexpired one-time token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedMagicLink {
    pub email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_url: Option<String>,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
}

/// Result of a database-backed rate-limit check in the `"rate_limit"` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed { count: u32, remaining: u32 },
    Limited { retry_after_secs: u64 },
}

/// Passwordless magic-link service backed by Prisma-compatible `"verifications"` and
/// `"rate_limit"` tables.
#[derive(Clone)]
pub struct MagicLinkService {
    config: MagicLinkConfig,
    eligibility: Arc<dyn MagicLinkEligibility>,
}

impl fmt::Debug for MagicLinkService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MagicLinkService")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl MagicLinkService {
    /// Creates a new [`MagicLinkService`] with the default [`AllowAllEligibility`] policy.
    #[must_use]
    pub fn new(config: MagicLinkConfig) -> Self {
        Self {
            config,
            eligibility: Arc::new(AllowAllEligibility),
        }
    }

    /// Replaces the eligibility policy with a concrete [`MagicLinkEligibility`] implementation.
    #[must_use]
    pub fn with_eligibility<E: MagicLinkEligibility + 'static>(mut self, eligibility: E) -> Self {
        self.eligibility = Arc::new(eligibility);
        self
    }

    /// Replaces the eligibility policy with a shared trait object.
    #[must_use]
    pub fn with_shared_eligibility(mut self, eligibility: Arc<dyn MagicLinkEligibility>) -> Self {
        self.eligibility = eligibility;
        self
    }

    #[must_use]
    pub fn config(&self) -> &MagicLinkConfig {
        &self.config
    }

    /// Issues a one-time magic link for `email`.
    ///
    /// Order of operations:
    /// 1. Validates and normalizes `email` and optional `callback_url` (open-redirect guarded).
    /// 2. Enforces per-IP AND per-normalized-email rate limiting in the `"rate_limit"` table
    ///    (even for ineligible emails so attackers cannot probe eligibility or inbox-bomb via
    ///    rotating IPs).
    /// 3. Checks [`MagicLinkEligibility`]; returns [`IssueMagicLinkOutcome::Ineligible`] without
    ///    writing to `"verifications"` when declined.
    /// 4. Generates a 32-byte random base64url token, stores ONLY its SHA-256 hex digest in
    ///    `"verifications"."identifier"`, and returns [`IssueMagicLinkOutcome::Issued`].
    pub async fn issue_link(
        &self,
        email: &str,
        callback_url: Option<&str>,
        ip: Option<&str>,
    ) -> Result<IssueMagicLinkOutcome, MagicLinkError> {
        let normalized_email = normalize_email(email)?;
        let allowed_origin = self.config.normalized_app_origin();
        let validated_callback = match callback_url {
            Some(cb) => Some(validate_callback_url(cb, allowed_origin.as_deref())?),
            None => None,
        };

        self.enforce_ip_rate_limit(ip, ISSUE_RATE_LIMIT_PATH)
            .await?;
        self.enforce_email_rate_limit(&normalized_email, ISSUE_RATE_LIMIT_PATH)
            .await?;

        let eligible = self
            .eligibility
            .is_eligible(&normalized_email)
            .await
            .map_err(|err| MagicLinkError::EligibilityCheck(err.to_string()))?;
        if !eligible {
            tracing::debug!("Magic-link request declined by eligibility policy");
            return Ok(IssueMagicLinkOutcome::Ineligible);
        }

        let raw_token = try_generate_token()?;
        let token_hash = hash_token(&raw_token);
        let id = try_generate_record_id()?;

        let now = laravel::now().timestamp();
        let expires_at = compute_expires_at(now, self.config.effective_ttl_secs())?;

        let payload = StoredMagicLinkValue {
            email: normalized_email.clone(),
            callback_url: validated_callback.clone(),
        };
        let value = serde_json::to_string(&payload)
            .map_err(|err| MagicLinkError::Database(err.to_string()))?;

        db::query!(
            r#"INSERT INTO "verifications" ("id", "identifier", "value", "expiresAt", "createdAt", "updatedAt")
               VALUES ({id}, {token_hash}, {value}, {expires_at}, {now}, {now})"#
        )
        .insert()
        .await
        .map_err(|err| MagicLinkError::Database(err.to_string()))?;

        let verify_url = self
            .config
            .build_verify_url(&raw_token, validated_callback.as_deref());

        Ok(IssueMagicLinkOutcome::Issued(IssuedMagicLink {
            id,
            email: normalized_email,
            token: raw_token,
            callback_url: validated_callback,
            verify_url,
            expires_at,
        }))
    }

    /// Atomically verifies and consumes `raw_token` in a single `DELETE ... RETURNING` database
    /// statement, returning the verified email and optional callback URL.
    ///
    /// Concurrent redemption attempts with the same token are race-free: at most one caller can
    /// delete the matching row.
    pub async fn verify_and_consume(
        &self,
        raw_token: &str,
    ) -> Result<VerifiedMagicLink, MagicLinkError> {
        let trimmed = raw_token.trim();
        if !is_valid_raw_token(trimmed) {
            return Err(MagicLinkError::InvalidToken);
        }

        let token_hash = hash_token(trimmed);

        let row = db::query!(
            r#"DELETE FROM "verifications"
               WHERE "identifier" = {token_hash}
               RETURNING "id", "identifier", "value", "expiresAt", "createdAt", "updatedAt""#
        )
        .delete_returning_as::<VerificationRow>()
        .await
        .map_err(|err| MagicLinkError::Database(err.to_string()))?;

        let Some(row) = row else {
            return Err(MagicLinkError::InvalidToken);
        };

        // Sample clock after the DB operation completes so lock/pool waits cannot extend token lifetime.
        let now = laravel::now().timestamp();
        if row.expires_at <= now {
            return Err(MagicLinkError::ExpiredToken);
        }

        let stored: StoredMagicLinkValue =
            serde_json::from_str(&row.value).map_err(|_| MagicLinkError::InvalidToken)?;
        let email = normalize_email(&stored.email).map_err(|_| MagicLinkError::InvalidToken)?;

        // Re-validate stored callback_url against the current app origin so tokens minted before
        // an origin change (or tampered in storage) can never redirect off-origin.
        let allowed_origin = self.config.normalized_app_origin();
        let callback_url = match stored.callback_url {
            Some(cb) => match validate_callback_url(&cb, allowed_origin.as_deref()) {
                Ok(valid) => Some(valid),
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "Dropping stored magic-link callback_url that failed re-validation"
                    );
                    None
                }
            },
            None => None,
        };

        Ok(VerifiedMagicLink {
            email,
            callback_url,
            issued_at: row.created_at,
            expires_at: row.expires_at,
        })
    }

    /// Enforces IP rate limiting on `/magic-link/verify` before atomically verifying and consuming
    /// `raw_token`.
    pub async fn verify_and_consume_with_ip(
        &self,
        raw_token: &str,
        ip: Option<&str>,
    ) -> Result<VerifiedMagicLink, MagicLinkError> {
        self.enforce_ip_rate_limit(ip, VERIFY_RATE_LIMIT_PATH)
            .await?;
        self.verify_and_consume(raw_token).await
    }

    /// Enforces the configured IP rate limit for `path` (such as `"/sign-in/magic-link"`).
    pub async fn enforce_ip_rate_limit(
        &self,
        ip: Option<&str>,
        path: &str,
    ) -> Result<(), MagicLinkError> {
        if self.config.rate_limit_max == 0 {
            return Ok(());
        }
        let (bucket_ip, is_unknown) = rate_limit_bucket_ip(ip);
        let (window_secs, max) = if is_unknown {
            (
                self.config.effective_unknown_ip_window_secs(),
                self.config.effective_unknown_ip_max(),
            )
        } else {
            (
                self.config.effective_rate_limit_window_secs(),
                self.config.rate_limit_max,
            )
        };
        if max == 0 {
            return Err(MagicLinkError::RateLimited {
                retry_after_secs: window_secs,
            });
        }
        let key = format!("{bucket_ip}|{path}");
        match self.check_rate_limit(&key, max, window_secs).await? {
            RateLimitDecision::Allowed { .. } => Ok(()),
            RateLimitDecision::Limited { retry_after_secs } => {
                Err(MagicLinkError::RateLimited { retry_after_secs })
            }
        }
    }

    /// Enforces a per-normalized-email rate limit for `path` (keyed on the SHA-256 hash of the
    /// normalized email) so rotating client IPs cannot inbox-bomb a single recipient.
    pub async fn enforce_email_rate_limit(
        &self,
        email: &str,
        path: &str,
    ) -> Result<(), MagicLinkError> {
        if self.config.rate_limit_max == 0 {
            return Ok(());
        }
        let normalized = normalize_email(email)?;
        let window_secs = self.config.effective_rate_limit_window_secs();
        let max = self.config.rate_limit_max;
        let email_hash = hash_token(&normalized);
        let key = format!("email:{email_hash}|{path}");
        match self.check_rate_limit(&key, max, window_secs).await? {
            RateLimitDecision::Allowed { .. } => Ok(()),
            RateLimitDecision::Limited { retry_after_secs } => {
                Err(MagicLinkError::RateLimited { retry_after_secs })
            }
        }
    }

    /// Atomically increments or resets a fixed-window counter in the `"rate_limit"` table.
    ///
    /// Compatible with Better Auth / Prisma's `rate_limit (id, key, count, lastRequest)` schema
    /// where `lastRequest` stores epoch milliseconds (`BIGINT`).
    pub async fn check_rate_limit(
        &self,
        key: &str,
        max: u32,
        window_secs: u64,
    ) -> Result<RateLimitDecision, MagicLinkError> {
        let now_ms = laravel::now().timestamp().as_millisecond();
        let window_ms = window_secs_to_ms(window_secs)?;
        let max_i32 = i32::try_from(max).unwrap_or(i32::MAX);
        let id = try_generate_record_id()?;

        let state = db::query!(
            r#"INSERT INTO "rate_limit" ("id", "key", "count", "lastRequest")
               VALUES ({id}, {key}, 1, {now_ms})
               ON CONFLICT ("key") DO UPDATE SET
                   "count" = CASE
                       WHEN ("rate_limit"."lastRequest" + {window_ms}) <= {now_ms} THEN 1
                       WHEN "rate_limit"."count" > {max_i32} THEN "rate_limit"."count"
                       ELSE "rate_limit"."count" + 1
                   END,
                   "lastRequest" = CASE
                       WHEN ("rate_limit"."lastRequest" + {window_ms}) <= {now_ms} THEN {now_ms}
                       ELSE "rate_limit"."lastRequest"
                   END
               RETURNING "count", "lastRequest""#
        )
        .insert_returning_as::<RateLimitStateRow>()
        .await
        .map_err(|err| MagicLinkError::Database(err.to_string()))?
        .ok_or_else(|| MagicLinkError::Database("rate_limit upsert did not return a row".into()))?;

        if state.count > max_i32 {
            let response_now_ms = laravel::now().timestamp().as_millisecond();
            let retry_after_secs =
                compute_retry_after_secs(state.last_request, window_ms, response_now_ms);
            return Ok(RateLimitDecision::Limited { retry_after_secs });
        }

        let count = u32::try_from(state.count.max(0)).unwrap_or(0);
        Ok(RateLimitDecision::Allowed {
            count,
            remaining: max.saturating_sub(count),
        })
    }

    /// Deletes all expired rows from `"verifications"`. Suitable for a scheduled cleanup job.
    pub async fn prune_expired(&self) -> Result<u64, MagicLinkError> {
        let now = laravel::now().timestamp();
        db::query!(r#"DELETE FROM "verifications" WHERE "expiresAt" <= {now}"#)
            .delete()
            .await
            .map_err(|err| MagicLinkError::Database(err.to_string()))
    }

    /// Deletes stale rate-limit buckets whose `"lastRequest"` is older than `older_than_secs`.
    pub async fn prune_rate_limits(&self, older_than_secs: u64) -> Result<u64, MagicLinkError> {
        let now_ms = laravel::now().timestamp().as_millisecond();
        let cutoff_delta = i64::try_from(older_than_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
        let cutoff_ms = now_ms.saturating_sub(cutoff_delta);
        db::query!(r#"DELETE FROM "rate_limit" WHERE "lastRequest" <= {cutoff_ms}"#)
            .delete()
            .await
            .map_err(|err| MagicLinkError::Database(err.to_string()))
    }
}

pub(crate) fn compute_expires_at(
    now: Timestamp,
    ttl_secs: u64,
) -> Result<Timestamp, MagicLinkError> {
    let ttl = std::time::Duration::from_secs(ttl_secs.max(1));
    now.checked_add(ttl)
        .map_err(|err| MagicLinkError::InvalidConfiguration(format!("Invalid token TTL: {err}")))
}

pub(crate) fn window_secs_to_ms(window_secs: u64) -> Result<i64, MagicLinkError> {
    window_secs
        .max(1)
        .checked_mul(1000)
        .and_then(|ms| i64::try_from(ms).ok())
        .ok_or_else(|| {
            MagicLinkError::InvalidConfiguration(
                "Rate-limit window duration is out of range.".into(),
            )
        })
}

pub(crate) fn compute_retry_after_secs(
    last_request_ms: i64,
    window_ms: i64,
    response_now_ms: i64,
) -> u64 {
    let remaining_ms = last_request_ms
        .saturating_add(window_ms)
        .saturating_sub(response_now_ms)
        .max(1);
    u64::try_from(remaining_ms.saturating_add(999) / 1000)
        .unwrap_or(1)
        .max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_expires_at_preserves_fractional_seconds_and_rejects_overflow() {
        let now = Timestamp::from_millisecond(1_700_000_000_999).unwrap();
        let expires = compute_expires_at(now, 1).unwrap();
        assert_eq!(expires.as_millisecond(), 1_700_000_001_999);

        let err = compute_expires_at(now, u64::MAX).unwrap_err();
        assert!(matches!(err, MagicLinkError::InvalidConfiguration(_)));
    }

    #[test]
    fn window_secs_to_ms_validates_bounds() {
        assert_eq!(window_secs_to_ms(0).unwrap(), 1_000);
        assert_eq!(window_secs_to_ms(60).unwrap(), 60_000);
        let max_valid = u64::try_from(i64::MAX / 1000).unwrap();
        assert_eq!(
            window_secs_to_ms(max_valid).unwrap(),
            (i64::MAX / 1000) * 1000
        );
        assert!(matches!(
            window_secs_to_ms(max_valid + 1),
            Err(MagicLinkError::InvalidConfiguration(_))
        ));
        assert!(matches!(
            window_secs_to_ms(u64::MAX),
            Err(MagicLinkError::InvalidConfiguration(_))
        ));
    }

    #[test]
    fn compute_retry_after_secs_accounts_for_post_db_response_time() {
        let last_request = 100_000;
        let window_ms = 60_000;
        // 5s spent waiting for DB means 55s remain, not 60s.
        assert_eq!(
            compute_retry_after_secs(last_request, window_ms, 105_000),
            55
        );
        // Fractional remaining ms rounds up.
        assert_eq!(
            compute_retry_after_secs(last_request, window_ms, 105_001),
            55
        );
        assert_eq!(
            compute_retry_after_secs(last_request, window_ms, 105_999),
            55
        );
        assert_eq!(
            compute_retry_after_secs(last_request, window_ms, 106_000),
            54
        );
        // DB wait extending beyond window clamps to 1s.
        assert_eq!(
            compute_retry_after_secs(last_request, window_ms, 165_000),
            1
        );
    }
}
