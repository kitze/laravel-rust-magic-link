use laravel::errors::Status;

/// Errors returned by [`crate::MagicLinkService`].
#[derive(Debug, thiserror::Error, Status)]
#[non_exhaustive]
pub enum MagicLinkError {
    #[error("Invalid email address: {0}")]
    #[status(422)]
    InvalidEmail(String),

    #[error("Invalid callback URL: {0}")]
    #[status(422)]
    InvalidCallbackUrl(String),

    #[error("Too many magic-link requests; retry after {retry_after_secs}s.")]
    #[status(429)]
    RateLimited { retry_after_secs: u64 },

    #[error("Magic link token is invalid or has already been used.")]
    #[status(401)]
    InvalidToken,

    #[error("Magic link token has expired.")]
    #[status(401)]
    ExpiredToken,

    #[error("Magic link eligibility check failed: {0}")]
    #[status(500)]
    EligibilityCheck(String),

    #[error("Magic link database error: {0}")]
    #[status(500)]
    Database(String),

    #[error("Invalid magic-link configuration: {0}")]
    #[status(500)]
    InvalidConfiguration(String),

    #[error("Operating-system randomness source is unavailable.")]
    #[status(500)]
    RandomnessUnavailable,
}
