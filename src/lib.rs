#![forbid(unsafe_code)]
//! Passwordless magic-link issuance, eligibility policies, DB rate limiting, and atomic one-time
//! verification for Laravel for Rust.
//!
//! Register [`MagicLinkServiceProvider`] in `src/app.rs` to bind [`MagicLinkService`] and run
//! idempotent migrations for the Better Auth / Prisma-compatible `"verifications"` and
//! `"rate_limit"` tables.

pub mod config;
pub mod eligibility;
pub mod error;
pub mod service;
pub mod token;

use std::sync::Arc;

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

pub use crate::config::{
    DEFAULT_RATE_LIMIT_MAX, DEFAULT_RATE_LIMIT_WINDOW_SECS, DEFAULT_TTL_SECS,
    DEFAULT_UNKNOWN_IP_MAX, DEFAULT_UNKNOWN_IP_WINDOW_SECS, DEFAULT_VERIFY_PATH, MagicLinkConfig,
};
pub use crate::eligibility::{
    AllowAllEligibility, EligibilityFuture, FnEligibility, MagicLinkEligibility,
};
pub use crate::error::MagicLinkError;
pub use crate::service::{
    IssueMagicLinkOutcome, IssuedMagicLink, MagicLinkService, RateLimitDecision, VerifiedMagicLink,
};
pub use crate::token::{
    RAW_TOKEN_BYTES, UNKNOWN_IP_BUCKET, generate_token, hash_token, is_valid_raw_token,
    normalize_email, normalize_ip, validate_callback_url,
};

laravel::db::migrations!(fn migrations = "database/migrations");

/// Registers `laravel-rust-magic-link` config discovery, idempotent `"verifications"` &
/// `"rate_limit"` migrations, and the [`MagicLinkService`] singleton.
///
/// If the application registers a custom `Arc<dyn MagicLinkEligibility>` via
/// `app.instance_as::<dyn MagicLinkEligibility>(...)`, [`MagicLinkService`] automatically uses it;
/// otherwise it defaults to [`AllowAllEligibility`].
pub struct MagicLinkServiceProvider;

impl ServiceProvider for MagicLinkServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());
        // Explicit default eligibility policy; applications override via `with_services` or
        // `#[singleton(as = dyn MagicLinkEligibility)]` without silently failing open on factory errors.
        app.instance_as::<dyn MagicLinkEligibility>(Arc::new(AllowAllEligibility));

        app.singleton(async |app| {
            let config = app.config().section::<MagicLinkConfig>().clone();
            let eligibility = app.resolve::<dyn MagicLinkEligibility>().await?;
            Ok(MagicLinkService::new(config).with_shared_eligibility(eligibility))
        });
    }
}
