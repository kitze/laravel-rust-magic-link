# laravel-rust-magic-link

Passwordless magic-link token issuance, pluggable eligibility checks, database-backed rate limiting, and atomic one-time verification for **Laravel for Rust** (`laravel-rust >= 0.2.0`).

Designed for drop-in compatibility with Better Auth / Prisma PostgreSQL schemas (`verifications` and `rate_limit` tables) as well as greenfield Laravel for Rust applications.

## Features

- Cryptographically random 32-byte base64url tokens (`generate_token`) stored exclusively as SHA-256 hex digests (`hash_token`) in `"verifications"."identifier"`.
- Atomic single-statement one-time consumption (`DELETE ... RETURNING`) in `MagicLinkService::verify_and_consume`, preventing TOCTOU double-redemption races.
- Database-backed fixed-window IP rate limiting in `"rate_limit"` with single-statement `ON CONFLICT DO UPDATE ... RETURNING`, IPv6 `/64` subnet bucketing, and strict shared bucketing for unknown/invalid IPs.
- Pluggable `MagicLinkEligibility` trait (default: `AllowAllEligibility`) so apps can restrict magic links (e.g. only to active paid sponsors) without leaking account existence.
- Open-redirect protection on `callback_url` (site-local paths or same-origin URLs only).
- Redacted `Debug` output on `IssuedMagicLink` and `#![forbid(unsafe_code)]`.

## Install

```toml
[dependencies]
laravel-rust-magic-link = { git = "https://github.com/kitze/laravel-rust-magic-link", tag = "v0.2.0" }
```

Register `MagicLinkServiceProvider` in `src/app.rs`:

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_rust_magic_link::MagicLinkServiceProvider);
    })
```

To restrict magic links with a custom eligibility policy (such as active paid sponsors):

```rust
use std::sync::Arc;
use laravel_rust_magic_link::{EligibilityFuture, MagicLinkEligibility};

struct ActiveSponsorEligibility;

impl MagicLinkEligibility for ActiveSponsorEligibility {
    fn is_eligible<'a>(&'a self, email: &'a str) -> EligibilityFuture<'a> {
        Box::pin(async move {
            // Query sponsors table for `email`...
            Ok(!email.is_empty())
        })
    }
}

// Register in Application::configure().with_services(...):
// app.instance_as::<dyn MagicLinkEligibility>(Arc::new(ActiveSponsorEligibility));
```

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `MAGIC_LINK_TTL_SECS` | `900` | Token time-to-live in seconds (15 minutes). |
| `MAGIC_LINK_RATE_LIMIT_WINDOW_SECS` | `60` | Fixed rate-limit window in seconds for known client IPs. |
| `MAGIC_LINK_RATE_LIMIT_MAX` | `3` | Max link requests per IP per window (`0` disables rate limiting). |
| `MAGIC_LINK_UNKNOWN_IP_WINDOW_SECS` | `600` | Longer rate-limit window when client IP is missing/unknown. |
| `MAGIC_LINK_UNKNOWN_IP_MAX` | `3` | Cap on requests in the shared unknown-IP bucket. |
| `MAGIC_LINK_VERIFY_PATH` | `/api/auth/magic-link/verify` | Path used when constructing verification URLs. |
| `MAGIC_LINK_APP_URL` / `AUTH_URL` | — | Optional origin used to populate `IssuedMagicLink::verify_url`. |

## License

MIT — see [LICENSE](LICENSE).
