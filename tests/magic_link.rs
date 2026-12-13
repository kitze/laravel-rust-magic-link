use std::collections::HashSet;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::db;
use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_rust_magic_link::{
    AllowAllEligibility, EligibilityFuture, FnEligibility, IssueMagicLinkOutcome, MagicLinkConfig,
    MagicLinkEligibility, MagicLinkError, MagicLinkService, MagicLinkServiceProvider,
    RAW_TOKEN_BYTES, generate_token, hash_token, normalize_email, normalize_ip,
    validate_callback_url,
};

fn base_builder() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("AUTH_URL", "https://www.kitze.io"),
            ("MAGIC_LINK_TTL_SECS", "900"),
            ("MAGIC_LINK_RATE_LIMIT_WINDOW_SECS", "60"),
            ("MAGIC_LINK_RATE_LIMIT_MAX", "3"),
        ])
        .with_providers(|providers| {
            providers.add(MagicLinkServiceProvider);
        })
        .refresh_database()
}

fn create() -> Application {
    base_builder().create()
}

struct SponsorOnlyEligibility {
    allowed: HashSet<String>,
}

impl MagicLinkEligibility for SponsorOnlyEligibility {
    fn is_eligible<'a>(&'a self, email: &'a str) -> EligibilityFuture<'a> {
        let allowed = self.allowed.contains(&email.to_ascii_lowercase());
        Box::pin(async move { Ok(allowed) })
    }
}

fn create_with_sponsor_eligibility() -> Application {
    let mut allowed = HashSet::new();
    allowed.insert("ada@acme.dev".to_owned());
    let policy: Arc<dyn MagicLinkEligibility> = Arc::new(SponsorOnlyEligibility { allowed });

    base_builder()
        .with_services(move |app| {
            app.instance_as::<dyn MagicLinkEligibility>(Arc::clone(&policy));
        })
        .create()
}

fn create_without_migrations() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("AUTH_URL", "https://www.kitze.io"),
        ])
        .create()
}

#[test]
fn token_generation_hashing_ip_and_callback_validation_work() {
    let t1 = generate_token();
    let t2 = generate_token();
    assert_ne!(t1, t2);
    assert_eq!(t1.len(), 43);
    assert_eq!(URL_SAFE_NO_PAD.decode(&t1).unwrap().len(), RAW_TOKEN_BYTES);

    let h1 = hash_token(&t1);
    assert_eq!(h1.len(), 64);
    assert_eq!(h1, hash_token(&t1));
    assert_ne!(h1, hash_token(&t2));
    assert!(h1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    // IP normalization matches client-ip.ts.
    assert_eq!(normalize_ip("203.0.113.7").as_deref(), Some("203.0.113.7"));
    assert_eq!(
        normalize_ip("::ffff:203.0.113.7").as_deref(),
        Some("203.0.113.7")
    );
    assert_eq!(
        normalize_ip("2001:db8:1:2::1").as_deref(),
        Some("2001:0db8:0001:0002::/64")
    );
    assert_eq!(
        normalize_ip("2001:db8:1:2::99").as_deref(),
        Some("2001:0db8:0001:0002::/64")
    );
    assert_eq!(normalize_ip("203.0.113.7, 1.2.3.4"), None);
    assert_eq!(normalize_ip("not-an-ip"), None);

    // Email normalization.
    assert_eq!(normalize_email("  Ada@Acme.DEV ").unwrap(), "ada@acme.dev");
    assert_eq!(
        normalize_email("Ada+tag@sub.acme.dev").unwrap(),
        "ada+tag@sub.acme.dev"
    );
    assert!(normalize_email("not-an-email").is_err());
    assert!(normalize_email("bad@nodot").is_err());
    assert!(normalize_email("a b@acme.dev").is_err());
    assert!(normalize_email("ada@acme..dev").is_err());
    assert!(normalize_email("ada@-acme.dev").is_err());
    assert!(normalize_email("ada@acme-.dev").is_err());
    assert!(normalize_email(&format!("ada@{}.dev", "a".repeat(64))).is_err());
    assert!(normalize_email(".ada@acme.dev").is_err());
    assert!(normalize_email("ada.@acme.dev").is_err());
    assert!(normalize_email("ada..bob@acme.dev").is_err());

    // Open-redirect protection on callback_url.
    assert_eq!(
        validate_callback_url("/sponsors/manage", Some("https://www.kitze.io")).unwrap(),
        "/sponsors/manage"
    );
    assert_eq!(
        validate_callback_url(
            "https://www.kitze.io/sponsors/manage",
            Some("https://www.kitze.io")
        )
        .unwrap(),
        "https://www.kitze.io/sponsors/manage"
    );
    assert!(validate_callback_url("//evil.example/steal", Some("https://www.kitze.io")).is_err());
    assert!(
        validate_callback_url("https://evil.example/steal", Some("https://www.kitze.io")).is_err()
    );
    assert!(validate_callback_url("/%2f/evil", None).is_err());
    assert!(validate_callback_url("/good\\bad", None).is_err());

    // Default config values match Better Auth sponsor setup (900s, 60s, 3).
    let defaults = MagicLinkConfig::default();
    assert_eq!(defaults.ttl_secs, 900);
    assert_eq!(defaults.rate_limit_window_secs, 60);
    assert_eq!(defaults.rate_limit_max, 3);
}

#[laravel::test(app = create)]
async fn issues_hashed_token_and_atomically_consumes_once(app: Application) -> laravel::Result<()> {
    let service = app.resolve::<MagicLinkService>().await;

    let outcome = service
        .issue_link(
            "Ada@Acme.dev",
            Some("/sponsors/manage"),
            Some("203.0.113.7"),
        )
        .await?;
    let issued = outcome
        .issued()
        .expect("should issue with AllowAllEligibility");
    assert_eq!(issued.email, "ada@acme.dev");
    assert_eq!(issued.callback_url.as_deref(), Some("/sponsors/manage"));
    assert_eq!(issued.token.len(), 43);

    // Debug output must never leak the raw token or verify_url.
    let dbg = format!("{issued:?}");
    assert!(!dbg.contains(&issued.token));
    assert!(dbg.contains("[REDACTED]"));

    let verify_url = issued.verify_url.as_deref().expect("verify_url built");
    assert!(verify_url.starts_with("https://www.kitze.io/api/auth/magic-link/verify?token="));
    assert!(verify_url.contains("callbackURL=%2Fsponsors%2Fmanage"));

    // Only the SHA-256 hash is persisted in "verifications"."identifier", never the raw token.
    let stored_identifier: String =
        db::query!(r#"SELECT "identifier" FROM "verifications" WHERE "id" = {issued.id}"#)
            .scalar()
            .await?
            .expect("verification row stored");
    assert_eq!(stored_identifier, hash_token(&issued.token));
    assert_ne!(stored_identifier, issued.token);

    // First verification succeeds and atomically deletes the token.
    let verified = service.verify_and_consume(&issued.token).await?;
    assert_eq!(verified.email, "ada@acme.dev");
    assert_eq!(verified.callback_url.as_deref(), Some("/sponsors/manage"));

    // Second verification fails because the row was atomically deleted.
    let replay = service.verify_and_consume(&issued.token).await;
    assert!(matches!(replay, Err(MagicLinkError::InvalidToken)));

    // Row is completely gone from verifications.
    let remaining: i64 = db::query!(r#"SELECT COUNT(*) FROM "verifications""#)
        .scalar()
        .await?
        .unwrap_or(0);
    assert_eq!(remaining, 0);

    Ok(())
}

#[laravel::test(app = create)]
async fn concurrent_verify_and_consume_succeeds_at_most_once(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<MagicLinkService>().await;
    let issued = service
        .issue_link(
            "race@acme.dev",
            Some("/sponsors/manage"),
            Some("198.51.100.1"),
        )
        .await?
        .issued()
        .expect("issued");

    let tok = issued.token.as_str();
    let (r0, r1, r2, r3, r4, r5, r6, r7) = tokio::join!(
        service.verify_and_consume(tok),
        service.verify_and_consume(tok),
        service.verify_and_consume(tok),
        service.verify_and_consume(tok),
        service.verify_and_consume(tok),
        service.verify_and_consume(tok),
        service.verify_and_consume(tok),
        service.verify_and_consume(tok),
    );
    let results = [r0, r1, r2, r3, r4, r5, r6, r7];
    let ok_count = results.iter().filter(|r| r.is_ok()).count();
    let invalid_count = results
        .iter()
        .filter(|r| matches!(r, Err(MagicLinkError::InvalidToken)))
        .count();

    assert_eq!(ok_count, 1, "exactly one concurrent consumer must win");
    assert_eq!(invalid_count, 7);

    Ok(())
}

#[laravel::test(app = create)]
async fn rejects_expired_token_and_prunes_stale_rows(app: Application) -> laravel::Result<()> {
    let service = app.resolve::<MagicLinkService>().await;
    let issued = service
        .issue_link("exp@acme.dev", None, Some("203.0.113.9"))
        .await?
        .issued()
        .expect("issued");

    // Backdate expiresAt into the past.
    let past = Timestamp::from_second(1_000_000).unwrap();
    db::query!(r#"UPDATE "verifications" SET "expiresAt" = {past} WHERE "id" = {issued.id}"#)
        .update()
        .await?;

    let err = service
        .verify_and_consume(&issued.token)
        .await
        .expect_err("expired token must fail");
    assert!(matches!(err, MagicLinkError::ExpiredToken));

    // Also test prune_expired on a separate expired row.
    let issued2 = service
        .issue_link("prune@acme.dev", None, Some("203.0.113.10"))
        .await?
        .issued()
        .expect("issued");
    db::query!(r#"UPDATE "verifications" SET "expiresAt" = {past} WHERE "id" = {issued2.id}"#)
        .update()
        .await?;

    let pruned = service.prune_expired().await?;
    assert_eq!(pruned, 1);

    Ok(())
}

#[laravel::test(app = create_with_sponsor_eligibility)]
async fn custom_eligibility_silently_skips_ineligible_emails(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<MagicLinkService>().await;

    // Ineligible email returns Ineligible without inserting a verification row.
    let skipped = service
        .issue_link(
            "stranger@else.dev",
            Some("/sponsors/manage"),
            Some("203.0.113.20"),
        )
        .await?;
    assert_eq!(skipped, IssueMagicLinkOutcome::Ineligible);

    let count: i64 = db::query!(r#"SELECT COUNT(*) FROM "verifications""#)
        .scalar()
        .await?
        .unwrap_or(0);
    assert_eq!(count, 0);

    // Eligible email (case-insensitive) succeeds.
    let allowed = service
        .issue_link(
            "Ada@Acme.dev",
            Some("/sponsors/manage"),
            Some("203.0.113.20"),
        )
        .await?;
    let issued = allowed.issued().expect("sponsor email should be eligible");
    let verified = service.verify_and_consume(&issued.token).await?;
    assert_eq!(verified.email, "ada@acme.dev");

    // Also verify FnEligibility + AllowAllEligibility programmatic overrides work.
    let fn_service = MagicLinkService::new(service.config().clone()).with_eligibility(
        FnEligibility::new(|email| async move { Ok(email.ends_with("@kitze.io")) }),
    );
    assert!(
        fn_service
            .issue_link("hi@kitze.io", None, Some("203.0.113.21"))
            .await?
            .is_issued()
    );
    assert!(
        fn_service
            .issue_link("hi@other.io", None, Some("203.0.113.21"))
            .await?
            .is_ineligible()
    );
    let _allow_all =
        MagicLinkService::new(MagicLinkConfig::default()).with_eligibility(AllowAllEligibility);

    Ok(())
}

#[laravel::test(app = create)]
async fn rate_limiting_enforces_ip_ipv6_subnet_unknown_bucket_and_window_reset(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<MagicLinkService>().await;

    // 3 requests from the same IPv4 succeed; 4th is rate-limited.
    for _ in 0..3 {
        assert!(
            service
                .issue_link("ada@acme.dev", None, Some("203.0.113.7"))
                .await?
                .is_issued()
        );
    }
    let throttled = service
        .issue_link("ada@acme.dev", None, Some("203.0.113.7"))
        .await;
    match throttled {
        Err(MagicLinkError::RateLimited { retry_after_secs }) => {
            assert!((1..=60).contains(&retry_after_secs));
        }
        other => panic!("expected RateLimited, got {other:?}"),
    }

    // Same email from a distinct IPv4 is still rate-limited by the per-email bucket!
    let email_throttled = service
        .issue_link("ADA@Acme.dev", None, Some("203.0.113.8"))
        .await;
    assert!(matches!(
        email_throttled,
        Err(MagicLinkError::RateLimited { .. })
    ));

    // Distinct IPv4 + distinct email is unaffected.
    assert!(
        service
            .issue_link("grace@acme.dev", None, Some("203.0.113.8"))
            .await?
            .is_issued()
    );

    // IPv6 addresses in the same /64 share one bucket (cannot bypass by rotating host bits).
    for host in 1..=3 {
        let ip = format!("2001:db8:1:2::{host}");
        let email = format!("ipv6-{host}@acme.dev");
        assert!(
            service
                .issue_link(&email, None, Some(&ip))
                .await?
                .is_issued()
        );
    }
    let ipv6_throttled = service
        .issue_link("ipv6-4@acme.dev", None, Some("2001:db8:1:2::99"))
        .await;
    assert!(matches!(
        ipv6_throttled,
        Err(MagicLinkError::RateLimited { .. })
    ));

    // Unknown / missing / malformed IPs all share the strict 0.0.0.0 bucket.
    assert!(
        service
            .issue_link("u1@acme.dev", None, None)
            .await?
            .is_issued()
    );
    assert!(
        service
            .issue_link("u2@acme.dev", None, Some("203.0.113.7, 1.2.3.4"))
            .await?
            .is_issued()
    );
    assert!(
        service
            .issue_link("u3@acme.dev", None, Some("0.0.0.0"))
            .await?
            .is_issued()
    );
    let unknown_throttled = service.issue_link("u4@acme.dev", None, None).await;
    match unknown_throttled {
        Err(MagicLinkError::RateLimited { retry_after_secs }) => {
            assert!(retry_after_secs > 60 && retry_after_secs <= 600);
        }
        other => panic!("expected strict unknown-IP RateLimited, got {other:?}"),
    }

    // Verify exact rate_limit key written in Prisma's rate_limit table.
    let key_exists: i64 = db::query!(
        r#"SELECT COUNT(*) FROM "rate_limit" WHERE "key" = '203.0.113.7|/sign-in/magic-link'"#
    )
    .scalar()
    .await?
    .unwrap_or(0);
    assert_eq!(key_exists, 1);

    // Backdating lastRequest past the 60s window resets the counter back to 1.
    let old_ms = laravel::now().timestamp().as_millisecond() - 120_000;
    db::query!(
        r#"UPDATE "rate_limit" SET "lastRequest" = {old_ms} WHERE "key" = '203.0.113.7|/sign-in/magic-link'"#
    )
    .update()
    .await?;

    assert!(
        service
            .issue_link("reset@acme.dev", None, Some("203.0.113.7"))
            .await?
            .is_issued()
    );

    // Prune stale rate-limit rows older than 0s cleans up old buckets.
    let very_old_ms = laravel::now().timestamp().as_millisecond() - 1_000_000;
    db::query!(
        r#"UPDATE "rate_limit" SET "lastRequest" = {very_old_ms} WHERE "key" = '203.0.113.8|/sign-in/magic-link'"#
    )
    .update()
    .await?;
    let pruned = service.prune_rate_limits(500).await?;
    assert_eq!(pruned, 1);

    Ok(())
}

#[laravel::test(app = create_without_migrations)]
async fn works_directly_against_prisma_auth_foundation_schema(
    _app: Application,
) -> laravel::Result<()> {
    // Exact table/column names & constraints from packages/db/prisma/migrations/20260908000000_auth_foundation/migration.sql
    db::query!(
        r#"CREATE TABLE "verifications" (
            "id" TEXT NOT NULL PRIMARY KEY,
            "identifier" TEXT NOT NULL,
            "value" TEXT NOT NULL,
            "expiresAt" TIMESTAMP(3) NOT NULL,
            "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
            "updatedAt" TIMESTAMP(3) NOT NULL
        )"#
    )
    .statement()
    .await?;

    db::query!(
        r#"CREATE TABLE "rate_limit" (
            "id" TEXT NOT NULL PRIMARY KEY,
            "key" TEXT NOT NULL UNIQUE,
            "count" INTEGER NOT NULL,
            "lastRequest" BIGINT NOT NULL
        )"#
    )
    .statement()
    .await?;

    db::query!(r#"CREATE INDEX "verifications_identifier_idx" ON "verifications"("identifier")"#)
        .statement()
        .await?;

    let service = MagicLinkService::new(MagicLinkConfig::default());
    let issued = service
        .issue_link(
            "sponsor@kitze.io",
            Some("/sponsors/manage"),
            Some("192.0.2.42"),
        )
        .await?
        .issued()
        .expect("issued");

    let verified = service
        .verify_and_consume_with_ip(&issued.token, Some("192.0.2.42"))
        .await?;
    assert_eq!(verified.email, "sponsor@kitze.io");
    assert_eq!(verified.callback_url.as_deref(), Some("/sponsors/manage"));

    Ok(())
}

#[laravel::test(app = create)]
async fn unknown_ip_max_zero_denies_instead_of_bypassing_throttling(
    _app: Application,
) -> laravel::Result<()> {
    let mut cfg = MagicLinkConfig::default();
    cfg.rate_limit_max = 3;
    cfg.unknown_ip_max = 0;
    cfg.unknown_ip_window_secs = 600;
    let service = MagicLinkService::new(cfg);

    let err = service
        .issue_link("blocked@acme.dev", None, None)
        .await
        .expect_err("unknown_ip_max=0 must deny unknown-IP requests");
    assert!(matches!(
        err,
        MagicLinkError::RateLimited {
            retry_after_secs: 600
        }
    ));

    // Known IPs remain permitted under rate_limit_max=3.
    assert!(
        service
            .issue_link("allowed@acme.dev", None, Some("203.0.113.55"))
            .await?
            .is_issued()
    );

    Ok(())
}

fn create_with_failing_eligibility_factory() -> Application {
    base_builder()
        .with_services(|app| {
            app.singleton_as::<dyn MagicLinkEligibility, _, _>(async |_app| {
                Err::<Arc<dyn MagicLinkEligibility>, _>(laravel::Error::msg(
                    "eligibility backend unavailable",
                ))
            });
        })
        .create()
}

#[laravel::test(app = create_with_failing_eligibility_factory)]
async fn failing_eligibility_factory_fails_closed_instead_of_allow_all(
    _app: Application,
) -> laravel::Result<()> {
    let resolved = laravel::container::resolve::<MagicLinkService>().await;
    assert!(
        resolved.is_err(),
        "MagicLinkService resolution must propagate registered eligibility factory failures"
    );
    Ok(())
}

#[laravel::test(app = create)]
async fn per_email_rate_limit_stops_inbox_bombing_across_rotating_ips(
    app: Application,
) -> laravel::Result<()> {
    let service = app.resolve::<MagicLinkService>().await;

    // 3 requests targeting the same normalized email (with casing/whitespace variations)
    // across 3 distinct IPs exhaust the per-email bucket.
    let inputs = [
        ("victim@acme.dev", "198.51.100.10"),
        ("VICTIM@Acme.dev", "198.51.100.11"),
        ("  victim@ACME.dev ", "198.51.100.12"),
    ];
    for (email, ip) in inputs {
        assert!(service.issue_link(email, None, Some(ip)).await?.is_issued());
    }

    // 4th attempt from a fresh IP MUST be rate-limited.
    let bombed = service
        .issue_link("victim@acme.dev", None, Some("198.51.100.13"))
        .await;
    assert!(matches!(
        bombed,
        Err(MagicLinkError::RateLimited { retry_after_secs }) if (1..=60).contains(&retry_after_secs)
    ));

    // A different recipient from a fresh IP is unaffected.
    assert!(
        service
            .issue_link("bystander@acme.dev", None, Some("198.51.100.14"))
            .await?
            .is_issued()
    );

    Ok(())
}

#[laravel::test(app = create)]
async fn verify_and_consume_revalidates_stored_callback_url_against_current_app_origin(
    _app: Application,
) -> laravel::Result<()> {
    let mut old_cfg = MagicLinkConfig::default();
    old_cfg.app_url = "https://old.example.com".into();
    let old_service = MagicLinkService::new(old_cfg);

    let issued_abs = old_service
        .issue_link(
            "origin@acme.dev",
            Some("https://old.example.com/dashboard"),
            Some("203.0.113.70"),
        )
        .await?
        .issued()
        .expect("issued");
    let issued_rel = old_service
        .issue_link(
            "rel@acme.dev",
            Some("/sponsors/manage"),
            Some("203.0.113.71"),
        )
        .await?
        .issued()
        .expect("issued");

    // App origin changed before the user clicked the magic link.
    let mut new_cfg = MagicLinkConfig::default();
    new_cfg.app_url = "https://new.example.com".into();
    let new_service = MagicLinkService::new(new_cfg);

    // Absolute callback pointing to the old origin MUST be dropped so it cannot redirect off-origin.
    let verified_abs = new_service.verify_and_consume(&issued_abs.token).await?;
    assert_eq!(verified_abs.email, "origin@acme.dev");
    assert_eq!(verified_abs.callback_url, None);

    // Site-relative callback path remains valid across origin changes.
    let verified_rel = new_service.verify_and_consume(&issued_rel.token).await?;
    assert_eq!(verified_rel.email, "rel@acme.dev");
    assert_eq!(
        verified_rel.callback_url.as_deref(),
        Some("/sponsors/manage")
    );

    // Tampered DB row with an off-origin URL is also stripped on verify_and_consume.
    let issued_tampered = new_service
        .issue_link("tamper@acme.dev", Some("/ok"), Some("203.0.113.72"))
        .await?
        .issued()
        .expect("issued");
    let evil_val = r#"{"email":"tamper@acme.dev","callbackUrl":"https://evil.example/steal"}"#;
    db::query!(
        r#"UPDATE "verifications" SET "value" = {evil_val} WHERE "id" = {issued_tampered.id}"#
    )
    .update()
    .await?;
    let verified_tampered = new_service
        .verify_and_consume(&issued_tampered.token)
        .await?;
    assert_eq!(verified_tampered.callback_url, None);

    Ok(())
}

#[laravel::test(app = create)]
async fn ipv6_loopback_uses_known_ip_policy_not_unknown_bucket(
    _app: Application,
) -> laravel::Result<()> {
    let mut cfg = MagicLinkConfig::default();
    cfg.rate_limit_max = 2;
    cfg.rate_limit_window_secs = 60;
    cfg.unknown_ip_max = 0;
    cfg.unknown_ip_window_secs = 600;
    let service = MagicLinkService::new(cfg);

    // ::1 must be treated as a known IP (not blocked by unknown_ip_max = 0).
    assert!(
        service
            .issue_link("loop1@acme.dev", None, Some("::1"))
            .await?
            .is_issued()
    );
    assert!(
        service
            .issue_link("loop2@acme.dev", None, Some("::1"))
            .await?
            .is_issued()
    );
    let limited = service
        .issue_link("loop3@acme.dev", None, Some("::1"))
        .await
        .expect_err("3rd request from ::1 should hit known-IP window");
    assert!(matches!(
        limited,
        MagicLinkError::RateLimited { retry_after_secs } if retry_after_secs <= 60
    ));

    // Unspecified :: still hits unknown-IP policy (unknown_ip_max = 0 -> retry_after 600).
    let unspec = service
        .issue_link("unspec@acme.dev", None, Some("::"))
        .await
        .expect_err(":: must hit unknown-IP policy");
    assert!(matches!(
        unspec,
        MagicLinkError::RateLimited {
            retry_after_secs: 600
        }
    ));

    Ok(())
}

#[laravel::test(app = create)]
async fn unrepresentable_ttl_or_window_returns_invalid_configuration(
    _app: Application,
) -> laravel::Result<()> {
    let mut bad_ttl = MagicLinkConfig::default();
    bad_ttl.ttl_secs = u64::MAX;
    let service = MagicLinkService::new(bad_ttl);
    let err = service
        .issue_link("ttl@acme.dev", None, Some("203.0.113.80"))
        .await
        .expect_err("overflowing TTL must fail");
    assert!(matches!(err, MagicLinkError::InvalidConfiguration(_)));

    let mut bad_window = MagicLinkConfig::default();
    bad_window.rate_limit_window_secs = u64::MAX;
    let service = MagicLinkService::new(bad_window);
    let err = service
        .issue_link("win@acme.dev", None, Some("203.0.113.81"))
        .await
        .expect_err("overflowing rate-limit window must fail");
    assert!(matches!(err, MagicLinkError::InvalidConfiguration(_)));

    Ok(())
}
