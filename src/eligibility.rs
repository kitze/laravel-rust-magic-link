use std::future::Future;
use std::pin::Pin;

/// Boxed future returned by [`MagicLinkEligibility::is_eligible`].
pub type EligibilityFuture<'a> = Pin<Box<dyn Future<Output = laravel::Result<bool>> + Send + 'a>>;

/// Policy controlling which email addresses are eligible to receive a magic sign-in link.
///
/// Returning `Ok(false)` suppresses token issuance without returning an error, allowing callers to
/// respond identically for eligible and ineligible emails so account or sponsor status is never
/// leaked.
pub trait MagicLinkEligibility: Send + Sync {
    /// Checks whether `email` (already trimmed and lowercased) may be issued a magic link.
    fn is_eligible<'a>(&'a self, email: &'a str) -> EligibilityFuture<'a>;
}

/// Default eligibility policy that permits any syntactically valid email address.
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowAllEligibility;

impl MagicLinkEligibility for AllowAllEligibility {
    fn is_eligible<'a>(&'a self, _email: &'a str) -> EligibilityFuture<'a> {
        Box::pin(async { Ok(true) })
    }
}

/// Closure-backed [`MagicLinkEligibility`] adapter for lightweight custom policies and tests.
pub struct FnEligibility<F>(F);

impl<F> std::fmt::Debug for FnEligibility<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FnEligibility(..)")
    }
}

impl<F, Fut> FnEligibility<F>
where
    F: Fn(String) -> Fut + Send + Sync,
    Fut: Future<Output = laravel::Result<bool>> + Send + 'static,
{
    #[must_use]
    pub fn new(f: F) -> Self {
        Self(f)
    }
}

impl<F, Fut> MagicLinkEligibility for FnEligibility<F>
where
    F: Fn(String) -> Fut + Send + Sync,
    Fut: Future<Output = laravel::Result<bool>> + Send + 'static,
{
    fn is_eligible<'a>(&'a self, email: &'a str) -> EligibilityFuture<'a> {
        let fut = (self.0)(email.to_owned());
        Box::pin(fut)
    }
}
