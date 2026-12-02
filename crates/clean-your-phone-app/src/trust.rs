//! Typed trust boundaries for future authenticated approval flows.
//! No production provider is implemented; local sessions are not authentication evidence.

use crate::analysis::{CleanupPlan, CleanupPlanItem};
use async_trait::async_trait;
use clean_your_phone_core::{DeviceId, LocalOperatorId};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthenticationMethod {
    Passkey,
    OperatingSystem,
    Password,
    ExternalIdentityProvider,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticationChallenge {
    challenge_id: String,
    local_operator_id: LocalOperatorId,
    created_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    nonce: [u8; 32],
}

impl AuthenticationChallenge {
    pub(crate) fn new(
        id: impl Into<String>,
        operator: LocalOperatorId,
        created: u64,
        expires: u64,
    ) -> Result<Self, TrustBoundaryError> {
        let id = id.into();
        if !valid_id(&id) {
            return Err(TrustBoundaryError::InvalidIdentifier);
        }
        if expires <= created {
            return Err(TrustBoundaryError::InvalidTimeWindow);
        }
        let mut nonce = [0_u8; 32];
        getrandom::fill(&mut nonce).map_err(|_| TrustBoundaryError::RandomnessUnavailable)?;
        Ok(Self {
            challenge_id: id,
            local_operator_id: operator,
            created_at_unix_ms: created,
            expires_at_unix_ms: expires,
            nonce,
        })
    }
    pub fn challenge_id(&self) -> &str {
        &self.challenge_id
    }
    pub fn local_operator_id(&self) -> &LocalOperatorId {
        &self.local_operator_id
    }
    pub fn created_at_unix_ms(&self) -> u64 {
        self.created_at_unix_ms
    }
    pub fn expires_at_unix_ms(&self) -> u64 {
        self.expires_at_unix_ms
    }
    /// Cryptographically random, per-challenge nonce; providers must bind their result to it.
    pub fn nonce(&self) -> &[u8; 32] {
        &self.nonce
    }
}

/// Opaque evidence minted only by an in-crate adapter after independent credential verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedPrincipal {
    principal_id: String,
    local_operator_id: LocalOperatorId,
    method: AuthenticationMethod,
    authenticated_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    authentication_challenge_nonce_sha256: String,
}

impl AuthenticatedPrincipal {
    // Reserved for a future in-crate native authenticator; no production provider exists yet.
    #[allow(dead_code)]
    pub(crate) fn verified(
        id: String,
        challenge: &AuthenticationChallenge,
        method: AuthenticationMethod,
        at: u64,
        expires: u64,
    ) -> Result<Self, TrustBoundaryError> {
        if !valid_id(&id) {
            return Err(TrustBoundaryError::InvalidIdentifier);
        }
        if expires <= at
            || at < challenge.created_at_unix_ms
            || expires > challenge.expires_at_unix_ms
        {
            return Err(TrustBoundaryError::InvalidTimeWindow);
        }
        Ok(Self {
            principal_id: id,
            local_operator_id: challenge.local_operator_id.clone(),
            method,
            authenticated_at_unix_ms: at,
            expires_at_unix_ms: expires,
            authentication_challenge_nonce_sha256: sha256_hex(challenge.nonce()),
        })
    }
    pub(crate) fn matches_authentication_challenge(
        &self,
        challenge: &AuthenticationChallenge,
    ) -> bool {
        self.local_operator_id == challenge.local_operator_id
            && self.authentication_challenge_nonce_sha256 == sha256_hex(challenge.nonce())
            && self.authenticated_at_unix_ms >= challenge.created_at_unix_ms
            && self.expires_at_unix_ms <= challenge.expires_at_unix_ms
    }
    pub fn principal_id(&self) -> &str {
        &self.principal_id
    }
    pub fn local_operator_id(&self) -> &LocalOperatorId {
        &self.local_operator_id
    }
    pub fn method(&self) -> AuthenticationMethod {
        self.method
    }
    pub fn authenticated_at_unix_ms(&self) -> u64 {
        self.authenticated_at_unix_ms
    }
    pub fn expires_at_unix_ms(&self) -> u64 {
        self.expires_at_unix_ms
    }
    pub fn validate_at(&self, now: u64) -> Result<(), TrustBoundaryError> {
        if now < self.authenticated_at_unix_ms {
            return Err(TrustBoundaryError::NotYetValid);
        }
        if now >= self.expires_at_unix_ms {
            return Err(TrustBoundaryError::Expired);
        }
        Ok(())
    }
}

#[async_trait]
pub trait OperatorAuthenticator: Send + Sync {
    async fn authenticate(
        &self,
        challenge: &AuthenticationChallenge,
    ) -> Result<AuthenticatedPrincipal, TrustBoundaryError>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanConfirmationChallenge {
    challenge_id: String,
    principal_id: String,
    plan_digest_sha256: String,
    device_id: DeviceId,
    created_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    nonce: [u8; 32],
}

impl HumanConfirmationChallenge {
    pub(crate) fn new(
        id: impl Into<String>,
        principal: &AuthenticatedPrincipal,
        digest: impl Into<String>,
        device: DeviceId,
        created: u64,
        expires: u64,
    ) -> Result<Self, TrustBoundaryError> {
        let id = id.into();
        let digest = digest.into();
        if !valid_id(&id) || !valid_digest(&digest) {
            return Err(TrustBoundaryError::InvalidIdentifier);
        }
        if expires <= created || expires > principal.expires_at_unix_ms {
            return Err(TrustBoundaryError::InvalidTimeWindow);
        }
        principal.validate_at(created)?;
        let mut nonce = [0_u8; 32];
        getrandom::fill(&mut nonce).map_err(|_| TrustBoundaryError::RandomnessUnavailable)?;
        Ok(Self {
            challenge_id: id,
            principal_id: principal.principal_id.clone(),
            plan_digest_sha256: digest,
            device_id: device,
            created_at_unix_ms: created,
            expires_at_unix_ms: expires,
            nonce,
        })
    }
    pub fn challenge_id(&self) -> &str {
        &self.challenge_id
    }
    pub fn principal_id(&self) -> &str {
        &self.principal_id
    }
    pub fn plan_digest_sha256(&self) -> &str {
        &self.plan_digest_sha256
    }
    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }
    pub fn created_at_unix_ms(&self) -> u64 {
        self.created_at_unix_ms
    }
    pub fn expires_at_unix_ms(&self) -> u64 {
        self.expires_at_unix_ms
    }
    /// Nonce to display in the trusted confirmation surface and bind into its receipt.
    pub fn nonce(&self) -> &[u8; 32] {
        &self.nonce
    }
}

/// Opaque receipt minted only after a trusted UI/OS adapter observes a human confirmation action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanConfirmationReceipt {
    challenge_id: String,
    principal_id: String,
    plan_digest_sha256: String,
    device_id: DeviceId,
    confirmed_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    nonce: [u8; 32],
}

impl HumanConfirmationReceipt {
    // Reserved for a future in-crate trusted confirmation provider.
    #[allow(dead_code)]
    pub(crate) fn verified(
        challenge: &HumanConfirmationChallenge,
        principal: &AuthenticatedPrincipal,
        at: u64,
    ) -> Result<Self, TrustBoundaryError> {
        principal.validate_at(at)?;
        if principal.principal_id != challenge.principal_id
            || at < challenge.created_at_unix_ms
            || at >= challenge.expires_at_unix_ms
        {
            return Err(TrustBoundaryError::ChallengeMismatch);
        }
        Ok(Self {
            challenge_id: challenge.challenge_id.clone(),
            principal_id: challenge.principal_id.clone(),
            plan_digest_sha256: challenge.plan_digest_sha256.clone(),
            device_id: challenge.device_id.clone(),
            confirmed_at_unix_ms: at,
            expires_at_unix_ms: challenge.expires_at_unix_ms,
            nonce: challenge.nonce,
        })
    }
    pub fn confirmed_at_unix_ms(&self) -> u64 {
        self.confirmed_at_unix_ms
    }

    pub fn validate_for(
        &self,
        challenge: &HumanConfirmationChallenge,
        principal: &AuthenticatedPrincipal,
        digest: &str,
        device: &DeviceId,
        now: u64,
    ) -> Result<(), TrustBoundaryError> {
        principal.validate_at(now)?;
        if challenge.principal_id != principal.principal_id
            || self.challenge_id != challenge.challenge_id
            || self.principal_id != principal.principal_id
            || self.plan_digest_sha256 != digest
            || self.plan_digest_sha256 != challenge.plan_digest_sha256
            || self.device_id != *device
            || self.device_id != challenge.device_id
            || self.expires_at_unix_ms != challenge.expires_at_unix_ms
            || self.nonce != challenge.nonce
            || self.confirmed_at_unix_ms < challenge.created_at_unix_ms
            || now < self.confirmed_at_unix_ms
            || now >= self.expires_at_unix_ms
            || now >= challenge.expires_at_unix_ms
        {
            return Err(TrustBoundaryError::ChallengeMismatch);
        }
        Ok(())
    }
}

/// Immutable, application-created presentation data for the exact plan a trusted UI must show.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedConfirmationView {
    device_id: DeviceId,
    plan_digest_sha256: String,
    items: Vec<CleanupPlanItem>,
    is_executable: bool,
}

impl TrustedConfirmationView {
    pub(crate) fn for_plan(
        plan: &CleanupPlan,
        challenge: &HumanConfirmationChallenge,
    ) -> Result<Self, TrustBoundaryError> {
        let digest = crate::approval::plan_digest(plan)
            .map_err(|_| TrustBoundaryError::ConfirmationViewMismatch)?;
        if plan.device_id != *challenge.device_id()
            || digest != challenge.plan_digest_sha256()
            || plan.items.is_empty()
        {
            return Err(TrustBoundaryError::ConfirmationViewMismatch);
        }
        Ok(Self {
            device_id: plan.device_id.clone(),
            plan_digest_sha256: digest,
            items: plan.items.clone(),
            is_executable: plan.is_executable,
        })
    }

    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }
    pub fn plan_digest_sha256(&self) -> &str {
        &self.plan_digest_sha256
    }
    /// Exact proposed package operations and their reviewed rationale/preconditions.
    pub fn items(&self) -> &[CleanupPlanItem] {
        &self.items
    }
    /// Current plans are non-executable. A UI must not imply that approval executes them.
    pub fn is_executable(&self) -> bool {
        self.is_executable
    }
}

/// Explicit human decision. Cancellation is not a confirmation and carries no receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HumanConfirmationDecision {
    Confirmed(HumanConfirmationReceipt),
    Cancelled,
}

#[async_trait]
pub trait HumanConfirmationProvider: Send + Sync {
    /// The provider must display this exact immutable view in a trusted, app-owned surface.
    /// It must not accept a decision from CLI/MCP/agent-controlled input.
    async fn confirm(
        &self,
        view: &TrustedConfirmationView,
        challenge: &HumanConfirmationChallenge,
        principal: &AuthenticatedPrincipal,
    ) -> Result<HumanConfirmationDecision, TrustBoundaryError>;
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum TrustBoundaryError {
    #[error("identifier or SHA-256 digest is invalid")]
    InvalidIdentifier,
    #[error("validity window must have a positive duration")]
    InvalidTimeWindow,
    #[error("authentication evidence is not valid yet")]
    NotYetValid,
    #[error("authentication or confirmation evidence has expired")]
    Expired,
    #[error("confirmation does not match the trusted challenge")]
    ChallengeMismatch,
    #[error("operating-system randomness is unavailable")]
    RandomnessUnavailable,
    #[error("native host authentication is not implemented")]
    NativeAuthenticationUnavailable,
    #[error("trusted app-owned confirmation surface is not implemented")]
    TrustedConfirmationUnavailable,
    #[error("confirmation presentation does not match the exact plan and challenge")]
    ConfirmationViewMismatch,
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn confirmation_challenge_cannot_outlive_authenticated_principal() {
        let operator = LocalOperatorId::new("operator-expiry").unwrap();
        let auth = AuthenticationChallenge::new("auth-expiry", operator, 100, 300).unwrap();
        let principal = AuthenticatedPrincipal::verified(
            "principal-expiry".into(),
            &auth,
            AuthenticationMethod::OperatingSystem,
            100,
            300,
        )
        .unwrap();
        let result = HumanConfirmationChallenge::new(
            "challenge-too-long",
            &principal,
            "a".repeat(64),
            DeviceId::new("device-expiry").unwrap(),
            150,
            301,
        );
        assert_eq!(result, Err(TrustBoundaryError::InvalidTimeWindow));
    }

    #[test]
    fn confirmation_receipt_rejects_a_different_challenge_principal() {
        let operator_a = LocalOperatorId::new("operator-a").unwrap();
        let operator_b = LocalOperatorId::new("operator-b").unwrap();
        let auth_a = AuthenticationChallenge::new("auth-a", operator_a, 100, 900).unwrap();
        let auth_b = AuthenticationChallenge::new("auth-b", operator_b, 100, 900).unwrap();
        let principal_a = AuthenticatedPrincipal::verified(
            "principal-a".into(),
            &auth_a,
            AuthenticationMethod::Passkey,
            100,
            900,
        )
        .unwrap();
        let principal_b = AuthenticatedPrincipal::verified(
            "principal-b".into(),
            &auth_b,
            AuthenticationMethod::Passkey,
            100,
            900,
        )
        .unwrap();
        let device = DeviceId::new("device-a").unwrap();
        let digest = "c".repeat(64);
        let challenge = HumanConfirmationChallenge::new(
            "challenge-a",
            &principal_a,
            digest.clone(),
            device.clone(),
            150,
            600,
        )
        .unwrap();
        let receipt = HumanConfirmationReceipt::verified(&challenge, &principal_a, 200).unwrap();
        assert_eq!(
            receipt.validate_for(&challenge, &principal_b, &digest, &device, 250),
            Err(TrustBoundaryError::ChallengeMismatch),
        );
    }

    #[test]
    fn authenticated_principal_is_bound_to_the_exact_random_authentication_nonce() {
        let operator = LocalOperatorId::new("operator-nonce").unwrap();
        let challenge_a =
            AuthenticationChallenge::new("auth-nonce-a", operator.clone(), 100, 900).unwrap();
        let challenge_b = AuthenticationChallenge::new("auth-nonce-b", operator, 100, 900).unwrap();
        assert_ne!(challenge_a.nonce(), challenge_b.nonce());
        let principal = AuthenticatedPrincipal::verified(
            "principal-nonce".into(),
            &challenge_a,
            AuthenticationMethod::OperatingSystem,
            100,
            900,
        )
        .unwrap();
        assert!(principal.matches_authentication_challenge(&challenge_a));
        assert!(!principal.matches_authentication_challenge(&challenge_b));
    }

    #[test]
    fn receipt_cannot_be_replayed_against_a_fresh_nonce_with_same_visible_fields() {
        let operator = LocalOperatorId::new("operator-replay").unwrap();
        let auth = AuthenticationChallenge::new("auth-replay", operator, 100, 1_000).unwrap();
        let principal = AuthenticatedPrincipal::verified(
            "principal-replay".into(),
            &auth,
            AuthenticationMethod::OperatingSystem,
            100,
            1_000,
        )
        .unwrap();
        let device = DeviceId::new("device-replay").unwrap();
        let digest = "d".repeat(64);
        let first = HumanConfirmationChallenge::new(
            "same-visible-id",
            &principal,
            digest.clone(),
            device.clone(),
            150,
            500,
        )
        .unwrap();
        let second = HumanConfirmationChallenge::new(
            "same-visible-id",
            &principal,
            digest.clone(),
            device.clone(),
            150,
            500,
        )
        .unwrap();
        let receipt = HumanConfirmationReceipt::verified(&first, &principal, 200).unwrap();
        assert_ne!(first.nonce(), second.nonce());
        assert_eq!(
            receipt.validate_for(&second, &principal, &digest, &device, 250),
            Err(TrustBoundaryError::ChallengeMismatch),
        );
    }

    #[test]
    fn receipt_is_bound_to_principal_plan_device_and_expiry() {
        let operator = LocalOperatorId::new("operator-1").unwrap();
        let auth = AuthenticationChallenge::new("auth-1", operator, 100, 1_000).unwrap();
        let principal = AuthenticatedPrincipal::verified(
            "principal-1".into(),
            &auth,
            AuthenticationMethod::Passkey,
            100,
            1_000,
        )
        .unwrap();
        let device = DeviceId::new("device-1").unwrap();
        let digest = "a".repeat(64);
        let challenge = HumanConfirmationChallenge::new(
            "challenge-1",
            &principal,
            digest.clone(),
            device.clone(),
            150,
            500,
        )
        .unwrap();
        let receipt = HumanConfirmationReceipt::verified(&challenge, &principal, 200).unwrap();
        assert!(
            receipt
                .validate_for(&challenge, &principal, &digest, &device, 250)
                .is_ok()
        );
        assert_eq!(
            receipt.validate_for(&challenge, &principal, &"b".repeat(64), &device, 250),
            Err(TrustBoundaryError::ChallengeMismatch)
        );
        assert_eq!(
            receipt.validate_for(&challenge, &principal, &digest, &device, 500),
            Err(TrustBoundaryError::ChallengeMismatch)
        );
    }
}
