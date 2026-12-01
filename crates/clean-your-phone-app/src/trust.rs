//! Typed trust boundaries for future authenticated approval flows.
//! No production provider is implemented; local sessions are not authentication evidence.

use async_trait::async_trait;
use clean_your_phone_core::{DeviceId, LocalOperatorId};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthenticationMethod { Passkey, OperatingSystem, Password, ExternalIdentityProvider }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticationChallenge {
    challenge_id: String,
    local_operator_id: LocalOperatorId,
    created_at_unix_ms: u64,
    expires_at_unix_ms: u64,
}

impl AuthenticationChallenge {
    pub(crate) fn new(id: impl Into<String>, operator: LocalOperatorId, created: u64, expires: u64) -> Result<Self, TrustBoundaryError> {
        let id = id.into();
        if !valid_id(&id) { return Err(TrustBoundaryError::InvalidIdentifier); }
        if expires <= created { return Err(TrustBoundaryError::InvalidTimeWindow); }
        Ok(Self { challenge_id: id, local_operator_id: operator, created_at_unix_ms: created, expires_at_unix_ms: expires })
    }
    pub fn challenge_id(&self) -> &str { &self.challenge_id }
    pub fn local_operator_id(&self) -> &LocalOperatorId { &self.local_operator_id }
    pub fn created_at_unix_ms(&self) -> u64 { self.created_at_unix_ms }
    pub fn expires_at_unix_ms(&self) -> u64 { self.expires_at_unix_ms }
}

/// Opaque evidence minted only by an in-crate adapter after independent credential verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedPrincipal {
    principal_id: String,
    local_operator_id: LocalOperatorId,
    method: AuthenticationMethod,
    authenticated_at_unix_ms: u64,
    expires_at_unix_ms: u64,
}

impl AuthenticatedPrincipal {
    pub(crate) fn verified(id: String, operator: LocalOperatorId, method: AuthenticationMethod, at: u64, expires: u64) -> Result<Self, TrustBoundaryError> {
        if !valid_id(&id) { return Err(TrustBoundaryError::InvalidIdentifier); }
        if expires <= at { return Err(TrustBoundaryError::InvalidTimeWindow); }
        Ok(Self { principal_id: id, local_operator_id: operator, method, authenticated_at_unix_ms: at, expires_at_unix_ms: expires })
    }
    pub fn principal_id(&self) -> &str { &self.principal_id }
    pub fn local_operator_id(&self) -> &LocalOperatorId { &self.local_operator_id }
    pub fn method(&self) -> AuthenticationMethod { self.method }
    pub fn authenticated_at_unix_ms(&self) -> u64 { self.authenticated_at_unix_ms }
    pub fn expires_at_unix_ms(&self) -> u64 { self.expires_at_unix_ms }
    pub fn validate_at(&self, now: u64) -> Result<(), TrustBoundaryError> {
        if now < self.authenticated_at_unix_ms { return Err(TrustBoundaryError::NotYetValid); }
        if now >= self.expires_at_unix_ms { return Err(TrustBoundaryError::Expired); }
        Ok(())
    }
}

#[async_trait]
pub trait OperatorAuthenticator: Send + Sync {
    async fn authenticate(&self, challenge: &AuthenticationChallenge) -> Result<AuthenticatedPrincipal, TrustBoundaryError>;
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HumanConfirmationChallenge {
    challenge_id: String,
    principal_id: String,
    plan_digest_sha256: String,
    device_id: DeviceId,
    created_at_unix_ms: u64,
    expires_at_unix_ms: u64,
}

impl HumanConfirmationChallenge {
    pub(crate) fn new(id: impl Into<String>, principal: &AuthenticatedPrincipal, digest: impl Into<String>, device: DeviceId, created: u64, expires: u64) -> Result<Self, TrustBoundaryError> {
        let id = id.into();
        let digest = digest.into();
        if !valid_id(&id) || !valid_digest(&digest) { return Err(TrustBoundaryError::InvalidIdentifier); }
        if expires <= created || expires > principal.expires_at_unix_ms { return Err(TrustBoundaryError::InvalidTimeWindow); }
        principal.validate_at(created)?;
        Ok(Self { challenge_id: id, principal_id: principal.principal_id.clone(), plan_digest_sha256: digest, device_id: device, created_at_unix_ms: created, expires_at_unix_ms: expires })
    }
    pub fn challenge_id(&self) -> &str { &self.challenge_id }
    pub fn principal_id(&self) -> &str { &self.principal_id }
    pub fn plan_digest_sha256(&self) -> &str { &self.plan_digest_sha256 }
    pub fn device_id(&self) -> &DeviceId { &self.device_id }
    pub fn created_at_unix_ms(&self) -> u64 { self.created_at_unix_ms }
    pub fn expires_at_unix_ms(&self) -> u64 { self.expires_at_unix_ms }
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
}

impl HumanConfirmationReceipt {
    pub(crate) fn verified(challenge: &HumanConfirmationChallenge, principal: &AuthenticatedPrincipal, at: u64) -> Result<Self, TrustBoundaryError> {
        principal.validate_at(at)?;
        if principal.principal_id != challenge.principal_id || at < challenge.created_at_unix_ms || at >= challenge.expires_at_unix_ms {
            return Err(TrustBoundaryError::ChallengeMismatch);
        }
        Ok(Self { challenge_id: challenge.challenge_id.clone(), principal_id: challenge.principal_id.clone(), plan_digest_sha256: challenge.plan_digest_sha256.clone(), device_id: challenge.device_id.clone(), confirmed_at_unix_ms: at, expires_at_unix_ms: challenge.expires_at_unix_ms })
    }
    pub fn confirmed_at_unix_ms(&self) -> u64 { self.confirmed_at_unix_ms }

    pub fn validate_for(&self, challenge: &HumanConfirmationChallenge, principal: &AuthenticatedPrincipal, digest: &str, device: &DeviceId, now: u64) -> Result<(), TrustBoundaryError> {
        principal.validate_at(now)?;
        if challenge.principal_id != principal.principal_id || self.challenge_id != challenge.challenge_id || self.principal_id != principal.principal_id || self.plan_digest_sha256 != digest || self.plan_digest_sha256 != challenge.plan_digest_sha256 || self.device_id != *device || self.device_id != challenge.device_id || self.expires_at_unix_ms != challenge.expires_at_unix_ms || self.confirmed_at_unix_ms < challenge.created_at_unix_ms || now < self.confirmed_at_unix_ms || now >= self.expires_at_unix_ms || now >= challenge.expires_at_unix_ms {
            return Err(TrustBoundaryError::ChallengeMismatch);
        }
        Ok(())
    }
}

#[async_trait]
pub trait HumanConfirmationProvider: Send + Sync {
    async fn confirm(&self, challenge: &HumanConfirmationChallenge, principal: &AuthenticatedPrincipal) -> Result<HumanConfirmationReceipt, TrustBoundaryError>;
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum TrustBoundaryError {
    #[error("identifier or SHA-256 digest is invalid")] InvalidIdentifier,
    #[error("validity window must have a positive duration")] InvalidTimeWindow,
    #[error("authentication evidence is not valid yet")] NotYetValid,
    #[error("authentication or confirmation evidence has expired")] Expired,
    #[error("confirmation does not match the trusted challenge")] ChallengeMismatch,
}

fn valid_id(value: &str) -> bool { !value.is_empty() && value.len() <= 128 && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) }
fn valid_digest(value: &str) -> bool { value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn confirmation_challenge_cannot_outlive_authenticated_principal() {
        let operator = LocalOperatorId::new("operator-expiry").unwrap();
        let principal = AuthenticatedPrincipal::verified(
            "principal-expiry".into(), operator, AuthenticationMethod::OperatingSystem, 100, 300,
        ).unwrap();
        let result = HumanConfirmationChallenge::new(
            "challenge-too-long", &principal, "a".repeat(64),
            DeviceId::new("device-expiry").unwrap(), 150, 301,
        );
        assert_eq!(result, Err(TrustBoundaryError::InvalidTimeWindow));
    }

    #[test]
    fn confirmation_receipt_rejects_a_different_challenge_principal() {
        let operator_a = LocalOperatorId::new("operator-a").unwrap();
        let operator_b = LocalOperatorId::new("operator-b").unwrap();
        let principal_a = AuthenticatedPrincipal::verified(
            "principal-a".into(), operator_a, AuthenticationMethod::Passkey, 100, 900,
        ).unwrap();
        let principal_b = AuthenticatedPrincipal::verified(
            "principal-b".into(), operator_b, AuthenticationMethod::Passkey, 100, 900,
        ).unwrap();
        let device = DeviceId::new("device-a").unwrap();
        let digest = "c".repeat(64);
        let challenge = HumanConfirmationChallenge::new(
            "challenge-a", &principal_a, digest.clone(), device.clone(), 150, 600,
        ).unwrap();
        let receipt = HumanConfirmationReceipt::verified(&challenge, &principal_a, 200).unwrap();
        assert_eq!(
            receipt.validate_for(&challenge, &principal_b, &digest, &device, 250),
            Err(TrustBoundaryError::ChallengeMismatch),
        );
    }

    #[test]
    fn receipt_is_bound_to_principal_plan_device_and_expiry() {
        let operator = LocalOperatorId::new("operator-1").unwrap();
        let principal = AuthenticatedPrincipal::verified("principal-1".into(), operator, AuthenticationMethod::Passkey, 100, 1_000).unwrap();
        let device = DeviceId::new("device-1").unwrap();
        let digest = "a".repeat(64);
        let challenge = HumanConfirmationChallenge::new("challenge-1", &principal, digest.clone(), device.clone(), 150, 500).unwrap();
        let receipt = HumanConfirmationReceipt::verified(&challenge, &principal, 200).unwrap();
        assert!(receipt.validate_for(&challenge, &principal, &digest, &device, 250).is_ok());
        assert_eq!(receipt.validate_for(&challenge, &principal, &"b".repeat(64), &device, 250), Err(TrustBoundaryError::ChallengeMismatch));
        assert_eq!(receipt.validate_for(&challenge, &principal, &digest, &device, 500), Err(TrustBoundaryError::ChallengeMismatch));
    }
}
