//! Fail-closed host trust adapters for application wiring.
//!
//! This module deliberately does not pretend to provide native authentication or a trusted UI.
//! The current desktop hosts can report their platform, but production OS credential verification
//! and the app-owned confirmation window are not implemented. Until those adapters exist, this
//! provider rejects both trust steps and cannot mint a principal or receipt.

use async_trait::async_trait;

use crate::trust::{
    AuthenticatedPrincipal, AuthenticationChallenge, HumanConfirmationChallenge,
    HumanConfirmationDecision, HumanConfirmationProvider, OperatorAuthenticator,
    TrustBoundaryError, TrustedConfirmationView,
};

/// Host family detected at compile time. This is informational, not an authentication assertion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostPlatform {
    Windows,
    MacOS,
    Linux,
    Unsupported,
}

/// Explicit status for each host trust capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostTrustStatus {
    /// Reviewed production adapter is installed and enabled for this host.
    Available,
    /// Platform integration is not implemented; trust operations must reject.
    NotImplemented,
    /// This target is outside the currently declared desktop support matrix.
    Unsupported,
}

/// Capability report for the host running the application.
///
/// A recognized operating system does not imply that native authentication is available.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostTrustCapabilities {
    pub platform: HostPlatform,
    pub native_authentication: HostTrustStatus,
    pub trusted_confirmation_surface: HostTrustStatus,
}

impl HostTrustCapabilities {
    /// Reports compile-time host identity and fail-closed trust readiness.
    pub const fn current() -> Self {
        let platform = current_platform();
        let status = match platform {
            HostPlatform::Unsupported => HostTrustStatus::Unsupported,
            HostPlatform::Windows | HostPlatform::MacOS | HostPlatform::Linux => {
                HostTrustStatus::NotImplemented
            }
        };
        Self {
            platform,
            native_authentication: status,
            trusted_confirmation_surface: status,
        }
    }

    /// True only when both production trust components are implemented.
    ///
    /// This remains false for all targets until real host adapters are added and reviewed.
    pub const fn is_gate_b_ready(self) -> bool {
        matches!(self.native_authentication, HostTrustStatus::Available)
            && matches!(
                self.trusted_confirmation_surface,
                HostTrustStatus::Available
            )
    }
}

const fn current_platform() -> HostPlatform {
    #[cfg(target_os = "windows")]
    {
        return HostPlatform::Windows;
    }
    #[cfg(target_os = "macos")]
    {
        return HostPlatform::MacOS;
    }
    #[cfg(target_os = "linux")]
    {
        return HostPlatform::Linux;
    }
    #[allow(unreachable_code)]
    HostPlatform::Unsupported
}

/// Safe default provider for hosts that have not installed reviewed native adapters.
///
/// It is intentionally usable in application wiring: it fails closed instead of falling back
/// to a CLI prompt, MCP argument, agent-controlled UI, or mock credential.
#[derive(Clone, Copy, Debug, Default)]
pub struct FailClosedHostTrustProvider;

#[async_trait]
impl OperatorAuthenticator for FailClosedHostTrustProvider {
    async fn authenticate(
        &self,
        _challenge: &AuthenticationChallenge,
    ) -> Result<AuthenticatedPrincipal, TrustBoundaryError> {
        Err(TrustBoundaryError::NativeAuthenticationUnavailable)
    }
}

#[async_trait]
impl HumanConfirmationProvider for FailClosedHostTrustProvider {
    async fn confirm(
        &self,
        _view: &TrustedConfirmationView,
        _challenge: &HumanConfirmationChallenge,
        _principal: &AuthenticatedPrincipal,
    ) -> Result<HumanConfirmationDecision, TrustBoundaryError> {
        Err(TrustBoundaryError::TrustedConfirmationUnavailable)
    }
}

#[cfg(test)]
mod tests {
    use clean_your_phone_core::LocalOperatorId;

    use super::*;

    #[test]
    fn capability_report_never_claims_gate_b_ready() {
        let report = HostTrustCapabilities::current();
        assert!(!report.is_gate_b_ready());
        let expected = match report.platform {
            HostPlatform::Unsupported => HostTrustStatus::Unsupported,
            HostPlatform::Windows | HostPlatform::MacOS | HostPlatform::Linux => {
                HostTrustStatus::NotImplemented
            }
        };
        assert_eq!(report.native_authentication, expected);
        assert_eq!(report.trusted_confirmation_surface, expected);
    }

    #[tokio::test]
    async fn default_authentication_provider_fails_closed() {
        let challenge = AuthenticationChallenge::new(
            "host-auth-test",
            LocalOperatorId::new("host-operator").unwrap(),
            100,
            200,
        )
        .unwrap();

        let result = FailClosedHostTrustProvider.authenticate(&challenge).await;
        assert_eq!(
            result,
            Err(TrustBoundaryError::NativeAuthenticationUnavailable)
        );
    }
}
