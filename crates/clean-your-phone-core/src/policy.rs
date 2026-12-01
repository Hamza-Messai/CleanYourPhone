//! Central authorization decisions for requested device operations.
//!
//! This module does not execute commands. A future executor must consume these decisions and
//! must not implement its own, weaker approval checks.

use serde::{Deserialize, Serialize};

/// Operations that the product may inspect or may consider supporting in a later phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestedOperation {
    DiscoverDevices,
    InventoryPackages,
    InspectPermissions,
    AnalyzeApk,
    DisablePackage,
    EnablePackage,
    UninstallPackageForUser,
    ChangeSensitivePermission,
    ConfigureLegacyTcpIp,
    DeleteApplicationData,
    ExecuteRootCommand,
    ModifySystemPartition,
}

/// Risk assigned by the core policy, not by an AI agent or community knowledge pack.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    ReadOnly,
    Low,
    Medium,
    High,
    Blocked,
}

/// Machine-readable reason attached to a policy result.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyReason {
    ReadOnlyOperation,
    ReversibleChangeNeedsApproval,
    UninstallNeedsSeparateApproval,
    SensitivePermissionNeedsSeparateApproval,
    LegacyTcpIpNeedsExplicitOptIn,
    ProhibitedByInitialScope,
}

/// Result of evaluating a requested operation.
///
/// RequiresExplicitApproval is not an approval token and does not authorize execution.
/// There is no mutation executor in the current implementation.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "decision")]
pub enum PolicyDecision {
    AllowReadOnly {
        risk: RiskTier,
        reason: PolicyReason,
    },
    RequiresExplicitApproval {
        risk: RiskTier,
        reason: PolicyReason,
    },
    Deny {
        risk: RiskTier,
        reason: PolicyReason,
    },
}

/// Default product safety policy for the initially approved scope.
#[derive(Clone, Copy, Debug, Default)]
pub struct SafetyPolicy;

impl SafetyPolicy {
    /// Evaluates an operation without executing or changing device state.
    pub fn evaluate(&self, operation: RequestedOperation) -> PolicyDecision {
        use PolicyDecision::{AllowReadOnly, Deny, RequiresExplicitApproval};
        use PolicyReason::{
            LegacyTcpIpNeedsExplicitOptIn, ProhibitedByInitialScope,
            ReversibleChangeNeedsApproval, SensitivePermissionNeedsSeparateApproval,
            UninstallNeedsSeparateApproval,
        };
        use RequestedOperation as Operation;
        use RiskTier::{Blocked, High, Low, Medium, ReadOnly};

        match operation {
            Operation::DiscoverDevices
            | Operation::InventoryPackages
            | Operation::InspectPermissions
            | Operation::AnalyzeApk => AllowReadOnly {
                risk: ReadOnly,
                reason: PolicyReason::ReadOnlyOperation,
            },
            Operation::DisablePackage | Operation::EnablePackage => RequiresExplicitApproval {
                risk: Low,
                reason: ReversibleChangeNeedsApproval,
            },
            Operation::ConfigureLegacyTcpIp => RequiresExplicitApproval {
                risk: Medium,
                reason: LegacyTcpIpNeedsExplicitOptIn,
            },
            Operation::UninstallPackageForUser => RequiresExplicitApproval {
                risk: High,
                reason: UninstallNeedsSeparateApproval,
            },
            Operation::ChangeSensitivePermission => RequiresExplicitApproval {
                risk: High,
                reason: SensitivePermissionNeedsSeparateApproval,
            },
            Operation::DeleteApplicationData
            | Operation::ExecuteRootCommand
            | Operation::ModifySystemPartition => Deny {
                risk: Blocked,
                reason: ProhibitedByInitialScope,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspection_operations_are_read_only() {
        let policy = SafetyPolicy;
        for operation in [
            RequestedOperation::DiscoverDevices,
            RequestedOperation::InventoryPackages,
            RequestedOperation::InspectPermissions,
            RequestedOperation::AnalyzeApk,
        ] {
            assert!(matches!(
                policy.evaluate(operation),
                PolicyDecision::AllowReadOnly {
                    risk: RiskTier::ReadOnly,
                    ..
                }
            ));
        }
    }

    #[test]
    fn reversible_changes_still_require_explicit_approval() {
        let policy = SafetyPolicy;
        for operation in [
            RequestedOperation::DisablePackage,
            RequestedOperation::EnablePackage,
        ] {
            assert!(matches!(
                policy.evaluate(operation),
                PolicyDecision::RequiresExplicitApproval {
                    risk: RiskTier::Low,
                    ..
                }
            ));
        }
    }

    #[test]
    fn destructive_or_privileged_operations_are_blocked() {
        let policy = SafetyPolicy;
        for operation in [
            RequestedOperation::DeleteApplicationData,
            RequestedOperation::ExecuteRootCommand,
            RequestedOperation::ModifySystemPartition,
        ] {
            assert!(matches!(
                policy.evaluate(operation),
                PolicyDecision::Deny {
                    risk: RiskTier::Blocked,
                    ..
                }
            ));
        }
    }

    #[test]
    fn high_risk_changes_need_separate_approval() {
        let policy = SafetyPolicy;
        for operation in [
            RequestedOperation::UninstallPackageForUser,
            RequestedOperation::ChangeSensitivePermission,
        ] {
            assert!(matches!(
                policy.evaluate(operation),
                PolicyDecision::RequiresExplicitApproval {
                    risk: RiskTier::High,
                    ..
                }
            ));
        }
    }
}
