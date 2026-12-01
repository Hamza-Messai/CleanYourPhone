//! Deterministic package findings and explainable, non-executing cleanup plans.

use clean_your_phone_core::CleanYourPhoneError;
use clean_your_phone_core::{
    AndroidPackage, DeviceId, PolicyDecision, RequestedOperation, SafetyPolicy,
};
use clean_your_phone_knowledge::{
    DeviceFacts, EvidenceReference, KnowledgeError, KnowledgePack, PackageClassification,
    PackageKnowledge, PackageResolutionState, PackageRisk, ProfileResolution, resolve_package,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeviceAnalysisReport {
    pub profile: ProfileResolution,
    pub findings: Vec<PackageFinding>,
    pub cleanup_plan: CleanupPlan,
}

#[derive(Debug, Error)]
pub enum AnalysisServiceError {
    #[error(transparent)]
    Inspection(#[from] CleanYourPhoneError),
    #[error(transparent)]
    Knowledge(#[from] KnowledgeError),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Known,
    Unknown,
    Conflict,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageFinding {
    pub package_name: String,
    pub label: Option<String>,
    pub status: FindingStatus,
    pub classification: Option<PackageClassification>,
    pub confidence: Option<u8>,
    pub risk: Option<PackageRisk>,
    pub rationale: Option<String>,
    pub evidence: Vec<EvidenceReference>,
    pub conflicting_records: Vec<PackageKnowledge>,
    pub dependency_dependents: Vec<String>,
    pub service_dependents: Vec<String>,
    pub dependency_analysis_complete: bool,
    pub service_analysis_complete: bool,
    pub plan_candidate: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposedAction {
    DisablePackage,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PlanPrecondition {
    pub package_must_be_installed: String,
    pub device_must_be_explicitly_selected: bool,
    pub inventory_must_be_revalidated_before_execution: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupPlanItem {
    pub package_name: String,
    pub proposed_action: ProposedAction,
    pub classification: PackageClassification,
    pub confidence: u8,
    pub risk: PackageRisk,
    pub explanation: String,
    pub evidence: Vec<EvidenceReference>,
    pub preconditions: PlanPrecondition,
    pub policy_decision: PolicyDecision,
    pub requires_user_approval: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupPlan {
    pub plan_id: String,
    pub device_id: DeviceId,
    pub created_at_unix_ms: u64,
    pub items: Vec<CleanupPlanItem>,
    pub is_executable: bool,
}

/// Analyzes an inventory against validated data packs. Unknown and conflicting records remain
/// non-actionable. The function performs no ADB or device operation.
pub fn analyze_inventory(
    inventory: &[AndroidPackage],
    packs: &[KnowledgePack],
    facts: &DeviceFacts,
) -> Result<Vec<PackageFinding>, KnowledgeError> {
    let installed: BTreeSet<String> = inventory
        .iter()
        .map(|item| item.package_name.clone())
        .collect();
    let mut resolved = BTreeMap::new();
    for package in inventory {
        resolved.insert(
            package.package_name.clone(),
            resolve_package(&package.package_name, packs, facts)?,
        );
    }

    let dependency_analysis_complete = resolved.values().all(|resolution| {
        matches!(
            &resolution.state,
            PackageResolutionState::Resolved(record) if record.dependency_analysis_complete
        )
    });

    let service_analysis_complete = resolved.values().all(|resolution| {
        matches!(
            &resolution.state,
            PackageResolutionState::Resolved(record) if record.service_analysis_complete
        )
    });

    let mut dependency_dependents: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut service_dependents: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (consumer, resolution) in &resolved {
        if let PackageResolutionState::Resolved(record) = &resolution.state {
            for dependency in &record.dependencies {
                if installed.contains(dependency) {
                    dependency_dependents
                        .entry(dependency.clone())
                        .or_default()
                        .insert(consumer.clone());
                }
            }
            for required in &record.required_services {
                service_dependents
                    .entry(required.clone())
                    .or_default()
                    .insert(consumer.clone());
            }
        }
    }
    let provided_services: BTreeMap<String, Vec<String>> = resolved
        .iter()
        .filter_map(|(package, resolution)| {
            if let PackageResolutionState::Resolved(record) = &resolution.state {
                Some((package.clone(), record.provided_services.clone()))
            } else {
                None
            }
        })
        .collect();

    let mut findings = Vec::with_capacity(inventory.len());
    for package in inventory {
        let resolution = resolved
            .get(&package.package_name)
            .expect("resolution for each inventory package");
        let deps = dependency_dependents
            .get(&package.package_name)
            .cloned()
            .unwrap_or_default();
        let mut services = BTreeSet::new();
        if let Some(provided) = provided_services.get(&package.package_name) {
            for service in provided {
                if let Some(consumers) = service_dependents.get(service) {
                    services.extend(consumers.iter().cloned());
                }
            }
        }
        let (
            status,
            classification,
            confidence,
            risk,
            rationale,
            evidence,
            conflicts,
            knowledge_candidate,
        ) = match &resolution.state {
            PackageResolutionState::Unknown => (
                FindingStatus::Unknown,
                None,
                None,
                None,
                None,
                vec![],
                vec![],
                false,
            ),
            PackageResolutionState::Conflict(records) => (
                FindingStatus::Conflict,
                None,
                None,
                None,
                Some(
                    "Conflicting source records; review evidence before making a decision."
                        .to_owned(),
                ),
                records.iter().flat_map(|r| r.evidence.clone()).collect(),
                records.clone(),
                false,
            ),
            PackageResolutionState::Resolved(record) => (
                FindingStatus::Known,
                Some(record.classification.clone()),
                Some(record.confidence),
                Some(record.risk),
                Some(record.rationale.clone()),
                record.evidence.clone(),
                vec![],
                is_conservative_candidate(record),
            ),
        };
        let origin_safe = matches!(&package.origin, clean_your_phone_core::PackageOrigin::User);
        let plan_candidate = knowledge_candidate
            && origin_safe
            && deps.is_empty()
            && services.is_empty()
            && dependency_analysis_complete
            && service_analysis_complete;
        findings.push(PackageFinding {
            package_name: package.package_name.clone(),
            label: classification
                .as_ref()
                .and_then(|_| match &resolution.state {
                    PackageResolutionState::Resolved(r) => r.label.clone(),
                    _ => None,
                }),
            status,
            classification,
            confidence,
            risk,
            rationale,
            evidence,
            conflicting_records: conflicts,
            dependency_dependents: deps.into_iter().collect(),
            service_dependents: services.into_iter().collect(),
            dependency_analysis_complete,
            service_analysis_complete,
            plan_candidate,
        });
    }
    Ok(findings)
}

/// Builds a proposed plan only. It has no executor and cannot change device state.
pub fn create_cleanup_plan(
    plan_id: impl Into<String>,
    device_id: DeviceId,
    created_at_unix_ms: u64,
    findings: &[PackageFinding],
) -> CleanupPlan {
    let plan_id = plan_id.into();
    let policy = SafetyPolicy;
    let items = findings
        .iter()
        .filter(|finding| finding.plan_candidate)
        .filter_map(|finding| {
            let classification = finding.classification.clone()?;
            let confidence = finding.confidence?;
            let risk = finding.risk?;
            let explanation = finding.rationale.clone()?;
            let decision = policy.evaluate(RequestedOperation::DisablePackage);
            Some(CleanupPlanItem {
                package_name: finding.package_name.clone(),
                proposed_action: ProposedAction::DisablePackage,
                classification,
                confidence,
                risk,
                explanation,
                evidence: finding.evidence.clone(),
                preconditions: PlanPrecondition {
                    package_must_be_installed: finding.package_name.clone(),
                    device_must_be_explicitly_selected: true,
                    inventory_must_be_revalidated_before_execution: true,
                },
                policy_decision: decision,
                requires_user_approval: true,
            })
        })
        .collect();
    CleanupPlan {
        plan_id,
        device_id,
        created_at_unix_ms,
        items,
        is_executable: false,
    }
}

fn is_conservative_candidate(record: &PackageKnowledge) -> bool {
    let category_ok = matches!(
        &record.classification,
        PackageClassification::Bloatware | PackageClassification::TrackingAnalytics
    );
    let risk_ok = matches!(record.risk, PackageRisk::Low | PackageRisk::Medium);
    let provenance_ok = !record.evidence.is_empty()
        && record.evidence.iter().all(|e| {
            matches!(
                &e.trust,
                clean_your_phone_knowledge::TrustLevel::BundledBaseline
                    | clean_your_phone_knowledge::TrustLevel::OfficialReviewed
                    | clean_your_phone_knowledge::TrustLevel::CommunityReviewed
            ) && matches!(
                &e.validation,
                clean_your_phone_knowledge::ValidationStatus::SchemaValid
                    | clean_your_phone_knowledge::ValidationStatus::SignatureValid
            )
        });
    category_ok && risk_ok && record.confidence >= 85 && provenance_ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use clean_your_phone_core::{DeviceId, PackageOrigin};
    use clean_your_phone_knowledge::{
        EvidenceReference, TrustLevel, ValidationStatus, bundled_baseline,
    };

    fn package(name: &str, origin: PackageOrigin) -> AndroidPackage {
        AndroidPackage {
            package_name: name.into(),
            apk_path: None,
            origin,
        }
    }

    fn facts() -> DeviceFacts {
        DeviceFacts {
            api_level: Some(34),
            manufacturer: Some("Google".into()),
            model: Some("Pixel 8".into()),
            product: Some("husky".into()),
            device_codename: Some("husky".into()),
            build_fingerprint: None,
        }
    }

    #[test]
    fn unknown_and_system_packages_never_become_plan_candidates() {
        let findings = analyze_inventory(
            &[
                package("com.android.settings", PackageOrigin::System),
                package("com.unknown.app", PackageOrigin::User),
            ],
            &[bundled_baseline().unwrap()],
            &facts(),
        )
        .unwrap();
        assert!(findings.iter().all(|f| !f.plan_candidate));
        assert!(findings.iter().any(|f| f.status == FindingStatus::Unknown));
    }

    #[test]
    fn candidate_requires_reliable_low_or_medium_risk_knowledge() {
        let mut pack = bundled_baseline().unwrap();
        let mut record = pack.packages[0].clone();
        record.package_name = "com.example.adware".into();
        record.classification = PackageClassification::Bloatware;
        record.risk = PackageRisk::Medium;
        record.confidence = 90;
        record.dependency_analysis_complete = true;
        record.service_analysis_complete = true;
        record.rationale = "Reviewed test record".into();
        record.evidence = vec![EvidenceReference {
            source_id: "bundled-baseline".into(),
            record_id: "test.record".into(),
            source_version: "1.0.0".into(),
            trust: TrustLevel::BundledBaseline,
            validation: ValidationStatus::SchemaValid,
            observed_at_unix_ms: None,
            note: None,
        }];
        pack.packages.push(record);
        let findings = analyze_inventory(
            &[package("com.example.adware", PackageOrigin::User)],
            &[pack],
            &facts(),
        )
        .unwrap();
        assert!(findings[0].plan_candidate);
    }

    #[test]
    fn dependencies_protect_installed_packages_from_plan_candidates() {
        let mut pack = bundled_baseline().unwrap();
        let mut target = pack.packages[0].clone();
        target.package_name = "com.example.target".into();
        target.classification = PackageClassification::Bloatware;
        target.risk = PackageRisk::Low;
        target.confidence = 95;
        target.dependency_analysis_complete = true;
        target.service_analysis_complete = true;
        target.evidence[0].record_id = "target".into();
        let mut consumer = pack.packages[1].clone();
        consumer.package_name = "com.example.consumer".into();
        consumer.dependencies = vec!["com.example.target".into()];
        consumer.dependency_analysis_complete = true;
        consumer.service_analysis_complete = true;
        consumer.classification = PackageClassification::Essential;
        consumer.evidence[0].record_id = "consumer".into();
        pack.packages.extend([target, consumer]);
        let findings = analyze_inventory(
            &[
                package("com.example.target", PackageOrigin::User),
                package("com.example.consumer", PackageOrigin::User),
            ],
            &[pack],
            &facts(),
        )
        .unwrap();
        assert!(!findings[0].plan_candidate);
        assert_eq!(
            findings[0].dependency_dependents,
            vec!["com.example.consumer"]
        );
    }

    #[test]
    fn service_consumers_protect_a_provider_from_plan_candidates() {
        let mut pack = bundled_baseline().unwrap();
        let mut provider = pack.packages[0].clone();
        provider.package_name = "com.example.provider".into();
        provider.classification = PackageClassification::Bloatware;
        provider.risk = PackageRisk::Low;
        provider.confidence = 95;
        provider.dependency_analysis_complete = true;
        provider.service_analysis_complete = true;
        provider.provided_services = vec!["com.example.SERVICE".into()];
        provider.evidence[0].record_id = "provider".into();

        let mut consumer = pack.packages[1].clone();
        consumer.package_name = "com.example.consumer".into();
        consumer.classification = PackageClassification::Essential;
        consumer.dependency_analysis_complete = true;
        consumer.service_analysis_complete = true;
        consumer.required_services = vec!["com.example.SERVICE".into()];
        consumer.evidence[0].record_id = "consumer".into();

        pack.packages.extend([provider, consumer]);
        let findings = analyze_inventory(
            &[
                package("com.example.provider", PackageOrigin::User),
                package("com.example.consumer", PackageOrigin::User),
            ],
            &[pack],
            &facts(),
        )
        .unwrap();

        assert!(!findings[0].plan_candidate);
        assert_eq!(findings[0].service_dependents, vec!["com.example.consumer"]);
        assert!(
            findings
                .iter()
                .all(|finding| finding.service_analysis_complete)
        );
    }

    #[test]
    fn incomplete_service_coverage_blocks_otherwise_eligible_candidates() {
        let mut pack = bundled_baseline().unwrap();
        let mut record = pack.packages[0].clone();
        record.package_name = "com.example.reviewed".into();
        record.classification = PackageClassification::Bloatware;
        record.risk = PackageRisk::Low;
        record.confidence = 95;
        record.dependency_analysis_complete = true;
        record.service_analysis_complete = false;
        pack.packages.push(record);

        let findings = analyze_inventory(
            &[package("com.example.reviewed", PackageOrigin::User)],
            &[pack],
            &facts(),
        )
        .unwrap();

        assert!(!findings[0].service_analysis_complete);
        assert!(!findings[0].plan_candidate);
    }

    #[test]
    fn unknown_inventory_entries_make_dependency_coverage_incomplete() {
        let mut pack = bundled_baseline().unwrap();
        let mut record = pack.packages[0].clone();
        record.package_name = "com.example.reviewed".into();
        record.classification = PackageClassification::Bloatware;
        record.risk = PackageRisk::Low;
        record.confidence = 95;
        record.dependency_analysis_complete = true;
        record.service_analysis_complete = true;
        pack.packages.push(record);
        let findings = analyze_inventory(
            &[
                package("com.example.reviewed", PackageOrigin::User),
                package("com.unknown.app", PackageOrigin::User),
            ],
            &[pack],
            &facts(),
        )
        .unwrap();
        assert!(!findings[0].dependency_analysis_complete);
        assert!(!findings[0].plan_candidate);
    }

    #[test]
    fn plan_is_non_executable_and_always_requires_approval() {
        let mut pack = bundled_baseline().unwrap();
        let mut record = pack.packages[0].clone();
        record.package_name = "com.example.reviewed".into();
        record.classification = PackageClassification::TrackingAnalytics;
        record.risk = PackageRisk::Low;
        record.confidence = 90;
        record.dependency_analysis_complete = true;
        record.service_analysis_complete = true;
        record.evidence[0].record_id = "reviewed".into();
        pack.packages.push(record);
        let findings = analyze_inventory(
            &[package("com.example.reviewed", PackageOrigin::User)],
            &[pack],
            &facts(),
        )
        .unwrap();
        let plan = create_cleanup_plan(
            "test-plan",
            DeviceId::new("test-device").unwrap(),
            100,
            &findings,
        );
        assert!(!plan.is_executable);
        assert_eq!(plan.items.len(), 1);
        assert!(plan.items[0].requires_user_approval);
        assert!(matches!(
            plan.items[0].policy_decision,
            PolicyDecision::RequiresExplicitApproval { .. }
        ));
    }
}
