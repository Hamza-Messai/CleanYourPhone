use crate::{DeviceProfile, EvidenceReference, KnowledgeError, KnowledgePack, PackageKnowledge};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeviceFacts {
    pub api_level: Option<u32>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub product: Option<String>,
    pub device_codename: Option<String>,
    pub build_fingerprint: Option<String>,
}

impl DeviceFacts {
    pub fn compatibility_matches(&self, scope: &crate::CompatibilityScope) -> bool {
        scope.matches(
            self.api_level,
            self.manufacturer.as_deref(),
            self.device_codename.as_deref(),
            self.build_fingerprint.as_deref(),
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status", content = "records")]
pub enum PackageResolutionState {
    Unknown,
    Resolved(Box<PackageKnowledge>),
    Conflict(Vec<PackageKnowledge>),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageResolution {
    pub package_name: String,
    pub state: PackageResolutionState,
    pub applicable_record_count: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum ProfileResolution {
    NoMatch,
    Matched {
        profile: Box<DeviceProfile>,
        score: u16,
    },
    Ambiguous {
        profiles: Vec<(DeviceProfile, u16)>,
    },
}

/// Resolve package knowledge without treating any source as an authorization.
///
/// Incompatible records are excluded. Conflicting classification/risk claims are returned
/// intact rather than choosing a permissive answer. Trust labels do not rank records here:
/// source authenticity must be established by a future source registry, not self-asserted
/// metadata. Consistent records are ranked by confidence and deterministic source order.
pub fn resolve_package(
    package_name: &str,
    packs: &[KnowledgePack],
    facts: &DeviceFacts,
) -> Result<PackageResolution, KnowledgeError> {
    crate::validate_package_name(package_name)?;
    let mut records = Vec::new();
    for pack in packs {
        pack.validate()?;
        if pack.source.validation == crate::ValidationStatus::SignatureInvalid
            || pack.source.validation == crate::ValidationStatus::Revoked
        {
            continue;
        }
        for record in &pack.packages {
            if record.package_name == package_name
                && facts.compatibility_matches(&record.compatibility)
            {
                let mut normalized = record.clone();
                for evidence in &mut normalized.evidence {
                    evidence.source_id = pack.source.source_id.clone();
                    evidence.source_version = pack.source.version.clone();
                    evidence.trust = pack.source.trust.clone();
                    evidence.validation = pack.source.validation.clone();
                }
                if normalized.evidence.is_empty() {
                    normalized.evidence.push(EvidenceReference {
                        source_id: pack.source.source_id.clone(),
                        record_id: format!("package.{}", record.package_name),
                        source_version: pack.source.version.clone(),
                        trust: pack.source.trust.clone(),
                        validation: pack.source.validation.clone(),
                        observed_at_unix_ms: pack.source.updated_at_unix_ms,
                        note: Some("Provenance attached by the pack resolver.".to_owned()),
                    });
                }
                records.push((pack.source.source_id.clone(), normalized));
            }
        }
    }

    if records.is_empty() {
        return Ok(PackageResolution {
            package_name: package_name.to_owned(),
            state: PackageResolutionState::Unknown,
            applicable_record_count: 0,
        });
    }

    let first_classification = records[0].1.classification.clone();
    let first_risk = records[0].1.risk;
    let contradictory = records.iter().any(|(_, record)| {
        record.classification != first_classification || record.risk != first_risk
    });
    if contradictory {
        records.sort_by(|left, right| {
            left.0
                .cmp(&right.0)
                .then(left.1.rationale.cmp(&right.1.rationale))
        });
        return Ok(PackageResolution {
            package_name: package_name.to_owned(),
            applicable_record_count: records.len(),
            state: PackageResolutionState::Conflict(
                records.into_iter().map(|(_, record)| record).collect(),
            ),
        });
    }

    records.sort_by(|left, right| {
        right
            .1
            .confidence
            .cmp(&left.1.confidence)
            .then(left.0.cmp(&right.0))
    });
    let mut selected = records[0].1.clone();
    for (_, record) in records.iter().skip(1) {
        selected.evidence.extend(record.evidence.clone());
    }
    selected.evidence.sort_by(|a, b| {
        a.source_id
            .cmp(&b.source_id)
            .then(a.record_id.cmp(&b.record_id))
    });
    selected
        .evidence
        .dedup_by(|a, b| a.source_id == b.source_id && a.record_id == b.record_id);

    Ok(PackageResolution {
        package_name: package_name.to_owned(),
        applicable_record_count: records.len(),
        state: PackageResolutionState::Resolved(Box::new(selected)),
    })
}

/// Returns the unique highest-scoring exact profile, or an explicit ambiguity.
pub fn resolve_profiles(
    packs: &[KnowledgePack],
    facts: &DeviceFacts,
) -> Result<ProfileResolution, KnowledgeError> {
    let mut matches = Vec::new();
    for pack in packs {
        pack.validate()?;
        if matches!(
            &pack.source.validation,
            crate::ValidationStatus::SignatureInvalid | crate::ValidationStatus::Revoked
        ) {
            continue;
        }
        for profile in &pack.profiles {
            if let Some(score) = profile.match_score(
                facts.manufacturer.as_deref(),
                facts.model.as_deref(),
                facts.product.as_deref(),
                facts.device_codename.as_deref(),
                facts.api_level,
                facts.build_fingerprint.as_deref(),
            ) {
                let mut normalized = profile.clone();
                normalized.source.source_id = pack.source.source_id.clone();
                normalized.source.source_version = pack.source.version.clone();
                normalized.source.trust = pack.source.trust.clone();
                normalized.source.validation = pack.source.validation.clone();
                matches.push((normalized, score));
            }
        }
    }
    if matches.is_empty() {
        return Ok(ProfileResolution::NoMatch);
    }
    matches.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.profile_id.cmp(&b.0.profile_id)));
    let top_score = matches[0].1;
    let top: Vec<_> = matches
        .into_iter()
        .take_while(|(_, score)| *score == top_score)
        .collect();
    if top.len() == 1 {
        let (profile, score) = top.into_iter().next().expect("one profile match");
        Ok(ProfileResolution::Matched {
            profile: Box::new(profile),
            score,
        })
    } else {
        Ok(ProfileResolution::Ambiguous { profiles: top })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        EvidenceReference, PackageClassification, PackageRisk, SourceKind, TrustLevel,
        ValidationStatus, bundled_baseline,
    };

    fn facts() -> DeviceFacts {
        DeviceFacts {
            api_level: Some(34),
            manufacturer: Some("Google".into()),
            model: Some("Pixel 8 Pro".into()),
            product: Some("husky".into()),
            device_codename: Some("husky".into()),
            build_fingerprint: None,
        }
    }

    #[test]
    fn resolves_bundled_known_package_and_unknown_conservatively() {
        let pack = bundled_baseline().unwrap();
        let result = resolve_package(
            "com.android.settings",
            std::slice::from_ref(&pack),
            &facts(),
        )
        .unwrap();
        assert!(matches!(result.state, PackageResolutionState::Resolved(_)));
        let unknown = resolve_package("com.unknown.app", &[pack], &facts()).unwrap();
        assert_eq!(unknown.state, PackageResolutionState::Unknown);
    }

    #[test]
    fn preserves_conflicting_classification_records() {
        let mut base = bundled_baseline().unwrap();
        let mut conflicting = base.packages[0].clone();
        conflicting.classification = PackageClassification::Optional;
        conflicting.risk = PackageRisk::Low;
        conflicting.rationale = "Contradictory test record".into();
        conflicting.evidence = vec![EvidenceReference {
            source_id: "test-source".into(),
            record_id: "test.record".into(),
            source_version: "1".into(),
            trust: TrustLevel::CommunityReviewed,
            validation: ValidationStatus::SchemaValid,
            observed_at_unix_ms: None,
            note: None,
        }];
        base.packages.push(conflicting);
        // Duplicate package records are invalid within one pack, so place the conflict in a
        // separate independently validated source pack.
        let mut second = base.clone();
        second.packages.pop();
        second.source.source_id = "test-source".into();
        second.source.kind = SourceKind::CommunityRepository;
        second.source.trust = TrustLevel::CommunityReviewed;
        second.packages = vec![base.packages[2].clone()];
        let result = resolve_package(
            "com.android.settings",
            &[bundled_baseline().unwrap(), second],
            &facts(),
        )
        .unwrap();
        assert!(
            matches!(result.state, PackageResolutionState::Conflict(records) if records.len() == 2)
        );
    }

    #[test]
    fn invalid_package_query_is_rejected() {
        assert!(matches!(
            resolve_package("../unsafe", &[], &facts()),
            Err(KnowledgeError::InvalidPackageName(_))
        ));
    }

    #[test]
    fn self_asserted_trust_does_not_outweigh_confidence() {
        let mut high_confidence = bundled_baseline().unwrap();
        high_confidence.source.trust = TrustLevel::Unverified;
        high_confidence.packages[0].confidence = 80;

        let mut low_confidence = bundled_baseline().unwrap();
        low_confidence.source.source_id = "claimed-official".into();
        low_confidence.source.trust = TrustLevel::OfficialReviewed;
        low_confidence.packages[0].confidence = 50;

        let result = resolve_package(
            "com.android.settings",
            &[low_confidence, high_confidence],
            &facts(),
        )
        .unwrap();
        assert!(matches!(
            result.state,
            PackageResolutionState::Resolved(record) if record.confidence == 80
        ));
    }

    #[test]
    fn profile_match_is_unique_or_explicitly_ambiguous() {
        let pack = bundled_baseline().unwrap();
        assert!(matches!(
            resolve_profiles(&[pack], &facts()).unwrap(),
            ProfileResolution::Matched { .. }
        ));
    }

    #[test]
    fn untrusted_invalid_and_revoked_packs_are_not_used() {
        let mut pack = bundled_baseline().unwrap();
        pack.source.validation = ValidationStatus::SignatureInvalid;
        assert_eq!(
            resolve_package("com.android.settings", &[pack], &facts())
                .unwrap()
                .state,
            PackageResolutionState::Unknown
        );
    }
}
