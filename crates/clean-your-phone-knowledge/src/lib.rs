//! Versioned, data-only device and package knowledge.
//!
//! Knowledge records are evidence, never commands or policy overrides. The crate has no
//! process, filesystem, network, ADB, or mutation interface.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

pub const KNOWLEDGE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum KnowledgeError {
    #[error("unsupported knowledge schema version {0}")]
    UnsupportedSchema(u32),
    #[error("invalid package name: {0}")]
    InvalidPackageName(String),
    #[error("invalid confidence value: {0}; expected 0..=100")]
    InvalidConfidence(u8),
    #[error("knowledge pack contains duplicate package record: {0}")]
    DuplicatePackage(String),
    #[error("knowledge pack contains duplicate device profile: {0}")]
    DuplicateProfile(String),
    #[error("invalid API compatibility range")]
    InvalidApiRange,
    #[error("invalid profile identifier: {0}")]
    InvalidProfileId(String),
    #[error("invalid source identifier: {0}")]
    InvalidSourceId(String),
    #[error("invalid pack identifier: {0}")]
    InvalidPackId(String),
    #[error("invalid metadata field: {0}")]
    InvalidMetadata(String),
    #[error("invalid evidence reference: {0}")]
    InvalidEvidenceReference(String),
    #[error("knowledge JSON is invalid: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Bundled,
    OfficialRepository,
    CommunityRepository,
    ExternalImport,
    UserCreated,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    BundledBaseline,
    OfficialReviewed,
    CommunityReviewed,
    Unverified,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationStatus {
    SchemaValid,
    SignatureValid,
    SignatureMissing,
    SignatureInvalid,
    Revoked,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KnowledgeSource {
    pub source_id: String,
    pub display_name: String,
    pub kind: SourceKind,
    pub trust: TrustLevel,
    pub version: String,
    pub validation: ValidationStatus,
    pub updated_at_unix_ms: Option<u64>,
    pub homepage: Option<String>,
}

impl Default for TrustLevel {
    fn default() -> Self {
        Self::Unverified
    }
}

impl KnowledgeSource {
    pub fn validate(&self) -> Result<(), KnowledgeError> {
        if !valid_slug(&self.source_id) {
            return Err(KnowledgeError::InvalidSourceId(self.source_id.clone()));
        }
        validate_text("source display name", &self.display_name, 128)?;
        validate_version(&self.version)?;
        if let Some(homepage) = &self.homepage {
            let authority = homepage
                .strip_prefix("https://")
                .and_then(|rest| {
                    rest.split(|character| matches!(character, '/' | '?' | '#'))
                        .next()
                })
                .unwrap_or_default();
            if homepage.len() > 2048
                || authority.is_empty()
                || authority.starts_with('.')
                || authority.ends_with('.')
                || authority.contains('@')
                || homepage.bytes().any(|byte| byte.is_ascii_whitespace())
            {
                return Err(KnowledgeError::InvalidMetadata(
                    "source homepage must be a bounded HTTPS URL".into(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageClassification {
    Essential,
    Recommended,
    Optional,
    Bloatware,
    TrackingAnalytics,
    CarrierOem,
    Unknown,
    Dangerous,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageRisk {
    Informational,
    Low,
    Medium,
    High,
    Critical,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompatibilityScope {
    pub min_api: Option<u32>,
    pub max_api: Option<u32>,
    /// Exact normalized manufacturer identifiers; empty means no manufacturer restriction.
    #[serde(default)]
    pub manufacturers: Vec<String>,
    /// Exact Android device codenames; empty means no device restriction.
    #[serde(default)]
    pub device_codenames: Vec<String>,
    /// Optional ROM/build fingerprint prefixes, not executable match expressions.
    #[serde(default)]
    pub fingerprint_prefixes: Vec<String>,
}

impl CompatibilityScope {
    pub fn validate(&self) -> Result<(), KnowledgeError> {
        if matches!((self.min_api, self.max_api), (Some(min), Some(max)) if min > max) {
            return Err(KnowledgeError::InvalidApiRange);
        }
        validate_unique_values("manufacturer", &self.manufacturers, 128, false)?;
        validate_unique_values("device codename", &self.device_codenames, 128, true)?;
        validate_unique_values("fingerprint prefix", &self.fingerprint_prefixes, 256, false)?;
        Ok(())
    }

    pub fn matches(
        &self,
        api: Option<u32>,
        manufacturer: Option<&str>,
        device: Option<&str>,
        fingerprint: Option<&str>,
    ) -> bool {
        if let Some(min) = self.min_api {
            if api.is_none_or(|value| value < min) {
                return false;
            }
        }
        if let Some(max) = self.max_api {
            if api.is_none_or(|value| value > max) {
                return false;
            }
        }
        if !self.manufacturers.is_empty()
            && !manufacturer.is_some_and(|value| {
                self.manufacturers
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(value))
            })
        {
            return false;
        }
        if !self.device_codenames.is_empty()
            && !device.is_some_and(|value| {
                self.device_codenames
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(value))
            })
        {
            return false;
        }
        if !self.fingerprint_prefixes.is_empty()
            && !fingerprint.is_some_and(|value| {
                self.fingerprint_prefixes
                    .iter()
                    .any(|prefix| value.starts_with(prefix))
            })
        {
            return false;
        }
        true
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EvidenceReference {
    pub source_id: String,
    pub record_id: String,
    pub source_version: String,
    #[serde(default)]
    pub trust: TrustLevel,
    pub validation: ValidationStatus,
    pub observed_at_unix_ms: Option<u64>,
    pub note: Option<String>,
}

impl EvidenceReference {
    pub fn validate(&self) -> Result<(), KnowledgeError> {
        if !valid_slug(&self.source_id) {
            return Err(KnowledgeError::InvalidEvidenceReference("source_id".into()));
        }
        if !valid_record_id(&self.record_id) {
            return Err(KnowledgeError::InvalidEvidenceReference("record_id".into()));
        }
        validate_version(&self.source_version)?;
        if let Some(note) = &self.note {
            validate_text("evidence note", note, 1000)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageKnowledge {
    pub package_name: String,
    pub label: Option<String>,
    pub classification: PackageClassification,
    pub rationale: String,
    pub confidence: u8,
    pub risk: PackageRisk,
    pub compatibility: CompatibilityScope,
    #[serde(default)]
    pub dependencies: Vec<String>,
    /// True only when dependency metadata for this package has been reviewed as complete.
    #[serde(default)]
    pub dependency_analysis_complete: bool,
    /// True only when provider/consumer service relationships have been reviewed as complete.
    #[serde(default)]
    pub service_analysis_complete: bool,
    #[serde(default)]
    pub provided_services: Vec<String>,
    #[serde(default)]
    pub required_services: Vec<String>,
    #[serde(default)]
    pub evidence: Vec<EvidenceReference>,
}

impl PackageKnowledge {
    pub fn validate(&self) -> Result<(), KnowledgeError> {
        validate_package_name(&self.package_name)?;
        if self.confidence > 100 {
            return Err(KnowledgeError::InvalidConfidence(self.confidence));
        }
        validate_text("package rationale", &self.rationale, 2000)?;
        if let Some(label) = &self.label {
            validate_text("package label", label, 128)?;
        }
        self.compatibility.validate()?;
        let mut dependencies = BTreeSet::new();
        for dependency in &self.dependencies {
            validate_package_name(dependency)?;
            if dependency == &self.package_name || !dependencies.insert(dependency) {
                return Err(KnowledgeError::InvalidMetadata(
                    "duplicate or self-referential package dependency".into(),
                ));
            }
        }
        validate_unique_values("provided service", &self.provided_services, 160, false)?;
        validate_unique_values("required service", &self.required_services, 160, false)?;
        for evidence in &self.evidence {
            evidence.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub profile_id: String,
    pub display_name: String,
    pub manufacturer: String,
    #[serde(default)]
    pub model_aliases: Vec<String>,
    #[serde(default)]
    pub product_names: Vec<String>,
    #[serde(default)]
    pub device_codenames: Vec<String>,
    pub min_api: Option<u32>,
    pub max_api: Option<u32>,
    #[serde(default)]
    pub fingerprint_prefixes: Vec<String>,
    pub source: EvidenceReference,
}

impl DeviceProfile {
    pub fn validate(&self) -> Result<(), KnowledgeError> {
        if !valid_slug(&self.profile_id) {
            return Err(KnowledgeError::InvalidProfileId(self.profile_id.clone()));
        }
        validate_text("profile display name", &self.display_name, 160)?;
        validate_text("profile manufacturer", &self.manufacturer, 128)?;
        validate_unique_values("model alias", &self.model_aliases, 128, false)?;
        validate_unique_values("product name", &self.product_names, 128, true)?;
        validate_unique_values("device codename", &self.device_codenames, 128, true)?;
        validate_unique_values("fingerprint prefix", &self.fingerprint_prefixes, 256, false)?;
        if matches!((self.min_api, self.max_api), (Some(min), Some(max)) if min > max) {
            return Err(KnowledgeError::InvalidApiRange);
        }
        self.source.validate()?;
        Ok(())
    }

    /// Exact, deterministic match. Any supplied fact that contradicts a constrained
    /// profile rejects it; at least one device-specific identifier must match.
    pub fn match_score(
        &self,
        manufacturer: Option<&str>,
        model: Option<&str>,
        product: Option<&str>,
        device: Option<&str>,
        api: Option<u32>,
        fingerprint: Option<&str>,
    ) -> Option<u16> {
        if !manufacturer.is_some_and(|value| value.eq_ignore_ascii_case(&self.manufacturer)) {
            return None;
        }
        if self
            .min_api
            .is_some_and(|min| api.is_none_or(|value| value < min))
            || self
                .max_api
                .is_some_and(|max| api.is_none_or(|value| value > max))
        {
            return None;
        }

        let model_match = model.is_some_and(|value| {
            self.model_aliases
                .iter()
                .any(|alias| alias.eq_ignore_ascii_case(value))
        });
        let product_match = product.is_some_and(|value| {
            self.product_names
                .iter()
                .any(|item| item.eq_ignore_ascii_case(value))
        });
        let device_match = device.is_some_and(|value| {
            self.device_codenames
                .iter()
                .any(|item| item.eq_ignore_ascii_case(value))
        });
        let fingerprint_match = fingerprint.is_some_and(|value| {
            self.fingerprint_prefixes
                .iter()
                .any(|prefix| value.starts_with(prefix))
        });

        if (model.is_some() && !self.model_aliases.is_empty() && !model_match)
            || (product.is_some() && !self.product_names.is_empty() && !product_match)
            || (device.is_some() && !self.device_codenames.is_empty() && !device_match)
            || (fingerprint.is_some()
                && !self.fingerprint_prefixes.is_empty()
                && !fingerprint_match)
        {
            return None;
        }

        let mut score = 10u16;
        if model_match {
            score += 20;
        }
        if product_match {
            score += 15;
        }
        if device_match {
            score += 30;
        }
        if fingerprint_match {
            score += 40;
        }
        if !(model_match || product_match || device_match || fingerprint_match) {
            return None;
        }
        Some(score)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KnowledgePack {
    pub schema_version: u32,
    pub pack_id: String,
    pub pack_version: String,
    pub source: KnowledgeSource,
    #[serde(default)]
    pub profiles: Vec<DeviceProfile>,
    #[serde(default)]
    pub packages: Vec<PackageKnowledge>,
}

impl KnowledgePack {
    pub fn validate(&self) -> Result<(), KnowledgeError> {
        if self.schema_version != KNOWLEDGE_SCHEMA_VERSION {
            return Err(KnowledgeError::UnsupportedSchema(self.schema_version));
        }
        self.source.validate()?;
        if !valid_slug(&self.pack_id) {
            return Err(KnowledgeError::InvalidPackId(self.pack_id.clone()));
        }
        validate_version(&self.pack_version)?;
        let mut package_names = BTreeSet::new();
        for package in &self.packages {
            package.validate()?;
            if !package_names.insert(package.package_name.clone()) {
                return Err(KnowledgeError::DuplicatePackage(
                    package.package_name.clone(),
                ));
            }
        }
        let mut profile_ids = BTreeSet::new();
        for profile in &self.profiles {
            profile.validate()?;
            if !profile_ids.insert(profile.profile_id.clone()) {
                return Err(KnowledgeError::DuplicateProfile(profile.profile_id.clone()));
            }
        }
        Ok(())
    }
}

pub fn parse_pack(json: &str) -> Result<KnowledgePack, KnowledgeError> {
    let mut pack: KnowledgePack = serde_json::from_str(json)?;
    pack.validate()?;
    // Imported pack metadata is untrusted input. Trust/signature state is assigned only by
    // a future source registry after independent verification.
    pack.source.trust = TrustLevel::Unverified;
    pack.source.validation = ValidationStatus::SchemaValid;
    // Imported evidence cannot retain self-asserted provenance or trust labels.
    for profile in &mut pack.profiles {
        profile.source.source_id = pack.source.source_id.clone();
        profile.source.source_version = pack.source.version.clone();
        profile.source.trust = TrustLevel::Unverified;
        profile.source.validation = ValidationStatus::SchemaValid;
    }
    for package in &mut pack.packages {
        for evidence in &mut package.evidence {
            evidence.source_id = pack.source.source_id.clone();
            evidence.source_version = pack.source.version.clone();
            evidence.trust = TrustLevel::Unverified;
            evidence.validation = ValidationStatus::SchemaValid;
        }
    }
    Ok(pack)
}

/// Bundled, conservative baseline. Its trust is assigned by the application, not pack JSON.
pub fn bundled_baseline() -> Result<KnowledgePack, KnowledgeError> {
    let mut pack = parse_pack(include_str!("../data/baseline.v1.json"))?;
    pack.source.kind = SourceKind::Bundled;
    pack.source.trust = TrustLevel::BundledBaseline;
    pack.source.validation = ValidationStatus::SchemaValid;
    Ok(pack)
}

fn validate_package_name(value: &str) -> Result<(), KnowledgeError> {
    let valid = !value.is_empty()
        && value.len() <= 255
        && value.split('.').count() >= 2
        && value.split('.').all(|part| {
            !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        });
    if valid {
        Ok(())
    } else {
        Err(KnowledgeError::InvalidPackageName(value.to_owned()))
    }
}

fn valid_slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn validate_text(field: &'static str, value: &str, max_len: usize) -> Result<(), KnowledgeError> {
    if value.trim().is_empty() || value.len() > max_len || value.chars().any(char::is_control) {
        return Err(KnowledgeError::InvalidMetadata(field.into()));
    }
    Ok(())
}

fn validate_version(value: &str) -> Result<(), KnowledgeError> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'+' | b'-' | b'_'))
    {
        return Err(KnowledgeError::InvalidMetadata("version".into()));
    }
    Ok(())
}

fn validate_unique_values(
    field: &'static str,
    values: &[String],
    max_len: usize,
    ascii_identifier: bool,
) -> Result<(), KnowledgeError> {
    let mut seen = BTreeSet::new();
    for value in values {
        validate_text(field, value, max_len)?;
        if (ascii_identifier
            && !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')))
            || !seen.insert(value.to_ascii_lowercase())
        {
            return Err(KnowledgeError::InvalidMetadata(field.into()));
        }
    }
    Ok(())
}

fn valid_record_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 160
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_is_valid_and_data_only() {
        let pack = bundled_baseline().unwrap();
        assert_eq!(pack.schema_version, 1);
        assert!(pack.packages.iter().all(|record| {
            record
                .evidence
                .iter()
                .all(|e| !e.note.as_deref().unwrap_or_default().contains("adb "))
        }));
    }

    #[test]
    fn imported_pack_cannot_self_assert_official_trust_or_signature() {
        let mut value: serde_json::Value =
            serde_json::from_str(include_str!("../data/baseline.v1.json")).unwrap();
        value["source"]["trust"] = serde_json::Value::String("official_reviewed".into());
        value["source"]["validation"] = serde_json::Value::String("signature_valid".into());
        let imported = parse_pack(&value.to_string()).unwrap();
        assert_eq!(imported.source.trust, TrustLevel::Unverified);
        assert_eq!(imported.source.validation, ValidationStatus::SchemaValid);
    }

    #[test]
    fn profile_match_rejects_conflicting_supplied_device_facts() {
        let pack = bundled_baseline().unwrap();
        let mut profile = pack.profiles[0].clone();
        profile.model_aliases.push("Pixel 8".into());
        let manufacturer = profile.manufacturer.as_str();
        let matching_codename = profile.device_codenames.first().map(String::as_str);

        assert!(
            profile
                .match_score(
                    Some(manufacturer),
                    Some("Pixel 8"),
                    None,
                    matching_codename,
                    Some(34),
                    None,
                )
                .is_some()
        );

        assert!(
            profile
                .match_score(
                    Some(manufacturer),
                    Some("Definitely-Not-A-Listed-Model"),
                    None,
                    matching_codename,
                    Some(34),
                    None,
                )
                .is_none()
        );
    }
    #[test]
    fn profile_match_requires_a_device_specific_identifier() {
        let pack = bundled_baseline().unwrap();
        let profile = &pack.profiles[0];
        assert!(
            profile
                .match_score(Some(&profile.manufacturer), None, None, None, None, None,)
                .is_none()
        );
    }

    #[test]
    fn rejects_invalid_package_and_duplicate_records() {
        let mut pack = bundled_baseline().unwrap();
        pack.packages[0].package_name = "not a package".into();
        assert!(matches!(
            pack.validate(),
            Err(KnowledgeError::InvalidPackageName(_))
        ));
        let mut pack = bundled_baseline().unwrap();
        pack.packages.push(pack.packages[0].clone());
        assert!(matches!(
            pack.validate(),
            Err(KnowledgeError::DuplicatePackage(_))
        ));
    }

    #[test]
    fn rejects_duplicate_profile_ids_within_a_pack() {
        let mut pack = bundled_baseline().unwrap();
        pack.profiles.push(pack.profiles[0].clone());
        assert!(matches!(
            pack.validate(),
            Err(KnowledgeError::DuplicateProfile(_))
        ));
    }

    #[test]
    fn imported_evidence_cannot_self_assert_source_or_trust() {
        let mut value: serde_json::Value =
            serde_json::from_str(include_str!("../data/baseline.v1.json")).unwrap();
        value["packages"][0]["evidence"][0]["source_id"] =
            serde_json::Value::String("forged-source".into());
        value["packages"][0]["evidence"][0]["trust"] =
            serde_json::Value::String("official_reviewed".into());
        value["packages"][0]["evidence"][0]["validation"] =
            serde_json::Value::String("signature_valid".into());
        let imported = parse_pack(&value.to_string()).unwrap();
        let evidence = &imported.packages[0].evidence[0];
        assert_eq!(evidence.source_id, imported.source.source_id);
        assert_eq!(evidence.source_version, imported.source.version);
        assert_eq!(evidence.trust, TrustLevel::Unverified);
        assert_eq!(evidence.validation, ValidationStatus::SchemaValid);
    }

    #[test]
    fn rejects_malformed_source_homepage() {
        let mut pack = bundled_baseline().unwrap();
        pack.source.homepage = Some("https://".into());
        assert!(matches!(
            pack.validate(),
            Err(KnowledgeError::InvalidMetadata(_))
        ));

        let mut pack = bundled_baseline().unwrap();
        pack.source.homepage = Some("https://.example.org".into());
        assert!(matches!(
            pack.validate(),
            Err(KnowledgeError::InvalidMetadata(_))
        ));
    }

    #[test]
    fn rejects_invalid_pack_metadata_and_evidence_identifiers() {
        let mut pack = bundled_baseline().unwrap();
        pack.pack_id = "../unsafe".into();
        assert!(matches!(
            pack.validate(),
            Err(KnowledgeError::InvalidPackId(_))
        ));

        let mut pack = bundled_baseline().unwrap();
        pack.packages[0].evidence[0].record_id = "../record".into();
        assert!(matches!(
            pack.validate(),
            Err(KnowledgeError::InvalidEvidenceReference(_))
        ));
    }

    #[test]
    fn rejects_self_referential_and_duplicate_dependencies() {
        let mut pack = bundled_baseline().unwrap();
        pack.packages[0].dependencies = vec!["com.android.settings".into()];
        assert!(matches!(
            pack.validate(),
            Err(KnowledgeError::InvalidMetadata(_))
        ));

        let mut pack = bundled_baseline().unwrap();
        pack.packages[0].dependencies = vec!["com.example.dep".into(), "com.example.dep".into()];
        assert!(matches!(
            pack.validate(),
            Err(KnowledgeError::InvalidMetadata(_))
        ));
    }

    #[test]
    fn compatibility_is_conservative_when_required_facts_are_unknown() {
        let scope = CompatibilityScope {
            min_api: Some(30),
            max_api: None,
            manufacturers: vec![],
            device_codenames: vec![],
            fingerprint_prefixes: vec![],
        };
        assert!(!scope.matches(None, None, None, None));
        assert!(scope.matches(Some(34), None, None, None));
    }

    #[test]
    fn profile_matching_is_exact_and_deterministic() {
        let pack = bundled_baseline().unwrap();
        let profile = pack
            .profiles
            .iter()
            .find(|profile| profile.profile_id == "google-pixel-8-pro")
            .unwrap();
        assert!(
            profile
                .match_score(
                    Some("Google"),
                    Some("Pixel 8 Pro"),
                    None,
                    Some("husky"),
                    Some(34),
                    None
                )
                .is_some()
        );
        assert!(
            profile
                .match_score(
                    Some("Google"),
                    Some("Pixel 8"),
                    None,
                    Some("husky"),
                    Some(34),
                    None
                )
                .is_none()
        );
        assert!(
            profile
                .match_score(
                    Some("Xiaomi"),
                    Some("Pixel 8 Pro"),
                    None,
                    Some("husky"),
                    Some(34),
                    None
                )
                .is_none()
        );
    }

    #[test]
    fn every_bundled_pixel_profile_matches_its_exact_model_and_codename() {
        let pack = bundled_baseline().unwrap();
        assert_eq!(pack.profiles.len(), 32);
        for profile in &pack.profiles {
            let model = profile.model_aliases.first().unwrap();
            let codename = profile.device_codenames.first().unwrap();
            assert!(
                profile
                    .match_score(
                        Some("Google"),
                        Some(model),
                        None,
                        Some(codename),
                        Some(36),
                        None,
                    )
                    .is_some(),
                "profile {} should match its exact AOSP model/codename",
                profile.profile_id
            );
        }
    }
}

pub mod resolver;
pub use resolver::{
    DeviceFacts, PackageResolution, PackageResolutionState, ProfileResolution, resolve_package,
    resolve_profiles,
};

mod signature;
pub use signature::{
    KeyRevocationStatement, KeyRole, KeyRotationStatement, Keyring, PinnedKey,
    RepositoryIndexEntry, RootRotationStatement, SignatureError, SignedKnowledgePack,
    SignedKnowledgeRepositoryIndex, SignedPackManifest, SignedSourceRevocationSnapshot,
    SourceRevocationStatement, VerifiedKnowledgePack, production_root_keys, verify_signed_pack,
};
