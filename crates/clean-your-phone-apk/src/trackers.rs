//! Conservative, local APK tracker/advertising SDK indicators.
//!
//! This module matches exact manifest component class names against a small, versioned
//! built-in catalog. It does not inspect executable code, network traffic, or app behavior.

use crate::{ApkComponentInventory, ApkMetadata};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Increment when the bundled signature catalog changes.
pub const TRACKER_CATALOG_VERSION: &str = "1.2.0";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrackerCategory {
    Advertising,
    Analytics,
    Attribution,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct TrackerEvidence {
    /// Component name as declared in the APK manifest.
    pub declared_component: String,
    pub component_kind: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrackerMatch {
    pub signature_id: String,
    pub name: String,
    pub category: TrackerCategory,
    /// Confidence in the SDK indicator match, not a malware or privacy-risk score.
    pub confidence: u8,
    pub evidence: Vec<TrackerEvidence>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrackerAnalysis {
    pub catalog_version: String,
    pub package_name: Option<String>,
    pub scanned_components: usize,
    pub matches: Vec<TrackerMatch>,
    pub limitations: Vec<String>,
}

struct SignatureRule {
    id: &'static str,
    name: &'static str,
    category: TrackerCategory,
    confidence: u8,
    components: &'static [&'static str],
}

// Exact component names only. Broad namespace, permission, and substring matches are
// deliberately excluded to reduce false positives.
const SIGNATURES: &[SignatureRule] = &[
    SignatureRule {
        id: "google-mobile-ads",
        name: "Google Mobile Ads",
        category: TrackerCategory::Advertising,
        confidence: 95,
        components: &[
            "com.google.android.gms.ads.AdActivity",
            "com.google.android.gms.ads.MobileAdsInitProvider",
        ],
    },
    SignatureRule {
        id: "meta-audience-network",
        name: "Meta Audience Network",
        category: TrackerCategory::Advertising,
        confidence: 95,
        components: &[
            "com.facebook.ads.AudienceNetworkActivity",
            "com.facebook.ads.internal.ipc.AdsMessengerService",
            "com.facebook.ads.internal.ipc.AdsProcessPriorityService",
        ],
    },
    SignatureRule {
        id: "unity-ads",
        name: "Unity Ads",
        category: TrackerCategory::Advertising,
        confidence: 90,
        components: &["com.unity3d.services.ads.adunit.AdUnitActivity"],
    },
    SignatureRule {
        id: "applovin",
        name: "AppLovin",
        category: TrackerCategory::Advertising,
        confidence: 90,
        components: &["com.applovin.adview.AppLovinFullscreenActivity"],
    },
    SignatureRule {
        id: "firebase-measurement",
        name: "Google Analytics for Firebase / Measurement",
        category: TrackerCategory::Analytics,
        confidence: 85,
        components: &[
            "com.google.android.gms.measurement.AppMeasurementReceiver",
            "com.google.android.gms.measurement.AppMeasurementService",
            "com.google.android.gms.measurement.AppMeasurementJobService",
        ],
    },
    SignatureRule {
        id: "appsflyer",
        name: "AppsFlyer",
        category: TrackerCategory::Attribution,
        confidence: 90,
        components: &["com.appsflyer.SingleInstallBroadcastReceiver"],
    },
    SignatureRule {
        id: "adjust",
        name: "Adjust",
        category: TrackerCategory::Attribution,
        confidence: 90,
        components: &["com.adjust.sdk.AdjustReferrerReceiver"],
    },
    // Manifest activity documented by Chartboost's Android SDK integration guide.
    SignatureRule {
        id: "chartboost",
        name: "Chartboost",
        category: TrackerCategory::Advertising,
        confidence: 95,
        components: &["com.chartboost.sdk.CBImpressionActivity"],
    },
    // Exact Android manifest entry points used by common ad SDK integrations.
    SignatureRule {
        id: "ironsource",
        name: "ironSource",
        category: TrackerCategory::Advertising,
        confidence: 90,
        components: &["com.ironsource.sdk.controller.ControllerActivity"],
    },
    SignatureRule {
        id: "pangle",
        name: "Pangle",
        category: TrackerCategory::Advertising,
        confidence: 90,
        components: &[
            "com.bytedance.sdk.openadsdk.activity.TTFullScreenVideoActivity",
            "com.bytedance.sdk.openadsdk.activity.TTRewardVideoActivity",
        ],
    },
    SignatureRule {
        id: "inmobi",
        name: "InMobi",
        category: TrackerCategory::Advertising,
        confidence: 90,
        components: &["com.inmobi.ads.rendering.InMobiAdActivity"],
    },
    // Activity and provider documented by Unity Grow's Liftoff/Vungle Android integration guide.
    SignatureRule {
        id: "liftoff-monetize-vungle",
        name: "Liftoff Monetize (Vungle)",
        category: TrackerCategory::Advertising,
        confidence: 95,
        components: &[
            "com.vungle.ads.internal.ui.VungleActivity",
            "com.vungle.ads.internal.util.VungleProvider",
        ],
    },
];

/// Match the bundled catalog against component declarations already extracted from a local APK.
pub fn analyze_trackers(
    metadata: &ApkMetadata,
    inventory: &ApkComponentInventory,
) -> TrackerAnalysis {
    let package_name = metadata.package_name.clone();
    let mut matches = Vec::new();

    for rule in SIGNATURES {
        let mut evidence = BTreeSet::new();
        for component in &inventory.components {
            let normalized = normalize_component_name(&component.name, package_name.as_deref());
            if rule.components.iter().any(|known| *known == normalized) {
                evidence.insert(TrackerEvidence {
                    declared_component: component.name.clone(),
                    component_kind: component.kind.clone(),
                });
            }
        }
        if !evidence.is_empty() {
            matches.push(TrackerMatch {
                signature_id: rule.id.to_owned(),
                name: rule.name.to_owned(),
                category: rule.category,
                confidence: rule.confidence,
                evidence: evidence.into_iter().collect(),
            });
        }
    }

    TrackerAnalysis {
        catalog_version: TRACKER_CATALOG_VERSION.to_owned(),
        package_name,
        scanned_components: inventory.components.len(),
        matches,
        limitations: vec![
            "This is a partial static signature catalog; no match does not mean an APK is tracker-free.".to_owned(),
            "A component match indicates a known SDK manifest marker, not proof that the SDK is initialized, active, or transmitting data.".to_owned(),
            "SDKs may be absent from the manifest, renamed, shaded, obfuscated, or represented by different components in other versions.".to_owned(),
            "The catalog does not inspect DEX/native code, resources, runtime behavior, or network traffic.".to_owned(),
        ],
    }
}

fn normalize_component_name(name: &str, package_name: Option<&str>) -> String {
    if name.starts_with('.') {
        return package_name.map_or_else(|| name.to_owned(), |package| format!("{package}{name}"));
    }
    if name.contains('.') {
        return name.to_owned();
    }
    package_name.map_or_else(|| name.to_owned(), |package| format!("{package}.{name}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ApkComponent, ApkMetadata};

    fn metadata(package_name: &str) -> ApkMetadata {
        ApkMetadata {
            package_name: Some(package_name.to_owned()),
            ..ApkMetadata::default()
        }
    }

    fn component(name: &str, kind: &str) -> crate::ApkComponent {
        ApkComponent {
            kind: kind.to_owned(),
            name: name.to_owned(),
            exported: None,
            enabled: None,
            permission: None,
            has_intent_filter: false,
        }
    }

    #[test]
    fn detects_exact_advertising_analytics_and_attribution_markers() {
        let inventory = ApkComponentInventory {
            components: vec![
                component("com.google.android.gms.ads.AdActivity", "activity"),
                component(
                    "com.google.android.gms.measurement.AppMeasurementReceiver",
                    "receiver",
                ),
                component("com.appsflyer.SingleInstallBroadcastReceiver", "receiver"),
            ],
            ..ApkComponentInventory::default()
        };
        let result = analyze_trackers(&metadata("org.example.app"), &inventory);
        assert_eq!(result.catalog_version, TRACKER_CATALOG_VERSION);
        assert_eq!(result.scanned_components, 3);
        assert_eq!(result.matches.len(), 3);
        assert!(
            result
                .matches
                .iter()
                .any(|item| item.signature_id == "google-mobile-ads")
        );
        assert!(
            result
                .matches
                .iter()
                .any(|item| item.signature_id == "firebase-measurement")
        );
        assert!(
            result
                .matches
                .iter()
                .any(|item| item.signature_id == "appsflyer")
        );
    }

    #[test]
    fn resolves_relative_and_unqualified_manifest_component_names() {
        let inventory = ApkComponentInventory {
            components: vec![
                component(".AdActivity", "activity"),
                component("AdActivity", "activity"),
            ],
            ..ApkComponentInventory::default()
        };
        let result = analyze_trackers(&metadata("com.google.android.gms.ads"), &inventory);
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].evidence.len(), 2);
    }

    #[test]
    fn detects_chartboost_and_liftoff_monetize_manifest_markers() {
        let inventory = ApkComponentInventory {
            components: vec![
                component("com.chartboost.sdk.CBImpressionActivity", "activity"),
                component("com.vungle.ads.internal.ui.VungleActivity", "activity"),
                component("com.vungle.ads.internal.util.VungleProvider", "provider"),
            ],
            ..ApkComponentInventory::default()
        };
        let result = analyze_trackers(&metadata("org.example.app"), &inventory);
        assert_eq!(result.catalog_version, "1.2.0");
        assert_eq!(result.matches.len(), 2);
        let chartboost = result
            .matches
            .iter()
            .find(|item| item.signature_id == "chartboost")
            .unwrap();
        assert_eq!(chartboost.category, TrackerCategory::Advertising);
        assert_eq!(chartboost.evidence.len(), 1);
        let liftoff = result
            .matches
            .iter()
            .find(|item| item.signature_id == "liftoff-monetize-vungle")
            .unwrap();
        assert_eq!(liftoff.category, TrackerCategory::Advertising);
        assert_eq!(liftoff.evidence.len(), 2);
    }

    #[test]
    fn detects_additional_exact_ad_network_manifest_markers() {
        let inventory = ApkComponentInventory {
            components: vec![
                component(
                    "com.ironsource.sdk.controller.ControllerActivity",
                    "activity",
                ),
                component(
                    "com.bytedance.sdk.openadsdk.activity.TTFullScreenVideoActivity",
                    "activity",
                ),
                component("com.inmobi.ads.rendering.InMobiAdActivity", "activity"),
            ],
            ..ApkComponentInventory::default()
        };
        let result = analyze_trackers(&metadata("org.example.app"), &inventory);
        assert_eq!(result.catalog_version, "1.2.0");
        assert_eq!(result.matches.len(), 3);
        for id in ["ironsource", "pangle", "inmobi"] {
            assert!(
                result.matches.iter().any(|item| item.signature_id == id),
                "{id}"
            );
        }
    }

    #[test]
    fn does_not_match_similar_or_generic_component_names() {
        let inventory = ApkComponentInventory {
            components: vec![
                component("com.google.android.gms.ads.AdActivityProxy", "activity"),
                component("com.example.analytics.AnalyticsService", "service"),
                component("com.facebook.ads.CustomActivity", "activity"),
            ],
            ..ApkComponentInventory::default()
        };
        let result = analyze_trackers(&metadata("org.example.app"), &inventory);
        assert!(result.matches.is_empty());
    }

    #[test]
    fn empty_inventory_returns_explained_no_match() {
        let result = analyze_trackers(
            &metadata("org.example.app"),
            &ApkComponentInventory::default(),
        );
        assert!(result.matches.is_empty());
        assert!(!result.limitations.is_empty());
    }

    #[test]
    fn preserves_declared_component_as_evidence() {
        let inventory = ApkComponentInventory {
            components: vec![component(
                "com.adjust.sdk.AdjustReferrerReceiver",
                "receiver",
            )],
            ..ApkComponentInventory::default()
        };
        let result = analyze_trackers(&metadata("org.example.app"), &inventory);
        assert_eq!(
            result.matches[0].evidence,
            vec![TrackerEvidence {
                declared_component: "com.adjust.sdk.AdjustReferrerReceiver".to_owned(),
                component_kind: "receiver".to_owned(),
            }]
        );
    }
}
