//! Conservative compatibility observations derived from APK min/target SDK declarations.
//! These are not vulnerability findings and do not establish runtime behavior.
use crate::ApkMetadata;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SdkLevel {
    pub api_level: u32,
    pub android_release: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SdkObservationCode {
    MinimumSdkBelowProjectBaseline,
    LegacyRuntimePermissionModel,
    LegacyBackgroundExecutionCompatibility,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SdkObservation {
    pub code: SdkObservationCode,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApkSdkAnalysis {
    pub min_sdk: Option<SdkLevel>,
    pub target_sdk: Option<SdkLevel>,
    pub observations: Vec<SdkObservation>,
}

/// Analyze SDK declarations against the project's Android 11 / API 30 support baseline.
/// Missing, preview, and malformed values remain unknown. No security score is inferred.
pub fn analyze_sdk_compatibility(metadata: &ApkMetadata) -> ApkSdkAnalysis {
    let min_sdk = parse_sdk_level(metadata.min_sdk.as_deref());
    let target_sdk = parse_sdk_level(metadata.target_sdk.as_deref());
    let mut observations = Vec::new();
    if let Some(level) = &min_sdk {
        if level.api_level < 30 {
            observations.push(SdkObservation {
                code: SdkObservationCode::MinimumSdkBelowProjectBaseline,
                message: format!("The APK declares minSdk API {}; the project's initial support baseline is Android 11 / API 30. This indicates declared compatibility with older Android versions, not a security defect.", level.api_level),
            });
        }
    }
    if let Some(level) = &target_sdk {
        if level.api_level < 23 {
            observations.push(SdkObservation {
                code: SdkObservationCode::LegacyRuntimePermissionModel,
                message: format!("The APK targets API {}; Android's runtime-permission model was introduced at API 23. Permission behavior may follow legacy compatibility rules.", level.api_level),
            });
        } else if level.api_level < 26 {
            observations.push(SdkObservation {
                code: SdkObservationCode::LegacyBackgroundExecutionCompatibility,
                message: format!("The APK targets API {}; Android 8.0 / API 26 introduced background-execution limits. Compatibility behavior can differ from apps targeting newer SDKs.", level.api_level),
            });
        }
    }
    ApkSdkAnalysis {
        min_sdk,
        target_sdk,
        observations,
    }
}

fn parse_sdk_level(value: Option<&str>) -> Option<SdkLevel> {
    let api_level = value?.parse::<u32>().ok()?;
    if api_level == 0 || api_level > 10_000 {
        return None;
    }
    Some(SdkLevel {
        api_level,
        android_release: android_release(api_level).map(str::to_owned),
    })
}

fn android_release(api: u32) -> Option<&'static str> {
    match api {
        1 => Some("Android 1.0"),
        2 => Some("Android 1.1"),
        3 => Some("Android 1.5 Cupcake"),
        4 => Some("Android 1.6 Donut"),
        5..=6 => Some("Android 2.0–2.0.1 Eclair"),
        7 => Some("Android 2.1 Eclair"),
        8 => Some("Android 2.2 Froyo"),
        9..=10 => Some("Android 2.3 Gingerbread"),
        11..=13 => Some("Android 3.x Honeycomb"),
        14..=15 => Some("Android 4.0 Ice Cream Sandwich"),
        16..=18 => Some("Android 4.1–4.3 Jelly Bean"),
        19..=20 => Some("Android 4.4 KitKat"),
        21..=22 => Some("Android 5.x Lollipop"),
        23 => Some("Android 6.0 Marshmallow"),
        24..=25 => Some("Android 7.x Nougat"),
        26..=27 => Some("Android 8.x Oreo"),
        28 => Some("Android 9 Pie"),
        29 => Some("Android 10"),
        30 => Some("Android 11"),
        31..=32 => Some("Android 12"),
        33 => Some("Android 13"),
        34 => Some("Android 14"),
        35 => Some("Android 15"),
        36 => Some("Android 16"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn metadata(min_sdk: Option<&str>, target_sdk: Option<&str>) -> ApkMetadata {
        ApkMetadata {
            min_sdk: min_sdk.map(str::to_owned),
            target_sdk: target_sdk.map(str::to_owned),
            ..ApkMetadata::default()
        }
    }
    #[test]
    fn maps_known_sdk_levels_and_reports_baseline_gap() {
        let result = analyze_sdk_compatibility(&metadata(Some("23"), Some("35")));
        assert_eq!(
            result
                .min_sdk
                .as_ref()
                .map(|sdk| sdk.android_release.as_deref()),
            Some(Some("Android 6.0 Marshmallow"))
        );
        assert_eq!(
            result
                .target_sdk
                .as_ref()
                .map(|sdk| sdk.android_release.as_deref()),
            Some(Some("Android 15"))
        );
        assert_eq!(result.observations.len(), 1);
        assert_eq!(
            result.observations[0].code,
            SdkObservationCode::MinimumSdkBelowProjectBaseline
        );
    }
    #[test]
    fn identifies_legacy_permission_and_background_compatibility() {
        let old_permissions = analyze_sdk_compatibility(&metadata(Some("19"), Some("22")));
        assert!(
            old_permissions
                .observations
                .iter()
                .any(|item| item.code == SdkObservationCode::LegacyRuntimePermissionModel)
        );
        let old_background = analyze_sdk_compatibility(&metadata(Some("23"), Some("25")));
        assert!(old_background.observations.iter().any(|item| item.code == SdkObservationCode::LegacyBackgroundExecutionCompatibility));
    }
    #[test]
    fn leaves_missing_preview_and_invalid_values_unknown() {
        for value in [
            None,
            Some("UpsideDownCake"),
            Some("0"),
            Some("10001"),
            Some("not-a-number"),
        ] {
            let result = analyze_sdk_compatibility(&metadata(value, value));
            assert_eq!(result.min_sdk, None);
            assert_eq!(result.target_sdk, None);
            assert!(result.observations.is_empty());
        }
    }
    #[test]
    fn api_30_matches_project_baseline_without_legacy_observations() {
        let result = analyze_sdk_compatibility(&metadata(Some("30"), Some("30")));
        assert!(result.observations.is_empty());
        assert_eq!(
            result.min_sdk.unwrap().android_release.as_deref(),
            Some("Android 11")
        );
    }
}
