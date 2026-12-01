//! Local, explainable permission sensitivity labels. These describe capability exposure,
//! not proof that an application accessed or transmitted user data.

use clean_your_phone_core::AndroidPermission;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionSensitivity {
    High,
    Elevated,
    Moderate,
    Low,
    Unclassified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionDomain {
    Location,
    Camera,
    Microphone,
    Contacts,
    Messages,
    CallLog,
    Phone,
    Calendar,
    Sensors,
    Media,
    NearbyDevices,
    Notifications,
    Network,
    Storage,
    Accessibility,
    DeviceControl,
    AppVisibility,
    BackgroundExecution,
    Other,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PermissionFinding {
    pub name: String,
    pub requested: bool,
    pub granted: Option<bool>,
    pub domain: PermissionDomain,
    pub sensitivity: PermissionSensitivity,
    pub explanation: String,
}

pub fn assess_permissions(permissions: Vec<AndroidPermission>) -> Vec<PermissionFinding> {
    let mut findings: Vec<_> = permissions
        .into_iter()
        .map(|permission| {
            let (domain, sensitivity, explanation) = classify(&permission.name);
            PermissionFinding {
                name: permission.name,
                requested: permission.requested,
                granted: permission.granted,
                domain,
                sensitivity,
                explanation: explanation.to_owned(),
            }
        })
        .collect();
    findings.sort_by(|left, right| {
        (left.sensitivity, &left.name).cmp(&(right.sensitivity, &right.name))
    });
    findings
}

/// A conservative, local ruleset. It classifies declared capabilities, not app behavior.
/// Platform protection levels and effective access vary by Android release and OEM.
fn classify(name: &str) -> (PermissionDomain, PermissionSensitivity, &'static str) {
    use PermissionDomain as D;
    use PermissionSensitivity as S;
    match name {
        "android.permission.ACCESS_FINE_LOCATION"
        | "android.permission.ACCESS_BACKGROUND_LOCATION" => (
            D::Location,
            S::High,
            "Can expose precise or background location when granted.",
        ),
        "android.permission.CAMERA" => {
            (D::Camera, S::High, "Can enable camera access when granted.")
        }
        "android.permission.RECORD_AUDIO" => (
            D::Microphone,
            S::High,
            "Can enable microphone recording when granted.",
        ),
        "android.permission.READ_CONTACTS" | "android.permission.WRITE_CONTACTS" => (
            D::Contacts,
            S::High,
            "Can read or modify the address book when granted.",
        ),
        "android.permission.READ_SMS"
        | "android.permission.RECEIVE_SMS"
        | "android.permission.SEND_SMS"
        | "android.permission.RECEIVE_MMS"
        | "android.permission.RECEIVE_WAP_PUSH"
        | "android.permission.WRITE_SMS" => (
            D::Messages,
            S::High,
            "Can read, receive, send, or modify messaging data when the platform permits it.",
        ),
        "android.permission.READ_CALL_LOG"
        | "android.permission.WRITE_CALL_LOG"
        | "android.permission.PROCESS_OUTGOING_CALLS" => (
            D::CallLog,
            S::High,
            "Can expose or affect call-history or outgoing-call information, subject to OS restrictions.",
        ),
        "android.permission.READ_PHONE_STATE"
        | "android.permission.READ_PHONE_NUMBERS"
        | "android.permission.CALL_PHONE"
        | "android.permission.ANSWER_PHONE_CALLS"
        | "android.permission.ADD_VOICEMAIL"
        | "android.permission.USE_SIP" => (
            D::Phone,
            S::High,
            "Can access phone-state or calling capabilities when the platform permits it.",
        ),
        "android.permission.READ_CALENDAR" | "android.permission.WRITE_CALENDAR" => (
            D::Calendar,
            S::High,
            "Can read or modify calendar events when granted.",
        ),
        "android.permission.BODY_SENSORS"
        | "android.permission.BODY_SENSORS_BACKGROUND"
        | "android.permission.ACTIVITY_RECOGNITION" => (
            D::Sensors,
            S::High,
            "Can access health, body-sensor, or activity signals when granted.",
        ),
        "android.permission.ACCESS_COARSE_LOCATION" => (
            D::Location,
            S::Elevated,
            "Can access approximate location when granted.",
        ),
        "android.permission.ACCESS_MEDIA_LOCATION" => (
            D::Media,
            S::Elevated,
            "Can access location metadata embedded in media when granted.",
        ),
        "android.permission.READ_EXTERNAL_STORAGE"
        | "android.permission.WRITE_EXTERNAL_STORAGE"
        | "android.permission.MANAGE_EXTERNAL_STORAGE" => (
            D::Storage,
            S::Elevated,
            "Can access shared storage within Android version-specific restrictions.",
        ),
        "android.permission.READ_MEDIA_IMAGES"
        | "android.permission.READ_MEDIA_VIDEO"
        | "android.permission.READ_MEDIA_AUDIO"
        | "android.permission.READ_MEDIA_VISUAL_USER_SELECTED" => (
            D::Media,
            S::Elevated,
            "Can access selected or scoped media when granted.",
        ),
        "android.permission.BLUETOOTH_SCAN"
        | "android.permission.BLUETOOTH_CONNECT"
        | "android.permission.BLUETOOTH_ADVERTISE"
        | "android.permission.NEARBY_WIFI_DEVICES" => (
            D::NearbyDevices,
            S::Elevated,
            "Can discover or interact with nearby devices when granted.",
        ),
        "android.permission.BLUETOOTH"
        | "android.permission.BLUETOOTH_ADMIN"
        | "android.permission.NFC" => (
            D::NearbyDevices,
            S::Moderate,
            "Can use local wireless or proximity capabilities, subject to Android version and permission behavior.",
        ),
        "android.permission.GET_ACCOUNTS" => (
            D::Other,
            S::Elevated,
            "Can access account-related information when granted, subject to OS restrictions.",
        ),
        "android.permission.ACCESS_ADSERVICES_AD_ID"
        | "android.permission.ACCESS_ADSERVICES_ATTRIBUTION"
        | "android.permission.ACCESS_ADSERVICES_TOPICS"
        | "android.permission.ACCESS_ADSERVICES_CUSTOM_AUDIENCE" => (
            D::Other,
            S::Elevated,
            "Can access advertising measurement or privacy-sandbox signals, subject to platform and user controls.",
        ),
        "android.permission.UWB_RANGING" => (
            D::NearbyDevices,
            S::Elevated,
            "Can perform ultra-wideband ranging with nearby devices when platform and hardware support it.",
        ),
        "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS" => (
            D::BackgroundExecution,
            S::Elevated,
            "Can request exemption from battery optimizations; the request does not itself grant the exemption.",
        ),
        "android.permission.SYSTEM_ALERT_WINDOW" => (
            D::DeviceControl,
            S::Elevated,
            "Can request permission to draw overlays over other apps; this is a special app access setting.",
        ),
        "android.permission.REQUEST_INSTALL_PACKAGES"
        | "android.permission.REQUEST_DELETE_PACKAGES" => (
            D::DeviceControl,
            S::Elevated,
            "Can request package installation or removal flows; this does not silently grant installation authority.",
        ),
        "android.permission.BIND_ACCESSIBILITY_SERVICE" => (
            D::Accessibility,
            S::High,
            "Declares an accessibility service capability; user-enabled service access can expose sensitive on-screen interactions.",
        ),
        "android.permission.PACKAGE_USAGE_STATS" => (
            D::AppVisibility,
            S::Elevated,
            "Can request access to app-usage statistics through a special access setting.",
        ),
        "android.permission.QUERY_ALL_PACKAGES" => (
            D::AppVisibility,
            S::Moderate,
            "Can request broad visibility of installed packages, subject to platform and distribution policy.",
        ),
        "android.permission.POST_NOTIFICATIONS" => (
            D::Notifications,
            S::Moderate,
            "Can post notifications when granted.",
        ),
        "android.permission.SCHEDULE_EXACT_ALARM" | "android.permission.USE_EXACT_ALARM" => (
            D::BackgroundExecution,
            S::Moderate,
            "Can schedule exact alarms subject to Android version and special-access policy.",
        ),
        "android.permission.INTERNET" => (
            D::Network,
            S::Moderate,
            "Allows network access; it does not prove data was transmitted.",
        ),
        "android.permission.ACCESS_NETWORK_STATE" => (
            D::Network,
            S::Low,
            "Can observe network connectivity state.",
        ),
        "android.permission.WAKE_LOCK"
        | "android.permission.VIBRATE"
        | "android.permission.RECEIVE_BOOT_COMPLETED"
        | "android.permission.FOREGROUND_SERVICE"
        | "android.permission.FOREGROUND_SERVICE_DATA_SYNC"
        | "android.permission.FOREGROUND_SERVICE_MEDIA_PLAYBACK"
        | "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION"
        | "android.permission.FOREGROUND_SERVICE_CAMERA"
        | "android.permission.FOREGROUND_SERVICE_MICROPHONE"
        | "android.permission.FOREGROUND_SERVICE_LOCATION"
        | "android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE"
        | "android.permission.FOREGROUND_SERVICE_HEALTH"
        | "android.permission.FOREGROUND_SERVICE_REMOTE_MESSAGING"
        | "android.permission.FOREGROUND_SERVICE_SPECIAL_USE"
        | "android.permission.MODIFY_AUDIO_SETTINGS"
        | "android.permission.FLASHLIGHT" => (
            D::DeviceControl,
            S::Low,
            "Provides a device or background-execution capability with limited direct personal-data exposure.",
        ),
        _ => (
            D::Other,
            S::Unclassified,
            "No built-in sensitivity rule is available; review permission and OS behavior.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assess(name: &str) -> PermissionFinding {
        assess_permissions(vec![AndroidPermission {
            name: name.into(),
            requested: true,
            granted: None,
        }])
        .remove(0)
    }

    #[test]
    fn classifies_sensitive_and_unknown_permissions_without_claiming_actual_access() {
        let findings = assess_permissions(vec![
            AndroidPermission {
                name: "android.permission.CAMERA".into(),
                requested: true,
                granted: Some(false),
            },
            AndroidPermission {
                name: "com.vendor.permission.PRIVATE".into(),
                requested: true,
                granted: None,
            },
        ]);
        assert_eq!(findings[0].sensitivity, PermissionSensitivity::High);
        assert_eq!(findings[0].granted, Some(false));
        assert_eq!(findings[1].sensitivity, PermissionSensitivity::Unclassified);
        assert!(findings[1].explanation.contains("No built-in"));
    }

    #[test]
    fn internet_is_network_capability_not_evidence_of_exfiltration() {
        let finding = assess("android.permission.INTERNET");
        assert_eq!(finding.domain, PermissionDomain::Network);
        assert!(finding.explanation.contains("does not prove"));
    }

    #[test]
    fn covers_sensitive_messaging_and_call_history_permissions() {
        for permission in [
            "android.permission.RECEIVE_MMS",
            "android.permission.RECEIVE_WAP_PUSH",
            "android.permission.PROCESS_OUTGOING_CALLS",
        ] {
            assert_eq!(
                assess(permission).sensitivity,
                PermissionSensitivity::High,
                "{permission}"
            );
        }
    }

    #[test]
    fn distinguishes_special_access_from_runtime_permission_grants() {
        let overlay = assess("android.permission.SYSTEM_ALERT_WINDOW");
        assert_eq!(overlay.domain, PermissionDomain::DeviceControl);
        assert_eq!(overlay.sensitivity, PermissionSensitivity::Elevated);

        let usage = assess("android.permission.PACKAGE_USAGE_STATS");
        assert_eq!(usage.domain, PermissionDomain::AppVisibility);
        assert_eq!(usage.sensitivity, PermissionSensitivity::Elevated);

        let accessibility = assess("android.permission.BIND_ACCESSIBILITY_SERVICE");
        assert_eq!(accessibility.domain, PermissionDomain::Accessibility);
        assert_eq!(accessibility.sensitivity, PermissionSensitivity::High);
        assert!(accessibility.explanation.contains("Declares"));
    }

    #[test]
    fn classifies_legacy_and_modern_nearby_device_permissions() {
        for permission in [
            "android.permission.BLUETOOTH",
            "android.permission.BLUETOOTH_ADMIN",
            "android.permission.BLUETOOTH_SCAN",
            "android.permission.NEARBY_WIFI_DEVICES",
        ] {
            assert_eq!(
                assess(permission).domain,
                PermissionDomain::NearbyDevices,
                "{permission}"
            );
        }
    }

    #[test]
    fn classifies_privacy_sandbox_and_uwb_capabilities() {
        for permission in [
            "android.permission.ACCESS_ADSERVICES_AD_ID",
            "android.permission.ACCESS_ADSERVICES_ATTRIBUTION",
            "android.permission.ACCESS_ADSERVICES_TOPICS",
            "android.permission.ACCESS_ADSERVICES_CUSTOM_AUDIENCE",
        ] {
            let finding = assess(permission);
            assert_eq!(
                finding.sensitivity,
                PermissionSensitivity::Elevated,
                "{permission}"
            );
        }
        let uwb = assess("android.permission.UWB_RANGING");
        assert_eq!(uwb.domain, PermissionDomain::NearbyDevices);
        assert_eq!(uwb.sensitivity, PermissionSensitivity::Elevated);
    }

    #[test]
    fn distinguishes_battery_optimization_requests_from_granted_exemptions() {
        let finding = assess("android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS");
        assert_eq!(finding.domain, PermissionDomain::BackgroundExecution);
        assert_eq!(finding.sensitivity, PermissionSensitivity::Elevated);
        assert!(finding.explanation.contains("does not itself grant"));
    }

    #[test]
    fn recognizes_typed_foreground_service_declarations() {
        for permission in [
            "android.permission.FOREGROUND_SERVICE_DATA_SYNC",
            "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
            "android.permission.FOREGROUND_SERVICE_CAMERA",
            "android.permission.FOREGROUND_SERVICE_MICROPHONE",
            "android.permission.FOREGROUND_SERVICE_LOCATION",
            "android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE",
            "android.permission.FOREGROUND_SERVICE_HEALTH",
            "android.permission.FOREGROUND_SERVICE_SPECIAL_USE",
        ] {
            assert_eq!(
                assess(permission).sensitivity,
                PermissionSensitivity::Low,
                "{permission}"
            );
        }
    }

    #[test]
    fn leaves_unrecognized_permissions_explicitly_unclassified() {
        let finding = assess("com.vendor.permission.PRIVATE");
        assert_eq!(finding.sensitivity, PermissionSensitivity::Unclassified);
        assert_eq!(finding.domain, PermissionDomain::Other);
    }
}
