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
    let mut findings: Vec<_> = permissions.into_iter().map(|permission| {
        let (domain, sensitivity, explanation) = classify(&permission.name);
        PermissionFinding {
            name: permission.name,
            requested: permission.requested,
            granted: permission.granted,
            domain,
            sensitivity,
            explanation: explanation.to_owned(),
        }
    }).collect();
    findings.sort_by(|left, right| {
        (left.sensitivity, &left.name).cmp(&(right.sensitivity, &right.name))
    });
    findings
}

fn classify(name: &str) -> (PermissionDomain, PermissionSensitivity, &'static str) {
    use PermissionDomain as D;
    use PermissionSensitivity as S;
    match name {
        "android.permission.ACCESS_FINE_LOCATION" | "android.permission.ACCESS_BACKGROUND_LOCATION" =>
            (D::Location, S::High, "Can expose precise or background location when granted."),
        "android.permission.CAMERA" =>
            (D::Camera, S::High, "Can enable camera access when granted."),
        "android.permission.RECORD_AUDIO" =>
            (D::Microphone, S::High, "Can enable microphone recording when granted."),
        "android.permission.READ_CONTACTS" | "android.permission.WRITE_CONTACTS" =>
            (D::Contacts, S::High, "Can read or modify the address book when granted."),
        "android.permission.READ_SMS" | "android.permission.RECEIVE_SMS" | "android.permission.SEND_SMS" =>
            (D::Messages, S::High, "Can read, receive, or send SMS when granted."),
        "android.permission.READ_CALL_LOG" | "android.permission.WRITE_CALL_LOG" =>
            (D::CallLog, S::High, "Can read or modify call history when granted."),
        "android.permission.READ_PHONE_STATE" | "android.permission.READ_PHONE_NUMBERS" | "android.permission.CALL_PHONE" =>
            (D::Phone, S::High, "Can access phone-state or calling capabilities when granted."),
        "android.permission.READ_CALENDAR" | "android.permission.WRITE_CALENDAR" =>
            (D::Calendar, S::High, "Can read or modify calendar events when granted."),
        "android.permission.BODY_SENSORS" | "android.permission.BODY_SENSORS_BACKGROUND" | "android.permission.ACTIVITY_RECOGNITION" =>
            (D::Sensors, S::High, "Can access health, body-sensor, or activity signals when granted."),
        "android.permission.ACCESS_COARSE_LOCATION" =>
            (D::Location, S::Elevated, "Can access approximate location when granted."),
        "android.permission.READ_EXTERNAL_STORAGE" | "android.permission.WRITE_EXTERNAL_STORAGE" |
        "android.permission.MANAGE_EXTERNAL_STORAGE" =>
            (D::Storage, S::Elevated, "Can access shared storage within Android version-specific restrictions."),
        "android.permission.READ_MEDIA_IMAGES" | "android.permission.READ_MEDIA_VIDEO" |
        "android.permission.READ_MEDIA_AUDIO" | "android.permission.READ_MEDIA_VISUAL_USER_SELECTED" =>
            (D::Media, S::Elevated, "Can access selected or scoped media when granted."),
        "android.permission.BLUETOOTH_SCAN" | "android.permission.BLUETOOTH_CONNECT" |
        "android.permission.BLUETOOTH_ADVERTISE" | "android.permission.NEARBY_WIFI_DEVICES" =>
            (D::NearbyDevices, S::Elevated, "Can discover or interact with nearby devices when granted."),
        "android.permission.POST_NOTIFICATIONS" =>
            (D::Notifications, S::Moderate, "Can post notifications when granted."),
        "android.permission.INTERNET" =>
            (D::Network, S::Moderate, "Allows network access; it does not prove data was transmitted."),
        "android.permission.GET_ACCOUNTS" =>
            (D::Other, S::Elevated, "Can access account-related information when granted, subject to OS restrictions."),
        "android.permission.WAKE_LOCK" | "android.permission.VIBRATE" =>
            (D::Other, S::Low, "Provides a device interaction capability with limited direct personal-data exposure."),
        _ => (D::Other, S::Unclassified, "No built-in sensitivity rule is available; review permission and OS behavior."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_sensitive_and_unknown_permissions_without_claiming_actual_access() {
        let findings = assess_permissions(vec![
            AndroidPermission { name: "android.permission.CAMERA".into(), requested: true, granted: Some(false) },
            AndroidPermission { name: "com.vendor.permission.PRIVATE".into(), requested: true, granted: None },
        ]);
        assert_eq!(findings[0].sensitivity, PermissionSensitivity::High);
        assert_eq!(findings[0].granted, Some(false));
        assert_eq!(findings[1].sensitivity, PermissionSensitivity::Unclassified);
        assert!(findings[1].explanation.contains("No built-in"));
    }

    #[test]
    fn internet_is_network_capability_not_evidence_of_exfiltration() {
        let finding = assess_permissions(vec![AndroidPermission {
            name: "android.permission.INTERNET".into(), requested: true, granted: Some(true)
        }]).remove(0);
        assert_eq!(finding.domain, PermissionDomain::Network);
        assert!(finding.explanation.contains("does not prove"));
    }
}
