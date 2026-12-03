use serde::{Deserialize, Deserializer, Serialize};
use std::{fmt, str::FromStr};

use crate::CleanYourPhoneError;

/// A validated ADB serial passed as one process argument, never interpolated into a shell.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(transparent)]
pub struct DeviceId(String);

impl DeviceId {
    pub fn new(value: impl Into<String>) -> Result<Self, CleanYourPhoneError> {
        let value = value.into();
        let valid_characters = value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'?')
        });

        if value.is_empty() || value.len() > 255 || value.starts_with('-') || !valid_characters {
            return Err(CleanYourPhoneError::InvalidDeviceId(value));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for DeviceId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for DeviceId {
    type Err = CleanYourPhoneError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

/// Validated Android application package identifier used as a single ADB argument.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct PackageName(String);

impl PackageName {
    pub fn new(value: impl Into<String>) -> Result<Self, CleanYourPhoneError> {
        let value = value.into();
        let valid = value.len() <= 255
            && value.split('.').count() >= 2
            && value.split('.').all(|segment| {
                !segment.is_empty()
                    && segment.as_bytes()[0].is_ascii_alphabetic()
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            });
        if !valid {
            return Err(CleanYourPhoneError::InvalidPackageName(value));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for PackageName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for PackageName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Read-only permission state reported by Android package diagnostics.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AndroidPermission {
    pub name: String,
    pub requested: bool,
    /// Missing grant state means the device output did not expose it.
    pub granted: Option<bool>,
}

/// Read-only operation mode reported by Android's AppOps service.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AndroidAppOp {
    pub operation: String,
    /// Android-reported mode, preserved as text so new platform values remain visible.
    pub mode: String,
}

/// State reported by the ADB devices listing.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceConnectionState {
    Device,
    Offline,
    Unauthorized,
    Bootloader,
    Recovery,
    Sideload,
    NoPermissions,
    Unknown(String),
}

impl DeviceConnectionState {
    pub fn from_adb(value: &str) -> Self {
        match value {
            "device" => Self::Device,
            "offline" => Self::Offline,
            "unauthorized" => Self::Unauthorized,
            "bootloader" => Self::Bootloader,
            "recovery" => Self::Recovery,
            "sideload" => Self::Sideload,
            "no permissions" => Self::NoPermissions,
            other => Self::Unknown(other.to_owned()),
        }
    }

    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Device)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AndroidDevice {
    pub id: DeviceId,
    pub state: DeviceConnectionState,
    pub product: Option<String>,
    pub model: Option<String>,
    pub device: Option<String>,
    pub transport_id: Option<u64>,
}

/// Read-only Android build and product properties collected from getprop.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AndroidDeviceInfo {
    pub id: DeviceId,
    pub api_level: Option<u32>,
    pub android_release: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub product: Option<String>,
    pub device: Option<String>,
    pub build_id: Option<String>,
    pub build_fingerprint: Option<String>,
    pub security_patch: Option<String>,
}

impl AndroidDeviceInfo {
    /// Indicates whether the reported API level satisfies the requested minimum.
    pub fn supports_minimum_api(&self, minimum_api: u32) -> bool {
        self.api_level
            .is_some_and(|api_level| api_level >= minimum_api)
    }
}

/// Approximate APK location classification, not a security verdict.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageOrigin {
    User,
    System,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AndroidPackage {
    pub package_name: String,
    pub apk_path: Option<String>,
    pub origin: PackageOrigin,
}

/// Fresh, read-only identity of one installed package for one Android user.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AndroidPackageIdentity {
    pub package_name: PackageName,
    pub version_code: u64,
    pub version_name: Option<String>,
    /// Android package-manager UID before per-user UID remapping.
    pub app_uid: u32,
    pub android_user_id: u32,
    pub installed_for_user: bool,
    /// Raw PackageManager enabled-state integer.
    pub enabled_state: i32,
    pub hidden_for_user: bool,
    pub suspended_for_user: bool,
    pub code_path: String,
    /// Exact pm-path results for base and split APKs, sorted and deduplicated.
    pub apk_paths: Vec<String>,
    /// Lowercase, colon-free SHA-256 digests shared by every APK split.
    pub signer_sha256: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_package_names_before_remote_shell_use() {
        assert_eq!(
            PackageName::new("com.example.app").unwrap().as_str(),
            "com.example.app"
        );
        assert!(PackageName::new("").is_err());
        assert!(PackageName::new("single").is_err());
        assert!(PackageName::new("com..broken").is_err());
        assert!(PackageName::new("com.example;reboot").is_err());
        assert!(PackageName::new("-com.example").is_err());
    }

    #[test]
    fn package_name_deserialization_cannot_bypass_validation() {
        assert!(serde_json::from_str::<PackageName>("\"com.example;danger\"").is_err());
    }

    #[test]
    fn validates_usb_and_wireless_serials() {
        assert_eq!(DeviceId::new("R58M123456").unwrap().as_str(), "R58M123456");
        assert_eq!(
            DeviceId::new("192.168.1.40:5555").unwrap().as_str(),
            "192.168.1.40:5555"
        );
        assert_eq!(
            DeviceId::new("????????????").unwrap().as_str(),
            "????????????"
        );
    }

    #[test]
    fn rejects_empty_or_unsafe_serials() {
        assert!(DeviceId::new("").is_err());
        assert!(DeviceId::new("device one").is_err());
        assert!(DeviceId::new("device\n").is_err());
        assert!(DeviceId::new("--help").is_err());
        assert!(DeviceId::new("../device").is_err());
        assert!(DeviceId::new("设备").is_err());
    }

    #[test]
    fn deserialization_cannot_bypass_device_id_validation() {
        let result = serde_json::from_str::<DeviceId>("\"invalid serial\"");
        assert!(result.is_err());
    }

    #[test]
    fn api_support_requires_a_known_sufficient_level() {
        let info = AndroidDeviceInfo {
            id: DeviceId::new("test-device").unwrap(),
            api_level: Some(32),
            android_release: Some("12".to_owned()),
            manufacturer: None,
            model: None,
            product: None,
            device: None,
            build_id: None,
            build_fingerprint: None,
            security_patch: None,
        };

        assert!(info.supports_minimum_api(30));
        assert!(!info.supports_minimum_api(33));

        let unknown = AndroidDeviceInfo {
            api_level: None,
            ..info
        };
        assert!(!unknown.supports_minimum_api(30));
    }

    #[test]
    fn readiness_is_explicit() {
        assert!(DeviceConnectionState::Device.is_ready());
        assert!(!DeviceConnectionState::Unauthorized.is_ready());
    }
}
