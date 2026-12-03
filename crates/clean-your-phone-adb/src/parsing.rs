use clean_your_phone_core::{
    AndroidAppOp, AndroidDevice, AndroidDeviceInfo, AndroidPackage, AndroidPackageIdentity,
    AndroidPermission, CleanYourPhoneError, DeviceConnectionState, DeviceId, PackageName,
    PackageOrigin,
};

/// Parses the text output of `adb devices -l`.
pub fn parse_devices(input: &str) -> Result<Vec<AndroidDevice>, CleanYourPhoneError> {
    let mut devices = Vec::new();
    let mut seen_serials = std::collections::BTreeSet::new();

    for line in input.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if line == "List of devices attached" || line.starts_with("* daemon") {
            continue;
        }

        let mut fields = line.split_whitespace();
        let Some(serial) = fields.next() else {
            continue;
        };
        let Some(raw_state) = fields.next() else {
            continue;
        };

        let (state_text, remaining): (String, Vec<&str>) = if raw_state == "no" {
            let mut rest: Vec<&str> = fields.collect();
            if rest.first() == Some(&"permissions") {
                rest.remove(0);
                ("no permissions".to_owned(), rest)
            } else {
                ("no".to_owned(), rest)
            }
        } else {
            (raw_state.to_owned(), fields.collect())
        };

        if !seen_serials.insert(serial.to_owned()) {
            return Err(CleanYourPhoneError::InvalidAdbOutput(
                "ADB returned duplicate device identifiers".to_owned(),
            ));
        }
        let id = DeviceId::new(serial.to_owned())?;
        let mut device = AndroidDevice {
            id,
            state: DeviceConnectionState::from_adb(&state_text),
            product: None,
            model: None,
            device: None,
            transport_id: None,
        };

        for field in remaining {
            let Some((key, value)) = field.split_once(':') else {
                continue;
            };
            if value.is_empty() {
                continue;
            }

            match key {
                "product" => device.product = Some(value.to_owned()),
                "model" => device.model = Some(value.to_owned()),
                "device" => device.device = Some(value.to_owned()),
                "transport_id" => device.transport_id = value.parse().ok(),
                _ => {}
            }
        }

        devices.push(device);
    }

    Ok(devices)
}

/// Parses the text output of `getprop` into an allow-listed set of device facts.
pub fn parse_device_info(device_id: &DeviceId, input: &str) -> AndroidDeviceInfo {
    let mut info = AndroidDeviceInfo {
        id: device_id.clone(),
        api_level: None,
        android_release: None,
        manufacturer: None,
        model: None,
        product: None,
        device: None,
        build_id: None,
        build_fingerprint: None,
        security_patch: None,
    };

    for line in input.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let Some(property) = line.strip_prefix('[') else {
            continue;
        };
        let Some((key, raw_value)) = property.split_once("]: [") else {
            continue;
        };
        let Some(value) = raw_value.strip_suffix(']') else {
            continue;
        };

        let value = value.trim();
        if value.is_empty() {
            continue;
        }

        match key {
            "ro.build.version.sdk" => info.api_level = value.parse().ok(),
            "ro.build.version.release" => info.android_release = Some(value.to_owned()),
            "ro.product.manufacturer" => info.manufacturer = Some(value.to_owned()),
            "ro.product.model" => info.model = Some(value.to_owned()),
            "ro.product.name" => info.product = Some(value.to_owned()),
            "ro.product.device" => info.device = Some(value.to_owned()),
            "ro.build.display.id" => info.build_id = Some(value.to_owned()),
            "ro.build.fingerprint" => info.build_fingerprint = Some(value.to_owned()),
            "ro.build.version.security_patch" => info.security_patch = Some(value.to_owned()),
            _ => {}
        }
    }

    info
}

/// Parses the text output of `pm list packages -f`.
pub fn parse_packages(input: &str) -> Result<Vec<AndroidPackage>, CleanYourPhoneError> {
    let mut packages = Vec::new();
    let mut seen_package_names = std::collections::BTreeSet::new();

    for line in input.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let Some(value) = line.strip_prefix("package:") else {
            continue;
        };

        let (apk_path, package_name) = match value.rsplit_once('=') {
            Some((path, name)) if !path.is_empty() => (Some(path.to_owned()), name),
            _ => (None, value),
        };

        if !is_valid_package_name(package_name) {
            continue;
        }

        let origin = match apk_path.as_deref() {
            Some(path) if is_user_path(path) => PackageOrigin::User,
            Some(path) if is_system_path(path) => PackageOrigin::System,
            _ => PackageOrigin::Unknown,
        };

        if !seen_package_names.insert(package_name.to_owned()) {
            return Err(CleanYourPhoneError::InvalidAdbOutput(
                "package inventory contains duplicate package identifiers".to_owned(),
            ));
        }
        packages.push(AndroidPackage {
            package_name: package_name.to_owned(),
            apk_path,
            origin,
        });
    }

    packages.sort_by(|left, right| left.package_name.cmp(&right.package_name));
    Ok(packages)
}

/// Parses package-specific output from the read-only `cmd appops get` query.
/// The mode is kept verbatim (within a small bounded token) to preserve unfamiliar Android values.
pub fn parse_package_app_ops(input: &str) -> Result<Vec<AndroidAppOp>, CleanYourPhoneError> {
    use std::collections::BTreeMap;

    let mut operations = BTreeMap::new();
    for line in input.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if line.eq_ignore_ascii_case("no operations.") || line.starts_with("Uid mode:") {
            continue;
        }
        let Some((raw_name, raw_details)) = line.split_once(':') else {
            continue;
        };
        let name = raw_name.trim();
        if !is_valid_app_op_name(name) {
            continue;
        }
        let mode = raw_details
            .trim()
            .split(|character: char| character == ';' || character.is_ascii_whitespace())
            .find(|part| !part.is_empty())
            .unwrap_or("unknown");
        if mode.len() > 64
            || !mode
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        {
            continue;
        }
        operations.insert(name.to_owned(), mode.to_owned());
    }

    Ok(operations
        .into_iter()
        .map(|(operation, mode)| AndroidAppOp { operation, mode })
        .collect())
}

fn is_valid_app_op_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Parses requested and grant-state permission sections from `dumpsys package <name>`.
/// Unknown formats are ignored rather than interpreted as granted.
pub fn parse_package_permissions(
    input: &str,
) -> Result<Vec<AndroidPermission>, CleanYourPhoneError> {
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(Clone, Copy, Eq, PartialEq)]
    enum Section {
        None,
        Requested,
        Grants,
    }

    let mut section = Section::None;
    let mut requested = BTreeSet::new();
    let mut grants: BTreeMap<String, bool> = BTreeMap::new();

    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.ends_with("requested permissions:") {
            section = Section::Requested;
            continue;
        }
        if trimmed.ends_with("install permissions:") || trimmed.ends_with("runtime permissions:") {
            section = Section::Grants;
            continue;
        }
        if trimmed.ends_with("declared permissions:") || trimmed.ends_with("User 0:") {
            section = Section::None;
            continue;
        }

        match section {
            Section::Requested => {
                if is_valid_permission_name(trimmed) {
                    requested.insert(trimmed.to_owned());
                } else if !trimmed.is_empty() && !trimmed.starts_with("android.permission.") {
                    section = Section::None;
                }
            }
            Section::Grants => {
                let Some((name, details)) = trimmed.split_once(':') else {
                    continue;
                };
                if !is_valid_permission_name(name.trim()) {
                    continue;
                }
                let granted = details.split(',').find_map(|part| {
                    let (key, value) = part.trim().split_once('=')?;
                    if key.trim() != "granted" {
                        return None;
                    }
                    match value.trim() {
                        "true" => Some(true),
                        "false" => Some(false),
                        _ => None,
                    }
                });
                if let Some(granted) = granted {
                    grants.insert(name.trim().to_owned(), granted);
                }
            }
            Section::None => {}
        }
    }

    let mut names = requested.clone();
    names.extend(grants.keys().cloned());
    Ok(names
        .into_iter()
        .map(|name| AndroidPermission {
            requested: requested.contains(&name),
            granted: grants.get(&name).copied(),
            name,
        })
        .collect())
}

/// Parses the active Android user ID returned by `am get-current-user`.
pub fn parse_current_android_user_id(input: &str) -> Result<u32, CleanYourPhoneError> {
    let mut lines = input.lines().map(str::trim).filter(|line| !line.is_empty());
    let value = lines.next().ok_or_else(|| {
        CleanYourPhoneError::InvalidAdbOutput("current Android user ID was not reported".to_owned())
    })?;
    if lines.next().is_some() {
        return Err(CleanYourPhoneError::InvalidAdbOutput(
            "current Android user query returned more than one value".to_owned(),
        ));
    }
    value.parse::<u32>().map_err(|_| {
        CleanYourPhoneError::InvalidAdbOutput(
            "current Android user ID is not a valid unsigned integer".to_owned(),
        )
    })
}

/// Parses package-scoped `dumpsys package` output for one exact package and Android user.
/// Required identity fields are strict; missing values are never guessed.
pub fn parse_package_identity(
    input: &str,
    package_name: &PackageName,
    android_user_id: u32,
) -> Result<AndroidPackageIdentity, CleanYourPhoneError> {
    let mut matching_headers = 0_usize;
    let mut in_target_block = false;
    let mut version_code = None;
    let mut version_name = None;
    let mut app_uid = None;
    let mut code_path = None;
    let mut user_state = None;

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("Package [") {
            let Some((observed_name, _)) = rest.split_once(']') else {
                in_target_block = false;
                continue;
            };
            in_target_block = observed_name == package_name.as_str();
            if in_target_block {
                matching_headers += 1;
            }
            continue;
        }
        if !in_target_block || line.is_empty() {
            continue;
        }

        if line.starts_with("versionCode=") || line.contains(" versionCode=") {
            for token in line.split_whitespace() {
                if let Some(value) = token.strip_prefix("versionCode=") {
                    let parsed = value.parse::<u64>().map_err(|_| {
                        CleanYourPhoneError::InvalidAdbOutput(
                            "package versionCode is malformed".to_owned(),
                        )
                    })?;
                    if version_code.replace(parsed).is_some() {
                        return Err(CleanYourPhoneError::InvalidAdbOutput(
                            "package dump contains duplicate versionCode fields".to_owned(),
                        ));
                    }
                }
            }
        }
        if let Some(value) = line.strip_prefix("versionName=") {
            if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
                return Err(CleanYourPhoneError::InvalidAdbOutput(
                    "package versionName is malformed".to_owned(),
                ));
            }
            if version_name.replace(value.to_owned()).is_some() {
                return Err(CleanYourPhoneError::InvalidAdbOutput(
                    "package dump contains duplicate versionName fields".to_owned(),
                ));
            }
        }
        if let Some(value) = line
            .strip_prefix("appId=")
            .or_else(|| line.strip_prefix("userId="))
        {
            let parsed = value.parse::<u32>().map_err(|_| {
                CleanYourPhoneError::InvalidAdbOutput("package app UID is malformed".to_owned())
            })?;
            if app_uid.replace(parsed).is_some() {
                return Err(CleanYourPhoneError::InvalidAdbOutput(
                    "package dump contains duplicate app UID fields".to_owned(),
                ));
            }
        }
        if let Some(value) = line.strip_prefix("codePath=") {
            if !is_safe_remote_code_path(value) {
                return Err(CleanYourPhoneError::InvalidAdbOutput(
                    "package code path is not a safe absolute Android path".to_owned(),
                ));
            }
            if code_path.replace(value.to_owned()).is_some() {
                return Err(CleanYourPhoneError::InvalidAdbOutput(
                    "package dump contains duplicate code path fields".to_owned(),
                ));
            }
        }

        let user_prefix = format!("User {android_user_id}:");
        if let Some(rest) = line.strip_prefix(&user_prefix) {
            // A later "User N:" heading may also appear in the package queries section.
            // Only the per-user record containing install-state fields is authoritative.
            if !rest.split_whitespace().any(|token| token.contains('=')) {
                continue;
            }
            if user_state.is_some() {
                return Err(CleanYourPhoneError::InvalidAdbOutput(
                    "package dump contains duplicate state for the selected Android user"
                        .to_owned(),
                ));
            }
            let mut installed = None;
            let mut hidden = None;
            let mut suspended = None;
            let mut enabled = None;
            for token in rest.split_whitespace() {
                let Some((key, value)) = token.split_once('=') else {
                    continue;
                };
                match key {
                    "installed" => installed = Some(parse_strict_bool(value)?),
                    "hidden" => hidden = Some(parse_strict_bool(value)?),
                    "suspended" => suspended = Some(parse_strict_bool(value)?),
                    "enabled" => {
                        enabled = Some(value.parse::<i32>().map_err(|_| {
                            CleanYourPhoneError::InvalidAdbOutput(
                                "package enabled state is malformed".to_owned(),
                            )
                        })?)
                    }
                    _ => {}
                }
            }
            user_state = Some((
                installed.ok_or_else(|| missing_user_field("installed"))?,
                hidden.ok_or_else(|| missing_user_field("hidden"))?,
                suspended.ok_or_else(|| missing_user_field("suspended"))?,
                enabled.ok_or_else(|| missing_user_field("enabled"))?,
            ));
        }
    }

    if matching_headers != 1 {
        return Err(CleanYourPhoneError::InvalidAdbOutput(
            "package dump did not contain exactly one matching package block".to_owned(),
        ));
    }
    let version_code = version_code.ok_or_else(|| {
        CleanYourPhoneError::InvalidAdbOutput("package versionCode is unavailable".to_owned())
    })?;
    let app_uid = app_uid.ok_or_else(|| {
        CleanYourPhoneError::InvalidAdbOutput("package app UID is unavailable".to_owned())
    })?;
    let code_path = code_path.ok_or_else(|| {
        CleanYourPhoneError::InvalidAdbOutput("package code path is unavailable".to_owned())
    })?;
    let (installed_for_user, hidden_for_user, suspended_for_user, enabled_state) = user_state
        .ok_or_else(|| {
            CleanYourPhoneError::InvalidAdbOutput(
                "package state for the active Android user is unavailable".to_owned(),
            )
        })?;

    Ok(AndroidPackageIdentity {
        package_name: package_name.clone(),
        version_code,
        version_name,
        app_uid,
        android_user_id,
        installed_for_user,
        enabled_state,
        hidden_for_user,
        suspended_for_user,
        code_path,
        apk_paths: Vec::new(),
        signer_sha256: Vec::new(),
    })
}

fn parse_strict_bool(value: &str) -> Result<bool, CleanYourPhoneError> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(CleanYourPhoneError::InvalidAdbOutput(
            "package user state contains a non-boolean value".to_owned(),
        )),
    }
}

fn missing_user_field(field: &str) -> CleanYourPhoneError {
    CleanYourPhoneError::InvalidAdbOutput(format!(
        "package state for the active Android user is missing {field}"
    ))
}

fn is_safe_remote_code_path(path: &str) -> bool {
    !path.is_empty()
        && path.starts_with('/')
        && path.len() <= 4096
        && path.is_ascii()
        && !path.contains("//")
        && path.split('/').all(|segment| {
            segment.is_empty()
                || (segment != "."
                    && segment != ".."
                    && segment.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric()
                            || matches!(byte, b'.' | b'_' | b'-' | b'~' | b'+' | b'@' | b'=')
                    }))
        })
}

/// Parses and validates the output of `pm path <package>`.
/// Only absolute APK paths from known Android package locations are accepted.
pub fn parse_package_apk_paths(input: &str) -> Result<Vec<String>, CleanYourPhoneError> {
    let mut paths = Vec::new();
    for line in input.lines().map(str::trim).filter(|line| !line.is_empty()) {
        let Some(path) = line.strip_prefix("package:") else {
            continue;
        };
        if !is_safe_remote_apk_path(path) {
            return Err(CleanYourPhoneError::InvalidAdbOutput(format!(
                "package manager returned an unsupported APK path: {path}"
            )));
        }
        paths.push(path.to_owned());
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

fn is_safe_remote_apk_path(path: &str) -> bool {
    let allowed_root = [
        "/data/app/",
        "/system/app/",
        "/system/priv-app/",
        "/system_ext/app/",
        "/system_ext/priv-app/",
        "/product/app/",
        "/product/priv-app/",
        "/vendor/app/",
        "/vendor/priv-app/",
        "/odm/app/",
        "/odm/priv-app/",
        "/mnt/expand/",
        "/apex/",
    ]
    .iter()
    .any(|prefix| path.starts_with(prefix));
    allowed_root
        && path.ends_with(".apk")
        && path.len() <= 4096
        && path.is_ascii()
        && path.split('/').all(|segment| {
            segment.is_empty()
                || (segment != "."
                    && segment != ".."
                    && segment.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric()
                            || matches!(byte, b'.' | b'_' | b'-' | b'~' | b'+' | b'@' | b'=')
                    }))
        })
        && !path.contains("//")
}

fn is_valid_permission_name(value: &str) -> bool {
    value.len() <= 255
        && value.split('.').count() >= 2
        && value.split('.').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
}

fn is_valid_package_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value.split('.').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
}

fn is_user_path(path: &str) -> bool {
    path.starts_with("/data/app/") || path.starts_with("/mnt/expand/")
}

fn is_system_path(path: &str) -> bool {
    [
        "/system/",
        "/system_ext/",
        "/product/",
        "/vendor/",
        "/odm/",
        "/apex/",
    ]
    .iter()
    .any(|prefix| path.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_exact_package_identity_and_active_user_state() {
        let package = PackageName::new("com.example.app").unwrap();
        let input = concat!(
            "Packages:\n",
            "  Package [com.example.app] (abc123):\n",
            "    appId=10123\n",
            "    codePath=/data/app/com.example.app-1\n",
            "    versionCode=42 minSdk=23 targetSdk=35\n",
            "    versionName=2.4.1\n",
            "    User 0: ceDataInode=123 installed=true hidden=false suspended=false stopped=false enabled=0\n",
            "  Queries:\n",
            "    User 0:\n",
        );
        let parsed = parse_package_identity(input, &package, 0).unwrap();
        assert_eq!(parsed.package_name, package);
        assert_eq!(parsed.version_code, 42);
        assert_eq!(parsed.version_name.as_deref(), Some("2.4.1"));
        assert_eq!(parsed.app_uid, 10123);
        assert_eq!(parsed.android_user_id, 0);
        assert!(parsed.installed_for_user);
        assert_eq!(parsed.enabled_state, 0);
        assert!(!parsed.hidden_for_user);
        assert!(!parsed.suspended_for_user);
    }

    #[test]
    fn package_identity_requires_exact_package_and_user_state() {
        let package = PackageName::new("com.example.app").unwrap();
        let other_package = concat!(
            "Package [com.example.other] (abc):\n",
            "userId=10123\n",
            "codePath=/data/app/com.example.other-1\n",
            "versionCode=42\n",
            "User 0: installed=true hidden=false suspended=false enabled=0\n",
        );
        assert!(parse_package_identity(other_package, &package, 0).is_err());

        let missing_user = concat!(
            "Package [com.example.app] (abc):\n",
            "userId=10123\n",
            "codePath=/data/app/com.example.app-1\n",
            "versionCode=42\n",
        );
        assert!(parse_package_identity(missing_user, &package, 0).is_err());
    }

    #[test]
    fn current_android_user_parser_rejects_ambiguous_output() {
        assert_eq!(parse_current_android_user_id("10\n").unwrap(), 10);
        assert!(parse_current_android_user_id("10\n11\n").is_err());
        assert!(parse_current_android_user_id("user 10\n").is_err());
    }

    #[test]
    fn accepts_android_randomized_install_paths_with_base64_padding() {
        let parsed = parse_package_apk_paths(
            "package:/data/app/~~L_no4vk9HaTF2FdNk0W9TA==/com.example.app-U-qJtSkwMYR1ilsn6EHImQ==/base.apk\n"
        ).unwrap();
        assert_eq!(parsed.len(), 1);
    }

    #[test]
    fn parses_and_sorts_package_apk_paths() {
        let input = concat!(
            "package:/data/app/~~token/org.example.app/base.apk\n",
            "package:/data/app/~~token/org.example.app/split_config.en.apk\n",
        );
        let paths = parse_package_apk_paths(input).unwrap();
        assert_eq!(paths.len(), 2);
        assert!(paths[0].ends_with("base.apk"));
        assert!(paths[1].ends_with("split_config.en.apk"));
    }

    #[test]
    fn rejects_unsafe_or_unexpected_remote_apk_paths() {
        for path in [
            "package:/data/app/../../data/local/tmp/evil.apk",
            "package:/data/app/org.example/app.apk;rm",
            "package:relative/base.apk",
            "package:/data/app/org.example/base.apk/../evil.apk",
        ] {
            assert!(parse_package_apk_paths(path).is_err(), "accepted {path}");
        }
    }

    #[test]
    fn parses_appops_modes_and_preserves_unknown_values_without_metadata() {
        let input = concat!(
            "CAMERA: allow; time=+2h3m12s ago\n",
            "READ_CONTACTS: ignore; rejectTime=+1m ago\n",
            "NEW_PLATFORM_OP: custom_mode; duration=120ms\n",
            "Uid mode: foreground\n",
            "No operations.\n",
            "not an operation\n",
        );
        let ops = parse_package_app_ops(input).unwrap();
        assert_eq!(ops.len(), 3);
        assert_eq!(ops[0].operation, "CAMERA");
        assert_eq!(ops[0].mode, "allow");
        assert_eq!(
            ops.iter()
                .find(|op| op.operation == "NEW_PLATFORM_OP")
                .unwrap()
                .mode,
            "custom_mode"
        );
    }

    #[test]
    fn parses_requested_and_granted_permissions_without_inventing_state() {
        let input = concat!(
            "Package [com.example.app] (123):\n",
            "  requested permissions:\n",
            "    android.permission.CAMERA\n",
            "    android.permission.ACCESS_FINE_LOCATION\n",
            "  install permissions:\n",
            "    android.permission.INTERNET: granted=true, flags=[ GRANTED_BY_DEFAULT ]\n",
            "  runtime permissions:\n",
            "    android.permission.CAMERA: granted=false, flags=[ USER_SET ]\n",
        );
        let permissions = parse_package_permissions(input).unwrap();
        assert_eq!(permissions.len(), 3);
        let camera = permissions
            .iter()
            .find(|item| item.name == "android.permission.CAMERA")
            .unwrap();
        assert!(camera.requested);
        assert_eq!(camera.granted, Some(false));
        let location = permissions
            .iter()
            .find(|item| item.name == "android.permission.ACCESS_FINE_LOCATION")
            .unwrap();
        assert!(location.requested);
        assert_eq!(location.granted, None);
        let internet = permissions
            .iter()
            .find(|item| item.name == "android.permission.INTERNET")
            .unwrap();
        assert!(!internet.requested);
        assert_eq!(internet.granted, Some(true));
    }

    #[test]
    fn ignores_malformed_permission_lines_and_unknown_grant_values() {
        let input = "requested permissions:\n android.permission.CAMERA\n bad permission\n runtime permissions:\n android.permission.CAMERA: granted=maybe\n";
        let permissions = parse_package_permissions(input).unwrap();
        assert_eq!(permissions.len(), 1);
        assert_eq!(permissions[0].granted, None);
    }

    #[test]
    fn parses_adb_devices_and_attributes() {
        let input = concat!(
            "List of devices attached\n",
            "R58M123456 device product:a52 model:SM_A525F device:a52q transport_id:3\n",
            "192.168.1.40:5555 unauthorized transport_id:4\n",
            "emulator-5554 offline\n",
        );

        let devices = parse_devices(input).unwrap();
        assert_eq!(devices.len(), 3);
        assert_eq!(devices[0].id.as_str(), "R58M123456");
        assert_eq!(devices[0].model.as_deref(), Some("SM_A525F"));
        assert_eq!(devices[0].transport_id, Some(3));
        assert!(devices[0].state.is_ready());
        assert!(!devices[1].state.is_ready());
    }

    #[test]
    fn recognizes_no_permissions_state() {
        let devices = parse_devices(
            "List of devices attached\n???????????? no permissions (user in plugdev group)\n",
        )
        .unwrap();

        assert_eq!(devices[0].state, DeviceConnectionState::NoPermissions);
    }

    #[test]
    fn parses_selected_device_properties_only() {
        let device_id = DeviceId::new("test-device").unwrap();
        let input = concat!(
            "[ro.build.version.sdk]: [32]\n",
            "[ro.build.version.release]: [12]\n",
            "[ro.product.manufacturer]: [Xiaomi]\n",
            "[ro.product.model]: [Redmi Note 9S]\n",
            "[ro.product.name]: [curtana_global]\n",
            "[ro.product.device]: [curtana]\n",
            "[ro.build.display.id]: [V14.0.3.0.SJWMIXM]\n",
            "[ro.build.fingerprint]: [Xiaomi/curtana_global/curtana:12/SKQ1/123:user/release-keys]\n",
            "[ro.build.version.security_patch]: [2023-01-01]\n",
            "[ro.serialno]: [private-serial-must-not-be-returned]\n",
            "malformed property\n",
        );

        let info = parse_device_info(&device_id, input);
        assert_eq!(info.api_level, Some(32));
        assert_eq!(info.android_release.as_deref(), Some("12"));
        assert_eq!(info.manufacturer.as_deref(), Some("Xiaomi"));
        assert_eq!(info.model.as_deref(), Some("Redmi Note 9S"));
        assert_eq!(info.build_id.as_deref(), Some("V14.0.3.0.SJWMIXM"));
        assert!(info.supports_minimum_api(30));
        let serialized = serde_json::to_string(&info).unwrap();
        assert!(!serialized.contains("private-serial-must-not-be-returned"));
    }

    #[test]
    fn malformed_api_level_remains_unknown() {
        let device_id = DeviceId::new("test-device").unwrap();
        let info = parse_device_info(
            &device_id,
            "[ro.build.version.sdk]: [not-a-number]\n[ro.product.model]: []\n",
        );

        assert_eq!(info.api_level, None);
        assert_eq!(info.model, None);
        assert!(!info.supports_minimum_api(30));
    }

    #[test]
    fn parses_and_classifies_package_paths() {
        let input = concat!(
            "package:/data/app/~~abc/com.example.app/base.apk=com.example.app\n",
            "package:/system/priv-app/Settings/Settings.apk=com.android.settings\n",
            "package:com.example.unknown\n",
            "not-a-package-line\n",
        );

        let packages = parse_packages(input).unwrap();
        assert_eq!(packages.len(), 3);
        assert_eq!(packages[0].package_name, "com.android.settings");
        assert_eq!(packages[0].origin, PackageOrigin::System);
        assert_eq!(packages[1].origin, PackageOrigin::User);
        assert_eq!(packages[2].origin, PackageOrigin::Unknown);
    }

    #[test]
    fn rejects_empty_segments_and_invalid_package_names() {
        let input = concat!(
            "package:com..broken\n",
            "package:.leading\n",
            "package:trailing.\n",
            "package:bad name\n",
            "package:good.example_app\n",
        );

        let packages = parse_packages(input).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].package_name, "good.example_app");
    }

    #[test]
    fn rejects_duplicate_device_serials_instead_of_creating_ambiguous_selection() {
        let input = concat!(
            "List of devices attached\n",
            "device-1 device product:first\n",
            "device-1 unauthorized product:second\n",
        );
        assert!(matches!(
            parse_devices(input),
            Err(CleanYourPhoneError::InvalidAdbOutput(message))
                if message.contains("duplicate device identifiers")
        ));
    }

    #[test]
    fn rejects_duplicate_package_identifiers_instead_of_silently_deduplicating() {
        let input = concat!(
            "package:/data/app/first/base.apk=com.example.app\n",
            "package:/system/app/second/second.apk=com.example.app\n",
        );
        assert!(matches!(
            parse_packages(input),
            Err(CleanYourPhoneError::InvalidAdbOutput(message))
                if message.contains("duplicate package identifiers")
        ));
    }
}
