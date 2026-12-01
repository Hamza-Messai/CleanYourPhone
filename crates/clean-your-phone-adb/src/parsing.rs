use clean_your_phone_core::{
    AndroidDevice, AndroidDeviceInfo, AndroidPackage, CleanYourPhoneError,
    DeviceConnectionState, DeviceId, PackageOrigin,
};

/// Parses the text output of `adb devices -l`.
pub fn parse_devices(input: &str) -> Result<Vec<AndroidDevice>, CleanYourPhoneError> {
    let mut devices = Vec::new();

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
pub fn parse_device_info(
    device_id: &DeviceId,
    input: &str,
) -> AndroidDeviceInfo {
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

        packages.push(AndroidPackage {
            package_name: package_name.to_owned(),
            apk_path,
            origin,
        });
    }

    packages.sort_by(|left, right| left.package_name.cmp(&right.package_name));
    packages.dedup_by(|left, right| left.package_name == right.package_name);
    Ok(packages)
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
}
