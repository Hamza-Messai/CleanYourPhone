//! Read-only adapter for the official Android Debug Bridge executable.
//!
//! This crate intentionally exposes discovery, property inspection, and inventory operations.
//! It does not implement install, uninstall, disable, enable, permission mutation, reboot, or
//! shell write APIs.

mod client;
mod parsing;

pub use client::{AdbClient, ExtractedApkFile, PackageApkExtraction};
pub use parsing::{
    parse_current_android_user_id, parse_device_info, parse_devices, parse_package_apk_paths,
    parse_package_app_ops, parse_package_identity, parse_package_permissions, parse_packages,
};
