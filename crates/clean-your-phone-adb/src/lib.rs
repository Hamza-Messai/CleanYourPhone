//! Read-only adapter for the official Android Debug Bridge executable.
//!
//! This crate intentionally exposes only discovery and inventory operations. It does not
//! implement install, uninstall, disable, enable, permission mutation, reboot, or shell write APIs.

mod client;
mod parsing;

pub use client::AdbClient;
pub use parsing::{parse_devices, parse_packages};
