//! OS-backed integrity key access and authenticated local audit primitives.
//!
//! Key material is stored only in the host credential manager. The database stores a
//! non-secret key fingerprint and an HMAC-linked audit chain. This module does not
//! authenticate operators, validate approvals, or authorize Android device changes.

use std::{
    fmt,
    sync::{Mutex, OnceLock},
};

use keyring::{Entry, Error as KeyringError};
use zeroize::Zeroize;

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
compile_error!(
    "CleanYourPhone integrity keys require Windows Credential Manager, macOS Keychain, or Linux Secret Service"
);

const KEYRING_SERVICE: &str = "org.clean-your-phone.approval-integrity.v1";

/// A 256-bit key held in memory only while the storage operation is active.
#[derive(Clone, Eq, PartialEq)]
pub(crate) struct IntegrityKey([u8; 32]);

impl IntegrityKey {
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub(crate) fn fingerprint_sha256(&self) -> String {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(self.0);
        format!("{digest:x}")
    }
}

impl Drop for IntegrityKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for IntegrityKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("IntegrityKey([REDACTED])")
    }
}

#[cfg(test)]
pub(crate) fn test_key(bytes: [u8; 32]) -> IntegrityKey {
    IntegrityKey(bytes)
}

/// Serialize access to the same host credential. SQLite's IMMEDIATE transaction in the
/// caller additionally serializes provisioning across processes using the same database.
static KEYRING_ACCESS: OnceLock<Mutex<()>> = OnceLock::new();

fn access_guard() -> Result<std::sync::MutexGuard<'static, ()>, String> {
    KEYRING_ACCESS
        .get_or_init(|| Mutex::new(()))
        .lock()
        .map_err(|_| "host credential-store access lock is unavailable".to_owned())
}

/// Load an existing key. Missing, locked, or unsupported credential stores are errors.
fn key_from_secret(mut secret: Vec<u8>) -> Result<IntegrityKey, String> {
    if secret.len() != 32 {
        secret.zeroize();
        return Err("stored integrity key has an invalid length".to_owned());
    }
    let mut bytes = [0_u8; 32];
    bytes.copy_from_slice(&secret);
    secret.zeroize();
    Ok(IntegrityKey(bytes))
}

#[derive(Debug)]
pub(crate) enum ExistingKeyProbe {
    Present(IntegrityKey),
    Missing,
    Error(String),
}

/// Probe for an existing key without creating one. Used for fail-closed status/reporting.
pub(crate) fn probe_existing_key(account: &str) -> ExistingKeyProbe {
    let _guard = match access_guard() {
        Ok(guard) => guard,
        Err(error) => return ExistingKeyProbe::Error(error),
    };
    let entry = match Entry::new(KEYRING_SERVICE, account) {
        Ok(entry) => entry,
        Err(error) => return ExistingKeyProbe::Error(error.to_string()),
    };
    match entry.get_secret() {
        Ok(secret) => match key_from_secret(secret) {
            Ok(key) => ExistingKeyProbe::Present(key),
            Err(error) => ExistingKeyProbe::Error(error),
        },
        Err(KeyringError::NoEntry) => ExistingKeyProbe::Missing,
        Err(error) => ExistingKeyProbe::Error(error.to_string()),
    }
}

/// Load an existing key. Missing, locked, or unsupported credential stores are errors.
pub(crate) fn load_existing_key(account: &str) -> Result<IntegrityKey, String> {
    match probe_existing_key(account) {
        ExistingKeyProbe::Present(key) => Ok(key),
        ExistingKeyProbe::Missing => Err("NoEntry".to_owned()),
        ExistingKeyProbe::Error(error) => Err(error),
    }
}

/// Create a key only when the credential is absent. The caller must hold an IMMEDIATE
/// transaction on the matching SQLite database for cross-process provisioning serialization.
pub(crate) fn load_or_create_key(account: &str) -> Result<(IntegrityKey, bool), String> {
    let _guard = access_guard()?;
    let entry = Entry::new(KEYRING_SERVICE, account).map_err(|error| error.to_string())?;
    match entry.get_secret() {
        Ok(secret) => Ok((key_from_secret(secret)?, false)),
        Err(KeyringError::NoEntry) => {
            let mut secret = [0_u8; 32];
            getrandom::fill(&mut secret)
                .map_err(|error| format!("secure random generation failed: {error}"))?;
            entry.set_secret(&secret).map_err(|error| {
                secret.zeroize();
                error.to_string()
            })?;

            // Read-after-write detects a credential store that did not retain the exact key.
            let mut stored = entry.get_secret().map_err(|error| {
                secret.zeroize();
                error.to_string()
            })?;
            let retained = stored.as_slice() == &secret[..];
            stored.zeroize();
            if !retained {
                secret.zeroize();
                return Err("host credential store did not retain the generated key".to_owned());
            }
            let key = IntegrityKey(secret);
            secret.zeroize();
            Ok((key, true))
        }
        Err(error) => Err(error.to_string()),
    }
}
