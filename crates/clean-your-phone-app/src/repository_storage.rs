//! Protected per-user location for production repository trust state.
//!
//! The directory is created with owner-only permissions on Unix. Windows uses the current
//! user's roaming application-data directory and inherited Windows ACLs; this module does not
//! rewrite or claim to validate Windows ACLs.
use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

#[derive(Debug, thiserror::Error)]
pub enum TrustStorageError {
    #[error("could not determine a per-user CleanYourPhone data directory")]
    NoUserDataDirectory,
    #[error("trust database directory is not a real directory (symlinks are not accepted): {0}")]
    UnsafeDirectory(PathBuf),
    #[error("could not prepare protected trust database storage: {0}")]
    Io(#[from] io::Error),
}

/// Resolve the platform-native per-user trust database location.
///
/// The host configuration layer handles CLEANYOURPHONE_TRUST_DATABASE overrides; this function
/// only returns the safe default location.
pub fn default_trust_database_path() -> Result<PathBuf, TrustStorageError> {
    let root = (if cfg!(target_os = "windows") {
        env::var_os("APPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        env::var_os("HOME").map(|home| {
            PathBuf::from(home)
                .join("Library")
                .join("Application Support")
        })
    } else {
        env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| {
                env::var_os("HOME").map(|home| PathBuf::from(home).join(".local").join("share"))
            })
    })
    .filter(|path| path.is_absolute())
    .ok_or(TrustStorageError::NoUserDataDirectory)?;

    Ok(root
        .join("CleanYourPhone")
        .join("trust")
        .join("trust.sqlite"))
}

/// Prepare the database parent with restrictive permissions where the platform exposes them.
///
/// Existing symlink parent directories and database targets are rejected. Unix directory mode
/// 0700 is applied only to the application-managed default path; database files use mode 0600. On Windows, the path is under APPDATA and
/// relies on the user's inherited ACL; this code does not claim to harden or verify ACLs.
pub fn prepare_trust_database_path(
    path: &Path,
    restrict_parent_permissions: bool,
) -> Result<PathBuf, TrustStorageError> {
    let parent = path
        .parent()
        .ok_or_else(|| TrustStorageError::UnsafeDirectory(path.to_path_buf()))?;
    if restrict_parent_permissions
        && (parent.file_name().and_then(|name| name.to_str()) != Some("trust")
            || parent
                .parent()
                .and_then(Path::file_name)
                .and_then(|name| name.to_str())
                != Some("CleanYourPhone"))
    {
        return Err(TrustStorageError::UnsafeDirectory(parent.to_path_buf()));
    }
    fs::create_dir_all(parent)?;

    let metadata = fs::symlink_metadata(parent)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(TrustStorageError::UnsafeDirectory(parent.to_path_buf()));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if restrict_parent_permissions {
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
        // Create a new database file with its final private mode before SQLite opens it.
        use std::os::unix::fs::OpenOptionsExt;
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(file) => file.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        match fs::symlink_metadata(path) {
            Ok(file_metadata)
                if file_metadata.file_type().is_symlink() || !file_metadata.is_file() =>
            {
                return Err(TrustStorageError::UnsafeDirectory(path.to_path_buf()));
            }
            Ok(_) => fs::set_permissions(path, fs::Permissions::from_mode(0o600))?,
            Err(_) => {}
        }
    }

    #[cfg(windows)]
    {
        match fs::symlink_metadata(path) {
            Ok(file_metadata)
                if file_metadata.file_type().is_symlink() || !file_metadata.is_file() =>
            {
                return Err(TrustStorageError::UnsafeDirectory(path.to_path_buf()));
            }
            Ok(_) | Err(_) => {}
        }
    }

    Ok(path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        env::temp_dir().join(format!(
            "clean-your-phone-storage-{}-{stamp}-{name}",
            std::process::id()
        ))
    }

    #[test]
    fn prepares_private_unix_directory_and_database_permissions() {
        let root = temp_path("permissions");
        let managed = root.join("CleanYourPhone").join("trust");
        let db = managed.join("trust.sqlite");
        fs::create_dir_all(&managed).unwrap();
        prepare_trust_database_path(&db, true).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&managed).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&db).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn custom_parent_permissions_are_not_changed() {
        use std::os::unix::fs::PermissionsExt;
        let root = temp_path("custom-parent");
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        let db = root.join("trust.sqlite");
        prepare_trust_database_path(&db, false).unwrap();
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(&db).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_parent_directory() {
        use std::os::unix::fs::symlink;
        let root = temp_path("symlink");
        let target = root.join("target");
        let link = root.join("link");
        fs::create_dir_all(&target).unwrap();
        symlink(&target, &link).unwrap();
        assert!(matches!(
            prepare_trust_database_path(&link.join("trust.sqlite"), false),
            Err(TrustStorageError::UnsafeDirectory(_))
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn default_database_path_is_platform_specific_and_has_database_filename() {
        let path = default_trust_database_path().unwrap();
        assert_eq!(
            path.file_name().and_then(|name| name.to_str()),
            Some("trust.sqlite")
        );
        assert!(path.to_string_lossy().contains("CleanYourPhone"));
    }
}
