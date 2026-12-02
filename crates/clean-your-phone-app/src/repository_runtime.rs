//! Explicit host entrypoint for production signed-repository metadata refresh.
//!
//! Constructing this runtime performs no network access. The caller must explicitly invoke
//! `refresh`; the configured database path and HTTPS repository origin are never inferred.
use std::sync::Arc;

use clean_your_phone_trust_store::{SqliteTrustStore, TrustStoreError};

use crate::{
    repository_client::{KnowledgeRepositoryClient, RepositoryClientError},
    repository_refresh::{
        RefreshCoordinatorError, RefreshRunReport, RepositoryRefreshPolicy, refresh_due,
    },
    repository_storage::{TrustStorageError, prepare_trust_database_path},
    signed_knowledge::SignedKnowledgeService,
};

#[derive(Clone, Debug)]
pub struct RepositoryRuntimeConfig {
    pub trust_database_path: std::path::PathBuf,
    pub repository_base_url: String,
    pub root_rotation_path: String,
    pub revocation_snapshot_path: String,
    pub repository_index_path: String,
    /// Restrict the parent directory only for the application-managed default location.
    pub restrict_parent_permissions: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum RepositoryRuntimeError {
    #[error("production trust store could not be opened: {0}")]
    TrustStore(#[from] TrustStoreError),
    #[error("repository client configuration failed: {0}")]
    Client(#[from] RepositoryClientError),
    #[error("repository refresh failed: {0}")]
    Refresh(#[from] RefreshCoordinatorError),
    #[error("trust database storage is unsafe or unavailable: {0}")]
    TrustStorage(#[from] TrustStorageError),
}

/// Explicitly refresh production trust metadata using the pinned production root.
///
/// This opens/initializes only the caller-selected database path. It never creates parent
/// directories, chooses a default path, starts a background task, or activates knowledge packs.
pub async fn refresh_production_repository(
    config: &RepositoryRuntimeConfig,
    now_unix: u64,
) -> Result<RefreshRunReport, RepositoryRuntimeError> {
    let trust_database_path = prepare_trust_database_path(
        &config.trust_database_path,
        config.restrict_parent_permissions,
    )?;
    let client = KnowledgeRepositoryClient::new(&config.repository_base_url)?;
    let store = Arc::new(SqliteTrustStore::open_production(&trust_database_path)?);
    // SQLite creates the file during open; apply owner-only mode before any network work.
    prepare_trust_database_path(
        &trust_database_path,
        config.restrict_parent_permissions,
    )?;
    let service = SignedKnowledgeService::new(store);
    let report = refresh_due(
        &client,
        &service,
        &config.root_rotation_path,
        &config.revocation_snapshot_path,
        &config.repository_index_path,
        now_unix,
        RepositoryRefreshPolicy::default(),
    )
    .await?;
    Ok(report)
}
