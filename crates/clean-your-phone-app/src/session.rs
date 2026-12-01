//! Bounded process-local lifecycle management for local operator session contexts.
//!
//! This service manages context only. It does not authenticate operators, issue credentials,
//! prove human approval, persist records, or authorize device operations.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use clean_your_phone_core::{
    IdentityError, LocalOperator, LocalOperatorId, LocalOperatorSession, SessionId,
};
use thiserror::Error;

const DEFAULT_MAX_SESSIONS: usize = 1_024;

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum SessionServiceError {
    #[error(transparent)]
    InvalidSession(#[from] IdentityError),
    #[error("session identifier already exists")]
    DuplicateSession,
    #[error("session was not found")]
    NotFound,
    #[error("session belongs to a different local operator")]
    OperatorMismatch,
    #[error("session registry capacity must be greater than zero")]
    InvalidCapacity,
    #[error("session registry has reached its configured capacity")]
    StoreFull,
    #[error("session registry lock was poisoned")]
    StoreUnavailable,
}

#[derive(Clone)]
struct SessionEntry {
    operator: LocalOperator,
    session: LocalOperatorSession,
}

/// Process-local session context registry. Records are lost when the process exits.
///
/// Expired and revoked records are retained until process exit so that the bounded registry
/// never silently discards lifecycle evidence. Persistence is intentionally not implemented.
#[derive(Clone)]
pub struct LocalSessionService {
    sessions: Arc<Mutex<BTreeMap<SessionId, SessionEntry>>>,
    max_sessions: usize,
}

impl Default for LocalSessionService {
    fn default() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(BTreeMap::new())),
            max_sessions: DEFAULT_MAX_SESSIONS,
        }
    }
}

impl LocalSessionService {
    /// Creates an in-memory session registry with a non-zero capacity.
    pub fn with_capacity(max_sessions: usize) -> Result<Self, SessionServiceError> {
        if max_sessions == 0 {
            return Err(SessionServiceError::InvalidCapacity);
        }
        Ok(Self {
            sessions: Arc::new(Mutex::new(BTreeMap::new())),
            max_sessions,
        })
    }

    /// Registers a context created by the caller after its own local identity checks.
    ///
    /// Registering a context is not authentication. The caller remains responsible for
    /// deciding whether the operator may be presented with a local session.
    pub fn start(
        &self,
        operator: LocalOperator,
        session: LocalOperatorSession,
        now_unix_ms: u64,
    ) -> Result<LocalOperatorSession, SessionServiceError> {
        session.validate_for(&operator, now_unix_ms)?;
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| SessionServiceError::StoreUnavailable)?;

        if sessions.contains_key(session.id()) {
            return Err(SessionServiceError::DuplicateSession);
        }
        if sessions.len() >= self.max_sessions {
            return Err(SessionServiceError::StoreFull);
        }

        sessions.insert(
            session.id().clone(),
            SessionEntry {
                operator,
                session: session.clone(),
            },
        );
        Ok(session)
    }

    /// Returns a session only when it belongs to the supplied operator and is currently valid.
    pub fn validate(
        &self,
        session_id: &SessionId,
        operator: &LocalOperator,
        now_unix_ms: u64,
    ) -> Result<LocalOperatorSession, SessionServiceError> {
        let sessions = self
            .sessions
            .lock()
            .map_err(|_| SessionServiceError::StoreUnavailable)?;
        let entry = sessions
            .get(session_id)
            .ok_or(SessionServiceError::NotFound)?;
        if entry.operator.id() != operator.id() {
            return Err(SessionServiceError::OperatorMismatch);
        }
        entry.session.validate_for(operator, now_unix_ms)?;
        Ok(entry.session.clone())
    }

    /// Revokes a session for its owning operator; the record remains in the registry.
    pub fn revoke(
        &self,
        session_id: &SessionId,
        operator_id: &LocalOperatorId,
        revoked_at_unix_ms: u64,
    ) -> Result<LocalOperatorSession, SessionServiceError> {
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| SessionServiceError::StoreUnavailable)?;
        let entry = sessions
            .get_mut(session_id)
            .ok_or(SessionServiceError::NotFound)?;
        if entry.operator.id() != operator_id {
            return Err(SessionServiceError::OperatorMismatch);
        }
        entry.session.revoke(revoked_at_unix_ms)?;
        Ok(entry.session.clone())
    }

    /// Returns the number of session records, including expired and revoked records.
    pub fn len(&self) -> Result<usize, SessionServiceError> {
        let sessions = self
            .sessions
            .lock()
            .map_err(|_| SessionServiceError::StoreUnavailable)?;
        Ok(sessions.len())
    }

    pub fn is_empty(&self) -> Result<bool, SessionServiceError> {
        self.len().map(|length| length == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn operator(id: &str) -> LocalOperator {
        LocalOperator::new(LocalOperatorId::new(id).unwrap(), format!("Operator {id}")).unwrap()
    }

    fn session(id: &str, operator: &LocalOperator) -> LocalOperatorSession {
        LocalOperatorSession::new(SessionId::new(id).unwrap(), operator.id().clone(), 100, 500)
            .unwrap()
    }

    #[test]
    fn registers_and_validates_only_for_the_owning_operator() {
        let service = LocalSessionService::default();
        let owner = operator("owner");
        let session = service
            .start(owner.clone(), session("session-1", &owner), 100)
            .unwrap();

        assert_eq!(
            service.validate(session.id(), &owner, 100).unwrap(),
            session
        );
        assert_eq!(
            service.validate(session.id(), &operator("other"), 200),
            Err(SessionServiceError::OperatorMismatch)
        );
        assert_eq!(
            service.validate(session.id(), &owner, 500),
            Err(SessionServiceError::InvalidSession(
                IdentityError::SessionExpired
            ))
        );
    }

    #[test]
    fn refuses_to_register_sessions_outside_their_validity_window() {
        let service = LocalSessionService::default();
        let owner = operator("owner");
        assert_eq!(
            service.start(owner.clone(), session("future", &owner), 99),
            Err(SessionServiceError::InvalidSession(
                IdentityError::SessionNotYetValid
            ))
        );
        assert_eq!(
            service.start(owner.clone(), session("expired", &owner), 500),
            Err(SessionServiceError::InvalidSession(
                IdentityError::SessionExpired
            ))
        );
        assert!(service.is_empty().unwrap());
    }

    #[test]
    fn rejects_duplicate_ids_and_operator_mismatch_at_registration() {
        let service = LocalSessionService::default();
        let owner = operator("owner");
        let first = session("session-1", &owner);
        service.start(owner.clone(), first.clone(), 100).unwrap();
        assert_eq!(
            service.start(owner.clone(), first, 100),
            Err(SessionServiceError::DuplicateSession)
        );

        let other = operator("other");
        assert_eq!(
            service.start(other, session("session-2", &owner), 100),
            Err(SessionServiceError::InvalidSession(
                IdentityError::OperatorMismatch
            ))
        );
    }

    #[test]
    fn revocation_is_owner_scoped_and_blocks_this_process_context() {
        let service = LocalSessionService::default();
        let owner = operator("owner");
        let session = service
            .start(owner.clone(), session("session-1", &owner), 100)
            .unwrap();

        assert_eq!(
            service.revoke(session.id(), &LocalOperatorId::new("other").unwrap(), 200),
            Err(SessionServiceError::OperatorMismatch)
        );
        let revoked = service.revoke(session.id(), owner.id(), 200).unwrap();
        assert_eq!(revoked.revoked_at_unix_ms(), Some(200));
        assert_eq!(
            service.validate(session.id(), &owner, 201),
            Err(SessionServiceError::InvalidSession(
                IdentityError::SessionRevoked
            ))
        );
        assert_eq!(service.len().unwrap(), 1);
    }

    #[test]
    fn capacity_is_bounded_without_silent_eviction() {
        assert_eq!(
            LocalSessionService::with_capacity(0).err(),
            Some(SessionServiceError::InvalidCapacity)
        );
        let service = LocalSessionService::with_capacity(1).unwrap();
        let owner = operator("owner");
        let first = service
            .start(owner.clone(), session("session-1", &owner), 100)
            .unwrap();
        service.revoke(first.id(), owner.id(), 200).unwrap();

        assert_eq!(
            service.start(owner.clone(), session("session-2", &owner), 100),
            Err(SessionServiceError::StoreFull)
        );
        assert_eq!(service.len().unwrap(), 1);
        assert!(!service.is_empty().unwrap());
    }

    #[test]
    fn cloned_handles_share_the_same_registry() {
        let service = LocalSessionService::default();
        let clone = service.clone();
        let owner = operator("owner");
        service
            .start(owner.clone(), session("session-1", &owner), 100)
            .unwrap();
        assert_eq!(clone.len().unwrap(), 1);
    }
}
