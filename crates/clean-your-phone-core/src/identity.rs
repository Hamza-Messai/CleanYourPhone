//! Validated local operator and session context primitives.
//!
//! These types identify a local operator context; they do not authenticate a person or
//! establish that an approval was explicitly confirmed by a human.

use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use thiserror::Error;

macro_rules! identifier_type {
    ($name:ident, $description:literal) => {
        #[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, IdentityError> {
                let value = value.into();
                if value.is_empty()
                    || value.len() > 128
                    || !value
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                {
                    return Err(IdentityError::InvalidIdentifier($description));
                }
                Ok(Self(value))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let value = String::deserialize(deserializer)?;
                Self::new(value).map_err(serde::de::Error::custom)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }
    };
}

identifier_type!(LocalOperatorId, "local operator identifier");
identifier_type!(SessionId, "operator session identifier");

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum IdentityError {
    #[error("invalid {0}; use 1-128 ASCII letters, digits, hyphens, or underscores")]
    InvalidIdentifier(&'static str),
    #[error("operator display name must contain 1-80 non-control characters")]
    InvalidDisplayName,
    #[error("session expiry must be later than its issue time")]
    InvalidSessionWindow,
    #[error("session issue time is in the future")]
    SessionNotYetValid,
    #[error("operator session has expired")]
    SessionExpired,
    #[error("operator session has been revoked")]
    SessionRevoked,
    #[error("session belongs to a different local operator")]
    OperatorMismatch,
    #[error("session revocation time precedes its issue time")]
    InvalidRevocationTime,
}

/// A locally configured operator label, not a verified account or authenticated identity.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LocalOperator {
    id: LocalOperatorId,
    display_name: String,
}

impl LocalOperator {
    pub fn new(
        id: LocalOperatorId,
        display_name: impl Into<String>,
    ) -> Result<Self, IdentityError> {
        let display_name = display_name.into();
        let trimmed = display_name.trim();
        if trimmed.is_empty() || trimmed.len() > 80 || trimmed.chars().any(char::is_control) {
            return Err(IdentityError::InvalidDisplayName);
        }
        Ok(Self {
            id,
            display_name: trimmed.to_owned(),
        })
    }

    pub fn id(&self) -> &LocalOperatorId {
        &self.id
    }
    pub fn display_name(&self) -> &str {
        &self.display_name
    }
}

/// Session context only: it contains no credential, bearer token, or authentication claim.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LocalOperatorSession {
    id: SessionId,
    operator_id: LocalOperatorId,
    issued_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    revoked_at_unix_ms: Option<u64>,
}

impl LocalOperatorSession {
    pub fn new(
        id: SessionId,
        operator_id: LocalOperatorId,
        issued_at_unix_ms: u64,
        expires_at_unix_ms: u64,
    ) -> Result<Self, IdentityError> {
        if expires_at_unix_ms <= issued_at_unix_ms {
            return Err(IdentityError::InvalidSessionWindow);
        }
        Ok(Self {
            id,
            operator_id,
            issued_at_unix_ms,
            expires_at_unix_ms,
            revoked_at_unix_ms: None,
        })
    }

    pub fn id(&self) -> &SessionId {
        &self.id
    }
    pub fn operator_id(&self) -> &LocalOperatorId {
        &self.operator_id
    }
    pub fn issued_at_unix_ms(&self) -> u64 {
        self.issued_at_unix_ms
    }
    pub fn expires_at_unix_ms(&self) -> u64 {
        self.expires_at_unix_ms
    }
    pub fn revoked_at_unix_ms(&self) -> Option<u64> {
        self.revoked_at_unix_ms
    }

    /// Checks operator binding, revocation, and the half-open validity window [issued, expires).
    pub fn validate_for(
        &self,
        operator: &LocalOperator,
        now_unix_ms: u64,
    ) -> Result<(), IdentityError> {
        if self.operator_id != *operator.id() {
            return Err(IdentityError::OperatorMismatch);
        }
        if now_unix_ms < self.issued_at_unix_ms {
            return Err(IdentityError::SessionNotYetValid);
        }
        if self.revoked_at_unix_ms.is_some() {
            return Err(IdentityError::SessionRevoked);
        }
        if now_unix_ms >= self.expires_at_unix_ms {
            return Err(IdentityError::SessionExpired);
        }
        Ok(())
    }

    /// Revokes this value; a future session store must persist the resulting state.
    pub fn revoke(&mut self, revoked_at_unix_ms: u64) -> Result<(), IdentityError> {
        if revoked_at_unix_ms < self.issued_at_unix_ms {
            return Err(IdentityError::InvalidRevocationTime);
        }
        self.revoked_at_unix_ms = Some(revoked_at_unix_ms);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn operator() -> LocalOperator {
        LocalOperator::new(
            LocalOperatorId::new("operator-1").unwrap(),
            "Local operator",
        )
        .unwrap()
    }

    fn session() -> LocalOperatorSession {
        LocalOperatorSession::new(
            SessionId::new("session-1").unwrap(),
            operator().id().clone(),
            100,
            500,
        )
        .unwrap()
    }

    #[test]
    fn identifiers_reject_untrusted_values_and_deserialization_bypasses() {
        for invalid in ["", " ", "../operator", "operator\n"] {
            assert!(LocalOperatorId::new(invalid).is_err());
        }
        assert!(LocalOperatorId::new("a".repeat(129)).is_err());
        assert!(serde_json::from_str::<SessionId>("\"session/id\"").is_err());
        assert_eq!(SessionId::new("session_01").unwrap().as_str(), "session_01");
    }

    #[test]
    fn local_operator_requires_a_bounded_non_control_display_name() {
        assert!(LocalOperator::new(LocalOperatorId::new("op").unwrap(), "  ").is_err());
        assert!(LocalOperator::new(LocalOperatorId::new("op").unwrap(), "bad\nname").is_err());
        assert!(LocalOperator::new(LocalOperatorId::new("op").unwrap(), "x".repeat(81)).is_err());
        assert_eq!(operator().display_name(), "Local operator");
    }

    #[test]
    fn session_validity_uses_a_half_open_time_window_and_operator_binding() {
        let operator = operator();
        let session = session();
        assert_eq!(
            session.validate_for(&operator, 99),
            Err(IdentityError::SessionNotYetValid)
        );
        assert!(session.validate_for(&operator, 100).is_ok());
        assert!(session.validate_for(&operator, 499).is_ok());
        assert_eq!(
            session.validate_for(&operator, 500),
            Err(IdentityError::SessionExpired)
        );

        let other =
            LocalOperator::new(LocalOperatorId::new("operator-2").unwrap(), "Other").unwrap();
        assert_eq!(
            session.validate_for(&other, 200),
            Err(IdentityError::OperatorMismatch)
        );
    }

    #[test]
    fn sessions_require_positive_lifetime_and_can_be_revoked() {
        assert_eq!(
            LocalOperatorSession::new(
                SessionId::new("bad-window").unwrap(),
                operator().id().clone(),
                200,
                200
            ),
            Err(IdentityError::InvalidSessionWindow)
        );
        let mut session = session();
        assert_eq!(
            session.revoke(99),
            Err(IdentityError::InvalidRevocationTime)
        );
        session.revoke(200).unwrap();
        assert_eq!(
            session.validate_for(&operator(), 201),
            Err(IdentityError::SessionRevoked)
        );
        assert_eq!(session.revoked_at_unix_ms(), Some(200));
    }
}
