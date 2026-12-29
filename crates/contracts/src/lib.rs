//! Shared audit-only operator-admin HTTP contracts for flagon.

pub use arkret_models_discovery::DirectoryResourceKind;
pub use arkret_wire::DidCoreId;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

pub const MIN_ADMIN_KEY_BYTES: usize = 32;

pub fn admin_key_id_valid(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

pub fn admin_signing_input(
    id: &str,
    timestamp: i64,
    nonce: &str,
    method: &str,
    target: &str,
) -> String {
    format!("{id}:{timestamp}:{nonce}:{method}:{target}")
}

/// Directory-local identifier of the credential that authenticated an admin
/// request. It is not an Arkret principal identifier.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AuthenticatedCredentialId(String);

impl AuthenticatedCredentialId {
    pub fn new(value: impl Into<String>) -> Result<Self, String> {
        let value = value.into();
        if value.is_empty() || value.len() > 256 || value.chars().any(char::is_whitespace) {
            return Err(
                "authenticated credential id must be 1..=256 non-whitespace characters".to_owned(),
            );
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for AuthenticatedCredentialId {
    type Error = String;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<AuthenticatedCredentialId> for String {
    fn from(value: AuthenticatedCredentialId) -> Self {
        value.0
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct AuditEnvelope {
    pub events: Vec<AuditEvent>,
    /// Pass to before to continue reading older events.
    pub next_before: Option<String>,
    /// Last consumed watermark for ascending reads, or the head of the first history page.
    pub next_after: Option<String>,
    pub has_more: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub audit_id: i64,
    pub occurred_at: String,
    pub kind: String,
    pub resource_kind: Option<String>,
    pub resource_id: Option<String>,
    pub actor_id: Option<DidCoreId>,
    pub authenticated_credential_id: Option<AuthenticatedCredentialId>,
    pub asserted_operator_localpart: Option<String>,
    pub authentication_method: Option<String>,
    pub detail: JsonValue,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct AuditChainVerificationVerdict {
    pub ok: bool,
    pub checked_rows: i64,
    pub chain_rows: i64,
    pub first_audit_id: Option<i64>,
    pub last_audit_id: Option<i64>,
    pub head_digest: Option<String>,
    pub failure: Option<AuditChainVerificationFailure>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct AuditChainVerificationFailure {
    pub audit_id: i64,
    pub reason: String,
    pub expected: Option<String>,
    pub actual: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticated_credential_id_rejects_ambiguous_values() {
        assert!(AuthenticatedCredentialId::new("admin-token-1").is_ok());
        assert!(AuthenticatedCredentialId::new("").is_err());
        assert!(AuthenticatedCredentialId::new("admin token").is_err());
    }

    #[test]
    fn credential_id_roundtrips_and_enforces_length_at_serialization_boundary() {
        let id = AuthenticatedCredentialId::try_from("a".repeat(256)).unwrap();
        assert_eq!(id.as_str().len(), 256);
        let wire = serde_json::to_string(&id).unwrap();
        assert_eq!(
            serde_json::from_str::<AuthenticatedCredentialId>(&wire).unwrap(),
            id
        );
        assert_eq!(String::from(id).len(), 256);
        assert!(AuthenticatedCredentialId::new("a".repeat(257)).is_err());
        assert!(serde_json::from_str::<AuthenticatedCredentialId>("\"space id\"").is_err());
    }
}
