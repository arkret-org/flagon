//! Database projections in baseline column order.
pub mod sql_types {
    #[derive(diesel::sql_types::SqlType, diesel::query_builder::QueryId)]
    #[diesel(postgres_type(name = "resource_kind"))]
    pub struct ResourceKind;

    #[derive(diesel::sql_types::SqlType, diesel::query_builder::QueryId)]
    #[diesel(postgres_type(name = "audit_event_kind"))]
    pub struct AuditEventKind;
}

diesel::table! {
    use diesel::sql_types::*;
    use super::sql_types::{ResourceKind, AuditEventKind};

    directory_audit (audit_id) {
        audit_id -> Int8,
        occurred_at -> Timestamptz,
        kind -> AuditEventKind,
        resource_kind -> Nullable<ResourceKind>,
        resource_id -> Nullable<Text>,
        actor_id -> Nullable<Text>,
        detail -> Jsonb,
        authentication_method -> Nullable<Text>,
        authenticated_credential_id -> Nullable<Text>,
        asserted_operator_localpart -> Nullable<Text>,
        prev_digest -> Nullable<Bytea>,
        audit_digest -> Bytea,
    }
}

diesel::table! {
    admin_tokens (key_id) {
        key_id -> Text,
        secret -> Bytea,
        label -> Nullable<Text>,
        expires_at -> Nullable<Timestamptz>,
        revoked_at -> Nullable<Timestamptz>,
        created_at -> Timestamptz,
    }
}

diesel::table! {
    directory_public_realm_entries (realm_id) {
        realm_id -> Text,
        public_metadata -> Nullable<Jsonb>,
        indexed_at -> Timestamptz,
        expires_at -> Timestamptz,
        confirmed_public_at -> Nullable<Timestamptz>,
        removed_at -> Nullable<Timestamptz>,
        revision -> Int8,
        search_name -> Nullable<Text>,
    }
}
diesel::table! {
    directory_revision (singleton) {
        singleton -> Bool,
        revision -> Int8,
    }
}
diesel::table! {
    directory_query_limits (bucket) {
        bucket -> Bytea,
        until_at -> Timestamptz,
        hits -> Int8,
    }
}
diesel::table! {
    directory_cursors (handle) {
        handle -> Text,
        expires_ms -> Int8,
        reader -> Text,
        binding -> Jsonb,
    }
}
diesel::allow_tables_to_appear_in_same_query!(
    directory_audit,
    admin_tokens,
    directory_public_realm_entries,
    directory_query_limits,
    directory_cursors,
    directory_revision
);
